package relay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// maxConns - предел одновременно обслуживаемых соединений (MIPS-роутер:
// goroutine на соединение - это дёшево, но fd и память конечны; при
// переполнении новые соединения отклоняются, существующие работают).
// Лимит общий на все группы процесса.
const maxConns = 512

// dialTimeout - бюджет установки исходящего соединения.
var dialTimeout = 10 * time.Second

// shutdownTimeout - бюджет graceful-остановки listener'ов: после него
// оставшиеся соединения закрываются принудительно (долгоживущие TCP не
// должны вешать остановку/рестарт на часы).
var shutdownTimeout = 5 * time.Second

// RouteProvider - текущая маршрутизация группы для исходящего сокета:
// марка (SO_MARK, политика маршрутизации группы MT) и системный
// интерфейс (SO_BINDTODEVICE, защита от утечек). ok=false - группа
// выключена/интерфейс недоступен: relay не звонит (fail closed,
// неявного выхода в WAN нет). Вызывается на каждое новое соединение.
type RouteProvider func(groupID string) (mark uint32, device string, ok bool)

// Stats - счётчики relay: активные соединения, успешные исходящие
// подключения и отказы (нет правила, группа недоступна, ошибка dial).
// Подрбный лог каждого соединения не ведётся (нагрузка).
type Stats struct {
	Active atomic.Int64
	OK     atomic.Int64
	Failed atomic.Int64
}

// groupListener - listener одной relay-группы: локальный порт
// идентифицирует группу соединения (netfilter-марка в userspace
// сокета недоступна, а определять группу по оригинальному адресу
// нельзя - один адрес может обслуживать несколько групп с разными
// политиками).
type groupListener struct {
	id         string
	port       int
	ln         net.Listener
	stats      Stats
	loopDone   chan struct{}
	removeDone chan struct{}
	connWg     sync.WaitGroup
	portHold   *os.File
	drained    bool
	cleanupErr error
}

// connSession owns both sockets and its cancellable dial context.
type connSession struct {
	groupID  string
	ctx      context.Context
	cancel   context.CancelFunc
	mu       sync.Mutex
	client   net.Conn
	upstream net.Conn
	details  ConnectionStatus
	closed   bool
}

func (ss *connSession) setUpstream(conn net.Conn, details ConnectionStatus) bool {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	if ss.closed || ss.ctx.Err() != nil {
		return false
	}
	ss.upstream = conn
	ss.details = details
	return true
}

func (ss *connSession) activeDetails() (ConnectionStatus, bool) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return ss.details, ss.upstream != nil && !ss.closed
}

func (ss *connSession) close() {
	ss.cancel()
	ss.mu.Lock()
	if ss.closed {
		ss.mu.Unlock()
		return
	}
	ss.closed = true
	client, upstream := ss.client, ss.upstream
	ss.mu.Unlock()
	if client != nil {
		_ = client.Close()
	}
	if upstream != nil {
		_ = upstream.Close()
	}
}

// Server - TCP listener'ы Native Relay: по одному port'у на активную
// relay-группу, общий обработчик и общий лимит соединений. Принимает
// перенаправленные соединения, читает оригинальный адрес назначения
// (SO_ORIGINAL_DST), резолвит его и звонит через маршрутизацию группы
// (SO_MARK + SO_BINDTODEVICE). Не знает, откуда взялся конечный адрес
// (статика, FakeIP этапа 3) - только интерфейс резолвера.
type Server struct {
	Resolver DestinationResolver
	Route    RouteProvider
	Log      func(format string, args ...any)

	// lookupDst/dialFn - инъекция для тестов (на Windows SO_ORIGINAL_DST
	// и SO_MARK/SO_BINDTODEVICE недоступны, а механику relay надо покрыть везде).
	lookupDst func(conn net.Conn) (netip.AddrPort, error)
	dialFn    func(ctx context.Context, mark uint32, device string, target netip.AddrPort) (net.Conn, error)

	Stats Stats

	mu       sync.Mutex
	removeMu sync.Mutex
	groups   map[string]*groupListener
	closing  map[string]*groupListener
	sessions map[*connSession]struct{}
	slots    chan struct{}
	loopWg   sync.WaitGroup // accept-loop'ы групп
	connWg   sync.WaitGroup // обработчики соединений
	ctx      context.Context
	cancel   context.CancelFunc
	stopDone chan struct{}
	stopped  bool
}

// NewServer - сервер с дефолтами (lookupDst/dialFn - платформенные).
func NewServer(resolver DestinationResolver, route RouteProvider, logger func(format string, args ...any)) *Server {
	if logger == nil {
		logger = func(string, ...any) {}
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Server{
		Resolver:  resolver,
		Route:     route,
		Log:       logger,
		groups:    map[string]*groupListener{},
		closing:   map[string]*groupListener{},
		sessions:  map[*connSession]struct{}{},
		slots:     make(chan struct{}, maxConns),
		lookupDst: originalDst,
		dialFn:    dialRouted,
		stopDone:  make(chan struct{}),
		ctx:       ctx,
		cancel:    cancel,
	}
}

// EnsureGroup - listener группы на порту port (идемпотентно: существующий
// listener того же порта не трогает; смена порта - пересоздание).
// Запускает accept-loop группы; фоновых циклов кроме listener'ов нет.
func (s *Server) EnsureGroup(id string, port int) error {
	for {
		s.mu.Lock()
		if s.stopped {
			s.mu.Unlock()
			return errors.New("relay остановлен")
		}
		if g := s.closing[id]; g != nil {
			if g.cleanupErr != nil {
				err := g.cleanupErr
				s.mu.Unlock()
				return fmt.Errorf("relay group removal is pending: %w", err)
			}
			done := g.removeDone
			s.mu.Unlock()
			<-done
			continue
		}
		if g, ok := s.groups[id]; ok {
			if g.port == port {
				s.mu.Unlock()
				return nil
			}
			s.mu.Unlock()
			return fmt.Errorf("relay group %s port change requires RuleSet teardown", id)
		}
		ln, err := net.Listen("tcp", net.JoinHostPort("0.0.0.0", strconv.Itoa(port)))
		if err != nil {
			s.mu.Unlock()
			return err
		}
		g := &groupListener{id: id, port: port, ln: ln, loopDone: make(chan struct{}), removeDone: make(chan struct{})}
		s.groups[id] = g
		// listener передаётся в accept loop напрямую (не через поле сервера):
		// гонки Stop/Start по s.ln нет
		s.loopWg.Add(1)
		go s.acceptLoop(g)
		s.mu.Unlock()
		return nil
	}
}

// RemoveGroup - снять listener группы (перехват новых соединений группы
// прекращён netfilter'ом до вызова); активные соединения группы
// закрываются CloseGroupConnections.
func (s *Server) RemoveGroup(id string) {
	_ = s.RemoveGroupWithCleanup(id, nil)
}

func (s *Server) RemoveGroupWithCleanup(id string, cleanup func() error) error {
	s.removeMu.Lock()
	defer s.removeMu.Unlock()

	s.mu.Lock()
	g := s.groups[id]
	if g != nil {
		tcpListener, ok := g.ln.(*net.TCPListener)
		if !ok {
			s.mu.Unlock()
			return errors.New("relay listener is not TCP")
		}
		hold, err := tcpListener.File()
		if err != nil {
			s.mu.Unlock()
			return fmt.Errorf("reserve relay listener port: %w", err)
		}
		g.portHold = hold
		g.cleanupErr = nil
		delete(s.groups, id)
		s.closing[id] = g
		s.closeListenerLocked(g)
	} else {
		g = s.closing[id]
	}
	var victims []*connSession
	for ss := range s.sessions {
		if ss.groupID == id {
			victims = append(victims, ss)
		}
	}
	if g != nil && g.cleanupErr != nil {
		g.cleanupErr = nil
		g.removeDone = make(chan struct{})
	}
	s.mu.Unlock()

	for _, ss := range victims {
		ss.close()
	}
	if g != nil && !g.drained {
		<-g.loopDone
		// Join the accept loop before the second pass so no new session can appear.
		s.CloseGroupConnections(id)
		g.connWg.Wait()
		s.mu.Lock()
		g.drained = true
		s.mu.Unlock()
	}
	if cleanup != nil {
		if err := cleanup(); err != nil {
			if g != nil {
				s.mu.Lock()
				g.cleanupErr = err
				close(g.removeDone)
				s.mu.Unlock()
			}
			return err
		}
	}
	if g != nil {
		if g.portHold != nil {
			_ = g.portHold.Close()
			g.portHold = nil
		}
		s.mu.Lock()
		delete(s.closing, id)
		close(g.removeDone)
		s.mu.Unlock()
	}
	return nil
}

// CloseGroupConnections - принудительно закрыть соединения группы
// (группа выключена/удалена/марка сменилась: старая марка может быть
// переиспользована другой группой, сохранение соединения небезопасно).
func (s *Server) CloseGroupConnections(id string) {
	s.mu.Lock()
	var victims []*connSession
	for ss := range s.sessions {
		if ss.groupID == id {
			victims = append(victims, ss)
		}
	}
	s.mu.Unlock()
	for _, ss := range victims {
		ss.close()
	}
}

// Stop - прекратить приём всех listener'ов и дождаться активных
// соединений в пределах shutdownTimeout; после таймаута оставшиеся
// закрываются принудительно. Вызывается при выключении IP Override и
// при shutdown демона (правила перехвата сняты до вызова - новых
// перенаправлений нет). Лок сервера во время ожидания не удерживается.
func (s *Server) Stop() {
	s.removeMu.Lock()
	defer s.removeMu.Unlock()

	s.mu.Lock()
	if s.stopped {
		done := s.stopDone
		s.mu.Unlock()
		if done != nil {
			<-done
		}
		return
	}
	s.stopped = true
	if s.cancel != nil {
		s.cancel()
	}
	listeners := make([]*groupListener, 0, len(s.groups))
	for _, g := range s.groups {
		listeners = append(listeners, g)
	}
	s.groups = map[string]*groupListener{}
	s.mu.Unlock()
	if s.stopDone != nil {
		defer close(s.stopDone)
	}

	for _, g := range listeners {
		s.closeListenerLocked(g)
	}
	s.loopWg.Wait()

	done := make(chan struct{})
	go func() {
		s.connWg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(shutdownTimeout):
		// долгоживущие соединения не держат остановку часами
		s.closeAllConns()
		<-done
	}
}

// Status - снимок состояния relay для API: группы, порты, счётчики и
// текущие активные соединения с оригинальной и разрешённой целью.
type GroupStatus struct {
	GroupID     string             `json:"groupId"`
	Port        int                `json:"port"`
	Active      int64              `json:"active"`
	OK          int64              `json:"ok"`
	Failed      int64              `json:"failed"`
	ApplyError  string             `json:"applyError,omitempty"`
	Connections []ConnectionStatus `json:"connections,omitempty"`
}

type ConnectionStatus struct {
	Original string `json:"original"`
	Target   string `json:"target"`
	Device   string `json:"device"`
	Family   string `json:"family"`
}

type ServerStatus struct {
	Running bool          `json:"running"`
	Active  int64         `json:"active"`
	OK      int64         `json:"ok"`
	Failed  int64         `json:"failed"`
	Groups  []GroupStatus `json:"groups"`
}

func (s *Server) Snapshot() ServerStatus {
	s.mu.Lock()
	st := ServerStatus{Running: !s.stopped && len(s.groups) > 0}
	indexes := make(map[string]int, len(s.groups))
	for _, g := range s.groups {
		indexes[g.id] = len(st.Groups)
		st.Groups = append(st.Groups, GroupStatus{
			GroupID: g.id,
			Port:    g.port,
			Active:  g.stats.Active.Load(),
			OK:      g.stats.OK.Load(),
			Failed:  g.stats.Failed.Load(),
		})
	}
	for ss := range s.sessions {
		details, active := ss.activeDetails()
		if !active {
			continue
		}
		if index, ok := indexes[ss.groupID]; ok {
			st.Groups[index].Connections = append(st.Groups[index].Connections, details)
		}
	}
	for i := range st.Groups {
		sort.Slice(st.Groups[i].Connections, func(a, b int) bool {
			if st.Groups[i].Connections[a].Target != st.Groups[i].Connections[b].Target {
				return st.Groups[i].Connections[a].Target < st.Groups[i].Connections[b].Target
			}
			return st.Groups[i].Connections[a].Original < st.Groups[i].Connections[b].Original
		})
	}
	st.Active = s.Stats.Active.Load()
	st.OK = s.Stats.OK.Load()
	st.Failed = s.Stats.Failed.Load()
	s.mu.Unlock()
	return st
}

// GroupStats - счётчики одной группы для API.
func (s *Server) GroupStats(id string) (active, ok, failed int64) {
	s.mu.Lock()
	g := s.groups[id]
	s.mu.Unlock()
	if g == nil {
		return 0, 0, 0
	}
	return g.stats.Active.Load(), g.stats.OK.Load(), g.stats.Failed.Load()
}

// logf - лог с проверкой nil (тесты конструируют Server напрямую,
// без дефолтного логгера NewServer).
func (s *Server) logf(format string, args ...any) {
	if s.Log != nil {
		s.Log(format, args...)
	}
}

func (s *Server) closeListenerLocked(g *groupListener) {
	_ = g.ln.Close()
}

func (s *Server) acceptLoop(g *groupListener) {
	defer s.loopWg.Done()
	defer close(g.loopDone)
	for {
		conn, err := g.ln.Accept()
		if err != nil {
			return // RemoveGroup/Stop или ошибка listener'а
		}
		s.handle(g, conn)
	}
}

func (s *Server) handle(g *groupListener, conn net.Conn) {
	g.connWg.Add(1)
	s.connWg.Add(1)
	go func() {
		defer g.connWg.Done()
		defer s.connWg.Done()
		s.handleConn(g, conn)
	}()
}

func (s *Server) handleConn(g *groupListener, conn net.Conn) {
	select {
	case s.slots <- struct{}{}:
	default:
		s.Stats.Failed.Add(1)
		g.stats.Failed.Add(1)
		s.logf("relay: лимит соединений (%d), отклонено %s", maxConns, conn.RemoteAddr())
		_ = conn.Close()
		return // предел соединений: отказать, не роняя роутер
	}
	defer func() { <-s.slots }()

	ctx, cancel := context.WithCancel(s.ctx)
	session := &connSession{groupID: g.id, ctx: ctx, cancel: cancel, client: conn}
	s.mu.Lock()
	if s.stopped || s.groups[g.id] != g {
		s.mu.Unlock()
		session.close()
		return
	}
	s.sessions[session] = struct{}{}
	s.mu.Unlock()
	defer func() {
		session.close()
		s.mu.Lock()
		delete(s.sessions, session)
		s.mu.Unlock()
	}()

	original, err := s.lookupDst(conn)
	if err != nil {
		// прямое подключение без NAT-перенаправления (SO_ORIGINAL_DST
		// недоступен): WAN/LAN-скан не доходит до резолвера и dial'а
		s.Stats.Failed.Add(1)
		g.stats.Failed.Add(1)
		s.logf("relay: оригинальный адрес не определён (соединение не перенаправлено?): %v", err)
		return
	}
	source, _ := netipAddrPort(conn.RemoteAddr())
	// ТЗ §10.4: локальные адреса listener'а исключены из целей подмены -
	// правило, покрывающее адрес роутера, не должно перенаправлять
	// соединения к самому роутеру в relay.
	local, err := isLocalAddr(original.Addr())
	if err != nil {
		s.Stats.Failed.Add(1)
		g.stats.Failed.Add(1)
		s.logf("relay: не удалось проверить локальный адрес %s: %v", original, err)
		return
	}
	if local {
		s.Stats.Failed.Add(1)
		g.stats.Failed.Add(1)
		s.logf("relay: оригинальный адрес %s - локальный адрес роутера, отклонено", original)
		return
	}
	target, err := s.Resolver.Resolve(FlowContext{
		GroupID:  g.id,
		Source:   source,
		Original: original,
		Network:  "tcp",
	})
	if err != nil {
		s.Stats.Failed.Add(1)
		g.stats.Failed.Add(1)
		s.logf("relay: резолв %s (группа %s): %v", original, g.id, err)
		return
	}
	mark, device, ok := s.Route(g.id)
	if !ok {
		s.Stats.Failed.Add(1)
		g.stats.Failed.Add(1)
		s.logf("relay: группа %s недоступна (нет интерфейса или маршрутизации)", g.id)
		return
	}
	dialCtx, cancel := context.WithTimeout(session.ctx, dialTimeout)
	upstream, err := s.dialFn(dialCtx, mark, device, target.Address)
	cancel()
	if err != nil {
		if upstream != nil {
			_ = upstream.Close()
		}
		s.Stats.Failed.Add(1)
		g.stats.Failed.Add(1)
		s.logf("relay: подключение к %s (марка %d, %s) не удалось: %v", target.Address, mark, device, err)
		return
	}
	family := "ipv4"
	if target.Address.Addr().Is6() {
		family = "ipv6"
	}
	if !session.setUpstream(upstream, ConnectionStatus{
		Original: original.String(), Target: target.Address.String(), Device: device, Family: family,
	}) {
		_ = upstream.Close()
		return
	}
	s.Stats.OK.Add(1)
	g.stats.OK.Add(1)
	s.Stats.Active.Add(1)
	g.stats.Active.Add(1)
	defer func() {
		s.Stats.Active.Add(-1)
		g.stats.Active.Add(-1)
	}()
	keepAlive(conn)
	keepAlive(upstream)
	pipeHalfClose(conn, upstream)
}

func (s *Server) closeAllConns() {
	s.mu.Lock()
	victims := make([]*connSession, 0, len(s.sessions))
	for ss := range s.sessions {
		victims = append(victims, ss)
	}
	s.mu.Unlock()
	for _, ss := range victims {
		ss.close()
	}
}

// pipeHalfClose - двунаправленная передача с TCP half-close: EOF в
// одном направлении закрывает только запись counterpart'а, чтение в
// обратную сторону продолжается до его EOF (иначе FIN клиента обрывал
// бы ещё идущий ответ).
func pipeHalfClose(client, upstream net.Conn) {
	var wg sync.WaitGroup
	var closeOnce sync.Once
	closeBoth := func() {
		closeOnce.Do(func() {
			_ = client.Close()
			_ = upstream.Close()
		})
	}
	wg.Add(2)
	go func() {
		defer wg.Done()
		if _, err := io.Copy(upstream, client); err != nil {
			closeBoth()
			return
		}
		closeWrite(upstream)
	}()
	go func() {
		defer wg.Done()
		if _, err := io.Copy(client, upstream); err != nil {
			closeBoth()
			return
		}
		closeWrite(client)
	}()
	wg.Wait()
}

func closeWrite(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
		return
	}
	_ = c.Close()
}

// keepAlive - обнаружение мёртвого пира без явного idle-таймаута: TCP
// сам заметит разорванное соединение (долгие простаивающие сессии не рвём).
func keepAlive(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(2 * time.Minute)
	}
}

func netipAddrPort(addr net.Addr) (netip.AddrPort, bool) {
	if tcp, ok := addr.(*net.TCPAddr); ok {
		if ipAddr, ok := netip.AddrFromSlice(tcp.IP); ok {
			return netip.AddrPortFrom(ipAddr.Unmap(), uint16(tcp.Port)), true
		}
	}
	return netip.AddrPort{}, false
}

// isLocalAddr - адрес принадлежит самому роутеру (один syscall на
// соединение: соединения редки и коротки по отношению к простоям).
func isLocalAddr(addr netip.Addr) (bool, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false, err
	}
	for _, ia := range addrs {
		if ipnet, ok := ia.(*net.IPNet); ok {
			if local, ok := netip.AddrFromSlice(ipnet.IP); ok {
				if local.Unmap() == addr.Unmap() {
					return true, nil
				}
			}
		}
	}
	return false, nil
}
