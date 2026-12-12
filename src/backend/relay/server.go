package relay

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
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
	id    string
	port  int
	ln    net.Listener
	stats Stats
}

// connRec - соединение в реестре для принудительного закрытия
// (shutdown, отключение группы).
type connRec struct {
	conn     net.Conn
	groupID  string
	upstream bool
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

	mu      sync.Mutex
	groups  map[string]*groupListener
	conns   map[*connRec]struct{}
	slots   chan struct{}
	loopWg  sync.WaitGroup // accept-loop'ы групп
	connWg  sync.WaitGroup // обработчики соединений
	stopped bool
}

// NewServer - сервер с дефолтами (lookupDst/dialFn - платформенные).
func NewServer(resolver DestinationResolver, route RouteProvider, logger func(format string, args ...any)) *Server {
	if logger == nil {
		logger = func(string, ...any) {}
	}
	return &Server{
		Resolver:  resolver,
		Route:     route,
		Log:       logger,
		groups:    map[string]*groupListener{},
		conns:     map[*connRec]struct{}{},
		slots:     make(chan struct{}, maxConns),
		lookupDst: originalDst,
		dialFn:    dialRouted,
	}
}

// EnsureGroup - listener группы на порту port (идемпотентно: существующий
// listener того же порта не трогает; смена порта - пересоздание).
// Запускает accept-loop группы; фоновых циклов кроме listener'ов нет.
func (s *Server) EnsureGroup(id string, port int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		return errors.New("relay остановлен")
	}
	if g, ok := s.groups[id]; ok {
		if g.port == port {
			return nil
		}
		s.closeListenerLocked(g)
		delete(s.groups, id)
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("0.0.0.0", strconv.Itoa(port)))
	if err != nil {
		return err
	}
	g := &groupListener{id: id, port: port, ln: ln}
	s.groups[id] = g
	// listener передаётся в accept loop напрямую (не через поле сервера):
	// гонки Stop/Start по s.ln нет
	s.loopWg.Add(1)
	go s.acceptLoop(g)
	return nil
}

// RemoveGroup - снять listener группы (перехват новых соединений группы
// прекращён netfilter'ом до вызова); активные соединения группы
// закрываются CloseGroupConnections.
func (s *Server) RemoveGroup(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if g, ok := s.groups[id]; ok {
		s.closeListenerLocked(g)
		delete(s.groups, id)
	}
}

// CloseGroupConnections - принудительно закрыть соединения группы
// (группа выключена/удалена/марка сменилась: старая марка может быть
// переиспользована другой группой, сохранение соединения небезопасно).
func (s *Server) CloseGroupConnections(id string) {
	s.mu.Lock()
	var victims []*connRec
	for rec := range s.conns {
		if rec.groupID == id {
			victims = append(victims, rec)
		}
	}
	s.mu.Unlock()
	for _, rec := range victims {
		_ = rec.conn.Close()
	}
}

// Stop - прекратить приём всех listener'ов и дождаться активных
// соединений в пределах shutdownTimeout; после таймаута оставшиеся
// закрываются принудительно. Вызывается при выключении IP Override и
// при shutdown демона (правила перехвата сняты до вызова - новых
// перенаправлений нет). Лок сервера во время ожидания не удерживается.
func (s *Server) Stop() {
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return
	}
	s.stopped = true
	listeners := make([]*groupListener, 0, len(s.groups))
	for _, g := range s.groups {
		listeners = append(listeners, g)
	}
	s.groups = map[string]*groupListener{}
	s.mu.Unlock()

	for _, g := range listeners {
		s.closeListenerLocked(g)
	}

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

// Status - снимок состояния relay для API: группы, порты, счётчики.
type GroupStatus struct {
	GroupID string `json:"groupId"`
	Port    int    `json:"port"`
	Active  int64  `json:"active"`
	OK      int64  `json:"ok"`
	Failed  int64  `json:"failed"`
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
	for _, g := range s.groups {
		st.Groups = append(st.Groups, GroupStatus{
			GroupID: g.id,
			Port:    g.port,
			Active:  g.stats.Active.Load(),
			OK:      g.stats.OK.Load(),
			Failed:  g.stats.Failed.Load(),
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
	for {
		conn, err := g.ln.Accept()
		if err != nil {
			return // RemoveGroup/Stop или ошибка listener'а
		}
		s.handle(g, conn)
	}
}

func (s *Server) handle(g *groupListener, conn net.Conn) {
	s.connWg.Add(1)
	go func() {
		defer s.connWg.Done()
		s.handleConn(g, conn)
	}()
}

func (s *Server) handleConn(g *groupListener, conn net.Conn) {
	defer conn.Close()
	select {
	case s.slots <- struct{}{}:
	default:
		s.Stats.Failed.Add(1)
		g.stats.Failed.Add(1)
		s.logf("relay: лимит соединений (%d), отклонено %s", maxConns, conn.RemoteAddr())
		return // предел соединений: отказать, не роняя роутер
	}
	defer func() { <-s.slots }()

	rec := &connRec{conn: conn, groupID: g.id}
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return
	}
	s.conns[rec] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.conns, rec)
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
	if isLocalAddr(original.Addr()) {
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
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	upstream, err := s.dialFn(ctx, mark, device, target.Address)
	cancel()
	if err != nil {
		s.Stats.Failed.Add(1)
		g.stats.Failed.Add(1)
		s.logf("relay: подключение к %s (марка %d, %s) не удалось: %v", target.Address, mark, device, err)
		return
	}
	s.registerUpstream(rec, upstream)
	defer s.unregisterUpstream(rec, upstream)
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

func (s *Server) registerUpstream(rec *connRec, upstream net.Conn) {
	up := &connRec{conn: upstream, groupID: rec.groupID, upstream: true}
	s.mu.Lock()
	s.conns[up] = struct{}{}
	s.mu.Unlock()
}

func (s *Server) unregisterUpstream(rec *connRec, upstream net.Conn) {
	s.mu.Lock()
	for r := range s.conns {
		if r.upstream && r.conn == upstream {
			delete(s.conns, r)
			break
		}
	}
	s.mu.Unlock()
}

func (s *Server) closeAllConns() {
	s.mu.Lock()
	victims := make([]*connRec, 0, len(s.conns))
	for rec := range s.conns {
		victims = append(victims, rec)
	}
	s.mu.Unlock()
	for _, rec := range victims {
		_ = rec.conn.Close()
	}
}

// pipeHalfClose - двунаправленная передача с TCP half-close: EOF в
// одном направлении закрывает только запись counterpart'а, чтение в
// обратную сторону продолжается до его EOF (иначе FIN клиента обрывал
// бы ещё идущий ответ).
func pipeHalfClose(client, upstream net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstream, client)
		closeWrite(upstream)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, upstream)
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
func isLocalAddr(addr netip.Addr) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false // syscall недоступен - guard не применяем
	}
	for _, ia := range addrs {
		if ipnet, ok := ia.(*net.IPNet); ok {
			if local, ok := netip.AddrFromSlice(ipnet.IP); ok {
				if local.Unmap() == addr.Unmap() {
					return true
				}
			}
		}
	}
	return false
}