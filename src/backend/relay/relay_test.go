package relay

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"

	"magitrickle/models"
)

func TestParseSourceTarget(t *testing.T) {
	// MT-модель: цель - адрес без порта (порт сохраняется из
	// оригинального соединения); исход - IPv4 или IPv4/CIDR.
	if a, err := ParseTarget("2001:67c:4e8:f004::9"); err != nil || a.String() != "2001:67c:4e8:f004::9" {
		t.Fatalf("ipv6 target: %v %v", a, err)
	}
	if a, err := ParseTarget("149.154.167.50"); err != nil || !a.Is4() {
		t.Fatalf("ipv4 target: %v %v", a, err)
	}
	if _, err := ParseTarget("2001:db8::1::"); err == nil {
		t.Fatal("broken ipv6 accepted")
	}
	if _, err := ParseTarget(""); err == nil {
		t.Fatal("empty target accepted")
	}
	if _, err := ParseSource("149.154.160.0/20"); err != nil {
		t.Fatalf("cidr source: %v", err)
	}
	if p, err := ParseSource(" 149.154.175.100 "); err != nil || p.String() != "149.154.175.100/32" {
		t.Fatalf("bare IPv4 source: %v %v", p, err)
	}
	if _, err := ParseSource("2001:db8::1"); err == nil {
		t.Fatal("ipv6 source accepted")
	}
	if _, err := ParseSource("not-an-ip"); err == nil {
		t.Fatal("bad source accepted")
	}
}

func TestCompileRulesOrderAndOff(t *testing.T) {
	off := false
	compiled, err := CompileRules("g", []models.OverrideRule{
		{Sources: []string{"149.154.160.0/20"}, Target: "2001:67c:4e8:f004::9"},  // широкое первым
		{On: &off, Sources: []string{"149.154.167.50"}, Target: "1.1.1.1"},       // выключено...
		{Sources: []string{"149.154.167.50/32"}, Target: "2001:67c:4e8:f004::a"}, // точное вторым
	})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	// порядок сохраняется, выключенное правило пропущено
	if len(compiled) != 2 {
		t.Fatalf("disabled rule must not compile: %+v", compiled)
	}
	// первое совпадение по порядку побеждает, а не самое точное
	res := NewResolver(map[string][]CompiledRule{"g": compiled})
	got, err := res.Resolve(FlowContext{GroupID: "g", Original: netip.MustParseAddrPort("149.154.167.50:443")})
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if got.Address.Addr().String() != "2001:67c:4e8:f004::9" || got.Address.Port() != 443 {
		t.Fatalf("wrong target: %+v", got)
	}
	// группа без правил - ошибка, а не выход в WAN
	if _, err := res.Resolve(FlowContext{GroupID: "other", Original: netip.MustParseAddrPort("1.1.1.1:443")}); !errors.Is(err, ErrNoRule) {
		t.Fatalf("other group: %v", err)
	}
	if _, err := CompileRules("g", []models.OverrideRule{
		{Sources: []string{"not-an-ip"}, Target: "1.2.3.4"},
	}); err == nil {
		t.Fatal("bad source accepted")
	}
	if _, err := CompileRules("g", []models.OverrideRule{
		{Sources: []string{"1.2.3.4"}, Target: "not:an:ip"},
	}); err == nil {
		t.Fatal("bad target accepted")
	}
	if _, err := CompileRules("g", []models.OverrideRule{
		{Sources: nil, Target: "1.2.3.4"},
	}); err == nil {
		t.Fatal("empty sources accepted")
	}
}

func TestResolverSetGroupRulesPreservesOtherGroups(t *testing.T) {
	first, err := CompileRules("first", []models.OverrideRule{{Sources: []string{"149.154.175.100"}, Target: "1.1.1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	second, err := CompileRules("second", []models.OverrideRule{{Sources: []string{"149.154.175.101/32"}, Target: "1.1.1.2"}})
	if err != nil {
		t.Fatal(err)
	}
	resolver := NewResolver(map[string][]CompiledRule{"first": first})
	resolver.SetGroupRules("second", second)
	for group, tc := range map[string][2]string{"first": {"149.154.175.100:443", "1.1.1.1:443"}, "second": {"149.154.175.101:443", "1.1.1.2:443"}} {
		target, err := resolver.Resolve(FlowContext{GroupID: group, Original: netip.MustParseAddrPort(tc[0])})
		if err != nil || target.Address.String() != tc[1] {
			t.Fatalf("group %q target = %v, %v; want %s", group, target.Address, err, tc[1])
		}
	}
}

// stubResolver - детерминированный резолвер для тестов сервера.
type stubResolver struct {
	targets map[string]netip.Addr
	err     error
}

func (s stubResolver) Resolve(f FlowContext) (Target, error) {
	if s.err != nil {
		return Target{}, s.err
	}
	addr, ok := s.targets[f.Original.Addr().String()]
	if !ok {
		return Target{}, ErrNoRule
	}
	return Target{Address: netip.AddrPortFrom(addr, f.Original.Port())}, nil
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

// echoListener - эхо-сервер: соединения висят до закрытия пиром.
func echoListener(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln
}

func TestServerProxy(t *testing.T) {
	echoLn := echoListener(t)
	echoAddr, _ := netip.AddrFromSlice(echoLn.Addr().(*net.TCPAddr).IP)
	echoPort := echoLn.Addr().(*net.TCPAddr).Port

	port := freePort(t)
	srv := NewServer(stubResolver{targets: map[string]netip.Addr{
		"149.154.167.50": echoAddr.Unmap(),
	}}, func(string) (uint32, string, bool) { return 42, "wg0", true }, nil)
	// оригинальный порт = реальный порт echo-сервера (не 443): тест
	// заодно проверяет, что relay сохраняет порт оригинала, а не 443
	srv.lookupDst = func(conn net.Conn) (netip.AddrPort, error) {
		return netip.MustParseAddrPort("149.154.167.50:" + strconv.Itoa(echoPort)), nil
	}
	var gotMark uint32
	var gotDevice string
	srv.dialFn = func(ctx context.Context, mark uint32, device string, target netip.AddrPort) (net.Conn, error) {
		gotMark, gotDevice = mark, device
		return (&net.Dialer{Timeout: dialTimeout}).DialContext(ctx, "tcp", target.String())
	}
	if err := srv.EnsureGroup("group-1", port); err != nil {
		t.Fatalf("ensure group: %v", err)
	}
	defer srv.Stop()

	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("dial relay: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("echo via relay: %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo mismatch: %q", buf)
	}
	if gotMark != 42 || gotDevice != "wg0" {
		t.Fatalf("марка/интерфейс группы не дошли до dial: mark=%d device=%q", gotMark, gotDevice)
	}
	st := srv.Snapshot()
	if st.OK != 1 || st.Active != 1 {
		t.Fatalf("stats: %+v", st)
	}
	if len(st.Groups) != 1 || len(st.Groups[0].Connections) != 1 {
		t.Fatalf("active IPv4 connection missing from snapshot: %+v", st.Groups)
	}
	active := st.Groups[0].Connections[0]
	if active.Family != "ipv4" || active.Device != "wg0" || active.Original != "149.154.167.50:"+strconv.Itoa(echoPort) ||
		active.Target != netip.AddrPortFrom(echoAddr.Unmap(), uint16(echoPort)).String() {
		t.Fatalf("wrong active IPv4 connection details: %+v", active)
	}
	_ = conn.Close()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		srv.mu.Lock()
		sessions := len(srv.sessions)
		srv.mu.Unlock()
		if srv.Snapshot().Active == 0 && sessions == 0 && len(srv.slots) == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	srv.mu.Lock()
	sessions := len(srv.sessions)
	srv.mu.Unlock()
	t.Fatalf("session resources not released: active=%d sessions=%d slots=%d", srv.Snapshot().Active, sessions, len(srv.slots))
}

func TestSnapshotIncludesActiveIPv6RelayTarget(t *testing.T) {
	port := freePort(t)
	target := netip.MustParseAddr("2001:4860:4860::8888")
	srv := NewServer(stubResolver{targets: map[string]netip.Addr{
		"192.0.2.1": target,
	}}, func(string) (uint32, string, bool) { return 0x7532, "warpv6", true }, nil)
	srv.lookupDst = func(net.Conn) (netip.AddrPort, error) {
		return netip.MustParseAddrPort("192.0.2.1:443"), nil
	}
	upstream, upstreamPeer := net.Pipe()
	defer upstreamPeer.Close()
	srv.dialFn = func(context.Context, uint32, string, netip.AddrPort) (net.Conn, error) {
		return upstream, nil
	}
	if err := srv.EnsureGroup("group-1", port); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	client, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	deadline := time.Now().Add(2 * time.Second)
	for srv.Snapshot().Active == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if srv.Snapshot().Active != 1 {
		t.Fatal("relay connection did not become active")
	}

	body, err := json.Marshal(srv.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Groups []struct {
			GroupID     string `json:"groupId"`
			Connections []struct {
				Original string `json:"original"`
				Target   string `json:"target"`
				Device   string `json:"device"`
				Family   string `json:"family"`
			} `json:"connections"`
		} `json:"groups"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Groups) != 1 || got.Groups[0].GroupID != "group-1" || len(got.Groups[0].Connections) != 1 {
		t.Fatalf("active connection missing from status: %s", body)
	}
	conn := got.Groups[0].Connections[0]
	if conn.Original != "192.0.2.1:443" || conn.Target != "[2001:4860:4860::8888]:443" || conn.Device != "warpv6" || conn.Family != "ipv6" {
		t.Fatalf("wrong active IPv6 connection details: %+v", conn)
	}
}

func TestServerRejects(t *testing.T) {
	port := freePort(t)
	srv := NewServer(stubResolver{}, func(string) (uint32, string, bool) { return 0, "", true }, nil)
	srv.lookupDst = func(conn net.Conn) (netip.AddrPort, error) {
		return netip.AddrPort{}, errors.New("SO_ORIGINAL_DST unavailable")
	}
	srv.dialFn = func(ctx context.Context, mark uint32, device string, target netip.AddrPort) (net.Conn, error) {
		t.Fatal("dial must not happen for rejected connection")
		return nil, nil
	}
	if err := srv.EnsureGroup("group-1", port); err != nil {
		t.Fatalf("ensure group: %v", err)
	}
	defer srv.Stop()

	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("dial relay: %v", err)
	}
	defer conn.Close()
	// прямое соединение без NAT-перенаправления: relay отклоняет и
	// закрывает (WAN/LAN-скан не доходит до резолвера и dial'а)
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("direct connection must be closed")
	}
	if srv.Snapshot().Failed != 1 {
		t.Fatalf("failed counter: %+v", srv.Snapshot())
	}
}

func TestServerClosesConnectionWhenAtCapacity(t *testing.T) {
	echoLn := echoListener(t)
	echoAddr, _ := netip.AddrFromSlice(echoLn.Addr().(*net.TCPAddr).IP)
	echoPort := echoLn.Addr().(*net.TCPAddr).Port
	port := freePort(t)
	srv := NewServer(stubResolver{targets: map[string]netip.Addr{
		"149.154.167.50": echoAddr.Unmap(),
	}}, func(string) (uint32, string, bool) { return 1, "wg0", true }, nil)
	srv.slots = make(chan struct{}, 1)
	srv.lookupDst = func(net.Conn) (netip.AddrPort, error) {
		return netip.MustParseAddrPort("149.154.167.50:" + strconv.Itoa(echoPort)), nil
	}
	srv.dialFn = func(ctx context.Context, _ uint32, _ string, target netip.AddrPort) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", target.String())
	}
	if err := srv.EnsureGroup("group-1", port); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	first, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	deadline := time.Now().Add(2 * time.Second)
	for srv.Snapshot().Active == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if srv.Snapshot().Active != 1 {
		t.Fatal("first relay session did not occupy the only slot")
	}

	second, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	_ = second.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := second.Read(make([]byte, 1)); err == nil {
		t.Fatal("over-capacity connection was not closed")
	} else {
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			t.Fatal("over-capacity connection remained open")
		}
	}
	if srv.Snapshot().Failed != 1 {
		t.Fatalf("failed counter: %+v", srv.Snapshot())
	}
}

func TestServerNoRouteFailClosed(t *testing.T) {
	// группа без маршрутизации (интерфейс выключен): соединение
	// отклоняется, dial не выполняется - неявного выхода в WAN нет
	echoLn := echoListener(t)
	echoAddr, _ := netip.AddrFromSlice(echoLn.Addr().(*net.TCPAddr).IP)

	port := freePort(t)
	srv := NewServer(stubResolver{targets: map[string]netip.Addr{
		"149.154.167.50": echoAddr.Unmap(),
	}}, func(string) (uint32, string, bool) { return 0, "", false }, nil)
	srv.lookupDst = func(conn net.Conn) (netip.AddrPort, error) {
		return netip.MustParseAddrPort("149.154.167.50:443"), nil
	}
	srv.dialFn = func(ctx context.Context, mark uint32, device string, target netip.AddrPort) (net.Conn, error) {
		t.Fatal("dial must not happen without route")
		return nil, nil
	}
	if err := srv.EnsureGroup("group-1", port); err != nil {
		t.Fatalf("ensure group: %v", err)
	}
	defer srv.Stop()

	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("dial relay: %v", err)
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("connection must be closed without route")
	}
}

func TestServerConcurrentEnsureRemoveStop(t *testing.T) {
	srv := NewServer(stubResolver{}, func(string) (uint32, string, bool) { return 0, "", false }, nil)
	port := freePort(t)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_ = srv.EnsureGroup("group-1", port)
				srv.RemoveGroup("group-1")
			}
		}()
	}
	go func() {
		time.Sleep(5 * time.Millisecond)
		srv.Stop()
	}()
	wg.Wait()
	srv.Stop()
}

func TestServerStopCancelsDial(t *testing.T) {
	srv := NewServer(stubResolver{targets: map[string]netip.Addr{
		"149.154.167.50": netip.MustParseAddr("192.0.2.1"),
	}}, func(string) (uint32, string, bool) { return 1, "wg0", true }, nil)
	port := freePort(t)
	srv.lookupDst = func(net.Conn) (netip.AddrPort, error) {
		return netip.MustParseAddrPort("149.154.167.50:443"), nil
	}
	canceled := make(chan struct{})
	srv.dialFn = func(ctx context.Context, _ uint32, _ string, _ netip.AddrPort) (net.Conn, error) {
		<-ctx.Done()
		close(canceled)
		return nil, ctx.Err()
	}
	if err := srv.EnsureGroup("group-1", port); err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	select {
	case <-canceled:
		t.Fatal("dial canceled before Stop")
	case <-time.After(100 * time.Millisecond):
	}
	done := make(chan struct{})
	go func() {
		srv.Stop()
		close(done)
	}()
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("Stop did not cancel in-flight dial")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Stop did not return after canceling in-flight dial")
	}
	srv.Stop()
}

func TestServerRemoveGroupCancelsDial(t *testing.T) {
	srv := NewServer(stubResolver{targets: map[string]netip.Addr{"149.154.167.50": netip.MustParseAddr("192.0.2.1")}}, func(string) (uint32, string, bool) { return 1, "wg0", true }, nil)
	port := freePort(t)
	srv.lookupDst = func(net.Conn) (netip.AddrPort, error) { return netip.MustParseAddrPort("149.154.167.50:443"), nil }
	started, canceled := make(chan struct{}), make(chan struct{})
	srv.dialFn = func(ctx context.Context, _ uint32, _ string, _ netip.AddrPort) (net.Conn, error) {
		close(started)
		<-ctx.Done()
		close(canceled)
		return nil, ctx.Err()
	}
	if err := srv.EnsureGroup("group-1", port); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("dial did not start")
	}
	srv.RemoveGroup("group-1")
	srv.CloseGroupConnections("group-1")
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("group removal did not cancel dial")
	}
}

func TestServerRemoveGroupWaitsForCanceledDialHandler(t *testing.T) {
	srv := NewServer(stubResolver{targets: map[string]netip.Addr{"149.154.167.50": netip.MustParseAddr("192.0.2.1")}}, func(string) (uint32, string, bool) { return 1, "wg0", true }, nil)
	port := freePort(t)
	srv.lookupDst = func(net.Conn) (netip.AddrPort, error) { return netip.MustParseAddrPort("149.154.167.50:443"), nil }
	started, canceled, allowReturn := make(chan struct{}), make(chan struct{}), make(chan struct{}, 1)
	release := func() {
		select {
		case allowReturn <- struct{}{}:
		default:
		}
	}
	peer, dialResult := net.Pipe()
	defer peer.Close()
	srv.dialFn = func(ctx context.Context, _ uint32, _ string, _ netip.AddrPort) (net.Conn, error) {
		close(started)
		<-ctx.Done()
		close(canceled)
		<-allowReturn
		return dialResult, nil
	}
	if err := srv.EnsureGroup("group-1", port); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("dial did not start")
	}
	removed := make(chan struct{})
	go func() {
		srv.RemoveGroup("group-1")
		close(removed)
	}()
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("group removal did not cancel dial")
	}
	returnedEarly := false
	select {
	case <-removed:
		returnedEarly = true
	case <-time.After(100 * time.Millisecond):
	}
	release()
	select {
	case <-removed:
	case <-time.After(time.Second):
		t.Fatal("RemoveGroup did not wait for handler completion")
	}
	peer.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := peer.Read(make([]byte, 1)); err == nil || (!errors.Is(err, net.ErrClosed) && !errors.Is(err, io.EOF)) {
		t.Fatalf("late dial result was not closed: %v", err)
	}
	srv.mu.Lock()
	sessions := len(srv.sessions)
	srv.mu.Unlock()
	if sessions != 0 || len(srv.slots) != 0 {
		t.Fatalf("resources remain after removal: sessions=%d slots=%d", sessions, len(srv.slots))
	}
	if returnedEarly {
		t.Fatal("RemoveGroup returned before the canceled dial handler finished")
	}
}

func TestRemoveGroupWithCleanupKeepsPortReservedUntilCleanupSucceeds(t *testing.T) {
	srv := NewServer(nil, nil, nil)
	port := freePort(t)
	if err := srv.EnsureGroup("group-1", port); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	cleanupErr := errors.New("injected conntrack cleanup failure")
	portWasHeld := false
	err := srv.RemoveGroupWithCleanup("group-1", func() error {
		probe, err := net.Listen("tcp", net.JoinHostPort("0.0.0.0", strconv.Itoa(port)))
		if err == nil {
			_ = probe.Close()
			return errors.New("relay port was released before cleanup")
		}
		portWasHeld = true
		return cleanupErr
	})
	if !errors.Is(err, cleanupErr) || !portWasHeld {
		t.Fatalf("cleanup did not run with the port reserved: err=%v held=%v", err, portWasHeld)
	}
	if probe, err := net.Listen("tcp", net.JoinHostPort("0.0.0.0", strconv.Itoa(port))); err == nil {
		_ = probe.Close()
		t.Fatal("port became available after failed cleanup")
	}
	if err := srv.RemoveGroupWithCleanup("group-1", nil); err != nil {
		t.Fatalf("retry removal: %v", err)
	}
	probe, err := net.Listen("tcp", net.JoinHostPort("0.0.0.0", strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("port remained reserved after cleanup: %v", err)
	}
	_ = probe.Close()
}

func TestEnsureGroupRejectsPortChangeOutsideRuleSetLifecycle(t *testing.T) {
	srv := NewServer(nil, nil, nil)
	port := freePort(t)
	if err := srv.EnsureGroup("group-1", port); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	if err := srv.EnsureGroup("group-1", freePort(t)); err == nil {
		t.Fatal("port change bypassed the group teardown lifecycle")
	}
	status := srv.Snapshot()
	if len(status.Groups) != 1 || status.Groups[0].Port != port {
		t.Fatalf("existing listener changed after rejected port update: %+v", status)
	}
}

func TestServerClosesDialResultOnError(t *testing.T) {
	srv := NewServer(stubResolver{targets: map[string]netip.Addr{
		"149.154.167.50": netip.MustParseAddr("192.0.2.1"),
	}}, func(string) (uint32, string, bool) { return 1, "wg0", true }, nil)
	port := freePort(t)
	srv.lookupDst = func(net.Conn) (netip.AddrPort, error) {
		return netip.MustParseAddrPort("149.154.167.50:443"), nil
	}
	peer, dialResult := net.Pipe()
	defer peer.Close()
	srv.dialFn = func(context.Context, uint32, string, netip.AddrPort) (net.Conn, error) {
		return dialResult, errors.New("dial failed")
	}
	if err := srv.EnsureGroup("group-1", port); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	peer.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := peer.Read(make([]byte, 1)); err == nil || (!errors.Is(err, net.ErrClosed) && !errors.Is(err, io.EOF)) {
		t.Fatalf("dial result was not closed after dial error: %v", err)
	}
}

func TestServerStopUnblocksLongLivedConn(t *testing.T) {
	// долгоживущее соединение (никогда не закрывается само) не должно
	// вешать Stop: после shutdownTimeout оно закрывается принудительно
	echoLn := echoListener(t)
	echoAddr, _ := netip.AddrFromSlice(echoLn.Addr().(*net.TCPAddr).IP)
	echoPort := echoLn.Addr().(*net.TCPAddr).Port

	port := freePort(t)
	srv := NewServer(stubResolver{targets: map[string]netip.Addr{
		"149.154.167.50": echoAddr.Unmap(),
	}}, func(string) (uint32, string, bool) { return 1, "", true }, nil)
	srv.lookupDst = func(conn net.Conn) (netip.AddrPort, error) {
		return netip.MustParseAddrPort("149.154.167.50:" + strconv.Itoa(echoPort)), nil
	}
	srv.dialFn = func(ctx context.Context, mark uint32, device string, target netip.AddrPort) (net.Conn, error) {
		return net.Dial("tcp", target.String())
	}
	if err := srv.EnsureGroup("group-1", port); err != nil {
		t.Fatalf("ensure group: %v", err)
	}

	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("dial relay: %v", err)
	}
	defer conn.Close()
	// ждём установления соединения relay
	deadline := time.Now().Add(5 * time.Second)
	for srv.Snapshot().Active == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if srv.Snapshot().Active == 0 {
		t.Fatal("relay connection not established")
	}

	oldTimeout := shutdownTimeout
	shutdownTimeout = 300 * time.Millisecond
	defer func() { shutdownTimeout = oldTimeout }()

	done := make(chan struct{})
	go func() {
		srv.Stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop hangs on long-lived connection")
	}
}
