package relay

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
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