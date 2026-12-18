package magitrickle

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"magitrickle/models"
	"magitrickle/utils/dnsMITMProxy"
)

// stubDNS - фейковый апстрим UDP+TCP: отвечает 12-байтовым заголовком
// на любой запрос. Без него udpProbe после переоткрытия не отвечает
// (слушатель жив, апстрим нет) и тест гонял бы переоткрытия вхолостую.
func stubDNS(t *testing.T) []string {
	t.Helper()
	header := []byte{0x1a, 0x2b, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}

	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = uc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := uc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n > 0 {
				_, _ = uc.WriteToUDP(header, from)
			}
		}
	}()

	tl, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tl.Close() })
	go func() {
		for {
			c, err := tl.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				lenBuf := make([]byte, 2)
				if _, err := io.ReadFull(c, lenBuf); err != nil {
					return
				}
				reqLen := int(lenBuf[0])<<8 | int(lenBuf[1])
				req := make([]byte, reqLen)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				out := append([]byte{0x00, byte(len(header))}, header...)
				_, _ = c.Write(out)
			}()
		}
	}()

	return []string{uc.LocalAddr().String(), tl.Addr().String()}
}

func freeUDPPort(t *testing.T) uint16 {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return uint16(c.LocalAddr().(*net.UDPAddr).Port)
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool) bool {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return cond()
}

// Смерть слушателей 3553 при живом процессе не должна быть вечной:
// супервизор сам переоткрывает их (прод-Кинетик 18-19.12.2026: LAN DNS
// стоял, пока не рестартнули демона руками).
func TestDNSWatchReopensDeadListeners(t *testing.T) {
	oldInterval := dnsProbeInterval
	dnsProbeInterval = 20 * time.Millisecond
	defer func() { dnsProbeInterval = oldInterval }()

	upstreams := stubDNS(t)
	a := &App{}
	a.config.DNSProxy.Host = models.AppConfigDNSProxyServer{Address: "127.0.0.1", Port: freeUDPPort(t)}
	a.dnsMITM = dnsMITMProxy.NewDNSMITMProxy(upstreams, 2, 4, 2*time.Second, dnsMITMProxy.UpstreamHealth{})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errChan := make(chan error, 4)
	a.spawnDNSListener(ctx, "udp", errChan)
	a.spawnDNSListener(ctx, "tcp", errChan)
	if !waitFor(t, 3*time.Second, func() bool { return a.udpProbe() && a.tcpDial() }) {
		t.Fatal("listeners did not come up")
	}

	a.dnsMITM.CloseListeners()
	if !waitFor(t, 3*time.Second, func() bool { return !a.udpProbe() && !a.tcpDial() }) {
		t.Fatal("listeners did not die after force close")
	}

	go a.watchDNSListeners(ctx, errChan)
	if !waitFor(t, 5*time.Second, func() bool { return a.udpProbe() && a.tcpDial() }) {
		t.Fatal("supervisor did not reopen dead listeners")
	}
}
