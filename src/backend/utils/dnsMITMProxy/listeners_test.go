package dnsMITMProxy

import (
	"context"
	"net"
	"testing"
	"time"
)

// Форс-закрытие слушателя супервизором обязано вывести цикл из Accept/Read:
// раньше цикл крутился вхолостую на мёртвом сокете до конца процесса.
func TestListenerLoopsExitOnForceClose(t *testing.T) {
	p := NewDNSMITMProxy([]string{"127.0.0.1:53"}, 2, 4, time.Second, UpstreamHealth{})
	ctx := context.Background()

	tcpDone := make(chan error, 1)
	go func() {
		tcpDone <- p.ListenTCP(ctx, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	}()
	udpDone := make(chan error, 1)
	go func() {
		udpDone <- p.ListenUDP(ctx, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	}()

	// дать циклам забиндиться и встать в accept/read
	time.Sleep(200 * time.Millisecond)

	p.CloseListeners()
	for name, done := range map[string]chan error{"tcp": tcpDone, "udp": udpDone} {
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatalf("%s listener loop did not exit on force close", name)
		}
	}
}
