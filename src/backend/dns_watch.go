package magitrickle

// Супервизор DNS-слушателей 3553 (прод-Кинетик 18-19.12.2026: слушатели
// умирали при живом API - LAN DNS стоял часами, никто их не переоткрывал).
// Проверка трёхслойная: UDP-обмен (жив ли сервис), TCP-dial (жив ли
// слушатель), TCP-обмен (жив ли апстрим) - TCP-dial успешен и при мёртвых
// апстримах, поэтому один UDP-провал не повод переоткрывать: WAN-неполадки
// иначе гоняли бы цикл переоткрытий впустую.

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"time"

	"magitrickle/constant"
	"magitrickle/utils/stackdump"

	"github.com/rs/zerolog/log"
)

const (
	dnsProbeFails     = 2 // провалов подряд до переоткрытия
	dnsRebindAttempts = 10
)

// интервал пробы - var ради тестов (реальный ритм супервизора)
var dnsProbeInterval = 5 * time.Second

// минимальный DNS-запрос A/имя a (тот же, что у пробы mawg)
var dnsProbeQuery = []byte{
	0x1a, 0x2b, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x01, 'a', 0x00, 0x00, 0x01, 0x00, 0x01,
}

func (a *App) dnsProxyAddr() string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(int(a.config.DNSProxy.Host.Port)))
}

// udpProbe - ответ любой валидной длины = сервис жив (даже SERVFAIL).
func (a *App) udpProbe() bool {
	c, err := net.DialTimeout("udp", a.dnsProxyAddr(), time.Second)
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write(dnsProbeQuery); err != nil {
		return false
	}
	buf := make([]byte, 512)
	n, err := c.Read(buf)
	return err == nil && n >= 12
}

// tcpDial - слушатель принял соединение; апстримы тут ни при чём.
func (a *App) tcpDial() bool {
	c, err := net.DialTimeout("tcp", a.dnsProxyAddr(), time.Second)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// tcpProbe - полный TCP DNS-обмен: слушатель и апстрим живы.
func (a *App) tcpProbe() bool {
	c, err := net.DialTimeout("tcp", a.dnsProxyAddr(), time.Second)
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write(dnsProbeQuery); err != nil {
		return false
	}
	buf := make([]byte, 512)
	n, err := c.Read(buf)
	// минимум - 2 байта длины; живой ответ (12+) надёжнее
	return err == nil && n >= 14
}

// watchDNSListeners - переоткрывает слушатели при потере. Решение по
// трёхслойной пробе: UDP жив - всё в порядке; UDP мёртв и TCP-dial не
// отвечает - слушатели погибли; UDP мёртв, но TCP-обмен прошёл - мёртв
// именно UDP-слушатель (апстрим доказанно жив); UDP мёртв, TCP-dial есть,
// обмена нет - мёртв апстрим, слушателей не трогаем (клин обработки
// чинит self-watchdog записи и рестарт от mawg).
func (a *App) watchDNSListeners(ctx context.Context, errChan chan error) {
	failStreak := 0
	ticker := time.NewTicker(dnsProbeInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if a.udpProbe() {
			failStreak = 0
			continue
		}
		failStreak++
		tcpUp, tcpDNS := a.tcpDial(), a.tcpProbe()
		if !tcpUp || tcpDNS {
			if failStreak < dnsProbeFails {
				continue
			}
			failStreak = 0
			gen := a.dnsListenerGen.Add(1)
			path, err := stackdump.WriteFile(constant.StackDumpPath,
				fmt.Sprintf("dns listeners dead, reopen #%d", gen))
			if err != nil {
				log.Error().Err(err).Msg("failed to write goroutine dump before dns reopen")
			} else {
				log.Warn().Str("path", path).Int64("gen", gen).Msg("goroutine dump written before dns reopen")
			}
			log.Warn().Int64("gen", gen).Bool("tcp_listener", tcpUp).Msg("dns listeners dead, reopening")
			a.dnsMITM.CloseListeners()
			a.spawnDNSListener(ctx, "udp", errChan)
			a.spawnDNSListener(ctx, "tcp", errChan)
		}
		// ветка tcpUp && !tcpDNS: UDP-провал при сомнительном апстриме -
		// ждём, счётчик не сбрасываем
	}
}

// spawnDNSListener - запуск цикла слушателя с ретраями bind: старый сокет
// освобождается до секунды (accept/read дедлайны), сразу после
// CloseListeners порт может быть занят. Все ретраи исчерпаны - честная
// смерть через errChan: главный цикл выйдет, демон поднимет init/mawg.
func (a *App) spawnDNSListener(ctx context.Context, network string, errChan chan error) {
	go func() {
		addr := fmt.Sprintf("%s:%d", a.config.DNSProxy.Host.Address, a.config.DNSProxy.Host.Port)
		var lastErr error
		for i := 0; i < dnsRebindAttempts; i++ {
			var err error
			if network == "udp" {
				var ua *net.UDPAddr
				ua, err = net.ResolveUDPAddr("udp", addr)
				if err == nil {
					err = a.dnsMITM.ListenUDP(ctx, ua)
				}
			} else {
				var ta *net.TCPAddr
				ta, err = net.ResolveTCPAddr("tcp", addr)
				if err == nil {
					err = a.dnsMITM.ListenTCP(ctx, ta)
				}
			}
			if err == nil || ctx.Err() != nil {
				return
			}
			lastErr = err
			time.Sleep(time.Second)
		}
		select {
		case errChan <- fmt.Errorf("dns %s listener: %v", network, lastErr):
		case <-ctx.Done():
		}
	}()
}
