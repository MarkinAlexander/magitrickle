package magitrickle

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"magitrickle/api"
	"magitrickle/models"
	"magitrickle/utils/dnsMITMProxy"
	"magitrickle/utils/iptables"
	"magitrickle/utils/netfilterTools"
	"magitrickle/utils/recordsCache"

	"github.com/rs/zerolog/log"

	"github.com/rs/zerolog"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
)

// addrList - адреса списка серверов: plain -> host:port, DoT/DoH ->
// полный URI как в конфиге (схему разбирает сам прокси).
func addrList(servers []models.AppConfigDNSProxyServer) []string {
	addrs := make([]string, 0, len(servers))
	for _, u := range servers {
		if u.Address == "" {
			continue
		}
		if strings.Contains(u.Address, "://") {
			addrs = append(addrs, u.Address)
			continue
		}
		addrs = append(addrs, net.JoinHostPort(u.Address, strconv.Itoa(int(u.Port))))
	}
	return addrs
}

// dnsUpstreamAddrs - адреса эффективного списка апстримов: plain -> host:port,
// DoT/DoH -> полный URI как в конфиге (схему разбирает сам прокси).
func dnsUpstreamAddrs(c models.AppConfigDNSProxy) []string {
	return addrList(c.UpstreamList())
}

// dnsHostPairs - статические hosts из модели конфига (rev21).
func dnsHostPairs(c models.AppConfigDNSProxy) []dnsMITMProxy.HostPair {
	out := make([]dnsMITMProxy.HostPair, 0, len(c.Hosts))
	for _, h := range c.Hosts {
		out = append(out, dnsMITMProxy.HostPair{Name: h.Name, Address: h.Address})
	}
	return out
}

// dnsZoneRoutes - таблица зон для прокси (rev13): модель конфига ->
// маршруты зон с адресами их апстримов.
func dnsZoneRoutes(c models.AppConfigDNSProxy) []dnsMITMProxy.ZoneRoute {
	if len(c.Zones) == 0 {
		return nil
	}
	routes := make([]dnsMITMProxy.ZoneRoute, 0, len(c.Zones))
	for _, z := range c.Zones {
		if z.Zone == "" {
			continue
		}
		routes = append(routes, dnsMITMProxy.ZoneRoute{
			Zone:          z.Zone,
			UpstreamAddrs: addrList(z.Upstreams),
			FallbackOpen:  z.FallbackOpen,
		})
	}
	return routes
}

// dnsHealthConfig - политика зондов апстримов из модели конфига.
func dnsHealthConfig(h models.AppConfigDNSProxyHealth) dnsMITMProxy.UpstreamHealth {
	return dnsMITMProxy.UpstreamHealth{
		Enabled:       h.Enabled,
		Interval:      h.Interval,
		Timeout:       h.Timeout,
		FailCycles:    h.FailCycles,
		RestoreCycles: h.RestoreCycles,
		RestoreGap:    h.RestoreGap,
	}
}

// Start запускает приложение (ядро)
func (a *App) Start(ctx context.Context) (err error) {
	if !a.enabled.CompareAndSwap(false, true) {
		return ErrAlreadyRunning
	}
	defer a.enabled.Store(false)

	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "panic: %v\n%s\n", r, debug.Stack())
			err = errors.New(fmt.Sprintf("panic: %v", r))
		}
	}()

	a.setupLogging()

	a.dnsMITM = dnsMITMProxy.NewDNSMITMProxy(
		dnsUpstreamAddrs(a.config.DNSProxy),
		a.config.DNSProxy.MaxIdleConns,
		a.config.DNSProxy.MaxConcurrent,
		a.config.DNSProxy.Timeout,
		dnsHealthConfig(a.config.DNSProxy.Health),
	)
	// стартовая таблица зон - до StartHealthWorker (воркеры зонных
	// менеджеров возьмут контекст оттуда)
	a.dnsMITM.UpdateZones(dnsZoneRoutes(a.config.DNSProxy), dnsHealthConfig(a.config.DNSProxy.Health))
	// стартовая таблица статических hosts (rev21) - до StartHealthWorker
	a.dnsMITM.UpdateHosts(dnsHostPairs(a.config.DNSProxy))
	a.dnsMITM.RequestHook = a.dnsRequestHook
	a.dnsMITM.ResponseHook = a.dnsResponseHook
	defer func() {
		if a.dnsMITM != nil {
			_ = a.dnsMITM.Close()
		}
	}()

	a.recordsCache = recordsCache.New()
	a.recordsCache.StartCleanup(ctx, 30*time.Second)

	nfh, err := netfilterTools.New(a.config.Netfilter.IPTables.ChainPrefix, a.config.Netfilter.IPSet.TablePrefix, a.config.Netfilter.DisableIPv4, a.config.Netfilter.DisableIPv6, a.config.Netfilter.StartMarkTableIndex)
	if err != nil {
		return fmt.Errorf("netfilter helper init fail: %w", err)
	}
	a.nfHelper = nfh

	// Native Relay: сервер и таблицы резолвера. Listener'ы поднимаются
	// syncRelay только для групп с активным IP Override; при выключенной
	// функции - ни listener'ов, ни фоновых циклов (ТЗ §21). Остановка -
	// после снятия правил перехвата (LIFO defer'ов ниже).
	a.startRelay()
	defer a.relayStopAll()

	for _, ipt := range []*iptables.IPTables{a.nfHelper.IPTables4, a.nfHelper.IPTables6} {
		if ipt == nil {
			continue
		}
		ipt.RegisterChainPatch("filter", "INPUT")
		ipt.RegisterChainPatch("filter", "FORWARD")
		ipt.RegisterChainPatch("mangle", "PREROUTING")
		// OUTPUT - router-originated traffic, classified through the owned
		// shared chain so relay sockets can skip MT classification.
		ipt.RegisterChainPatch("mangle", "OUTPUT")
		ipt.RegisterChainPatch("nat", "PREROUTING")
		ipt.RegisterChainPatch("nat", "POSTROUTING")
	}

	// Чистка протухших relay-соединений - гигиена, а не условие старта:
	// на ядрах без conntrack-netlink (стоковый OpenWrt без
	// kmod-nf-conntrack-netlink) дамп отдаёт EINVAL, фатальсть здесь
	// валала демон в crash-loop целиком (живой кейс owrt 24.10,
	// 16.12.2026). Старые флаки умрут таймаутами сами.
	if err := a.nfHelper.DeleteRelayConntrack(a.nfHelper.StartIdx); err != nil {
		log.Warn().Err(err).Msg("failed to remove stale relay connections before firewall cleanup, continuing")
	}
	// грязные цепочки после kill -9 и гонка с чужими писателями фаервола
	// (ndm, каскадные хуки mawg) не должны убивать демон на старте:
	// init-скрипт поднимает его один раз, умерший на старте демон = LAN
	// DNS стоит до ручного вмешательства (прод-Кинетик 18.12.2026).
	// Остатки схлопывают повторные коммиты желаний и reconcile.
	if err := a.nfHelper.CleanIPTables(); err != nil {
		log.Error().Err(err).Msg("failed to clear iptables at start, continuing with stale chains")
	}

	linkUpdateChannel, linkUpdateDone, err := subscribeLinkUpdates()
	if err != nil {
		return err
	}
	defer close(linkUpdateDone)

	addrUpdateChannel, addrUpdateDone, err := subscribeAddrUpdates()
	if err != nil {
		return err
	}
	defer close(addrUpdateDone)

	newCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	errChan := make(chan error)

	// зонды-канарейки апстримов (46-док §3): живут на новом контексте -
	// гаснут вместе с ядром
	a.dnsMITM.StartHealthWorker(newCtx)

	httpServer, err := api.SetupHTTP(a, errChan)
	if err != nil {
		return fmt.Errorf("setup http fail: %w", err)
	}
	defer httpServer.Close()

	unixServer, err := api.SetupUnixSocket(a, errChan)
	if err != nil {
		return fmt.Errorf("setup unix socket fail: %w", err)
	}
	defer unixServer.Close()

	a.startDNSListeners(newCtx, errChan)
	// супервизор 3553: слушатели не должны умирать навсегда вместе с
	// клином save-пути (прод-Кинетик 18-19.12, DNS LAN стоял часами)
	go a.watchDNSListeners(newCtx, errChan)

	linkNames, absent := resolveLinks(a.config.Link, linkExists, lanFallbackNames)
	a.nfHelper.TrustedInputInterfaces = append([]string(nil), linkNames...)
	if len(absent) > 0 {
		log.Warn().Strs("link", absent).Strs("resolved", linkNames).
			Msg("link not found in system, taking LAN addresses from fallback interface")
	}
	var interfaceAddrs []netlink.Addr
	for _, linkName := range linkNames {
		link, err := netlink.LinkByName(linkName)
		if err != nil {
			return fmt.Errorf("failed to find link %s: %w", linkName, err)
		}
		linkAddrList, err := netlink.AddrList(link, nl.FAMILY_ALL)
		if err != nil {
			return fmt.Errorf("failed to list address of interface %s: %w", linkName, err)
		}
		interfaceAddrs = append(interfaceAddrs, linkAddrList...)
	}

	if !a.config.DNSProxy.DisableRemap53 {
		a.dnsOverrider = a.nfHelper.PortRemap("DNSOR", 53, a.config.DNSProxy.Host.Port, interfaceAddrs)
		if err := a.dnsOverrider.Enable(); err != nil {
			return fmt.Errorf("failed to override DNS: %v", err)
		}
		defer func() {
			_ = a.dnsOverrider.Disable()
		}()
	}

	// Стартовый Enable групп: отказ одной группы ранее валил весь процесс
	// (return -> выход -> init-рестарт -> CleanIPTables стирал все хуки и
	// всё начиналось заново; на Кинетике ndm при загрузке ещё и стирает
	// прыжки под ногами). Теперь провал группы логируется и группа будет
	// достроена reconcile-тиком.
	a.nfMu.Lock()
	// netlink-гигиена: осиротевшие fwmark-правила и policy-таблицы прошлых
	// сессий (kill -9, сорванный teardown) аллокатор меток считает занятыми
	// навсегда, новые группы уходят вверх по диапазону. Как чистки выше -
	// гигиена, не условие старта. Живых групп ещё нет, всё диапазона чужое.
	if sweptRules, sweptTables, err := a.nfHelper.SweepStaleKernelState(nil, nil); err != nil {
		log.Warn().Err(err).Msg("failed to sweep stale netlink state at start, continuing")
	} else if sweptRules > 0 || sweptTables > 0 {
		log.Info().Int("rules", sweptRules).Int("tables", sweptTables).
			Msg("swept stale fwmark rules and policy tables at start")
	}
	var bootErrs []error
	for _, group := range a.ruleSetSnapshot() {
		if err := group.Enable(); err != nil {
			log.Error().Err(err).Str("group", group.DisplayName()).Msg("failed to enable group at start, reconcile will retry")
			bootErrs = append(bootErrs, err)
			continue
		}
		if err := group.Sync(); err != nil {
			log.Error().Err(err).Str("group", group.DisplayName()).Msg("failed to sync group at start")
			bootErrs = append(bootErrs, err)
			continue
		}
	}
	if len(bootErrs) > 0 {
		log.Warn().Int("failed_groups", len(bootErrs)).Msg("some groups failed at start; reconcile loop will repair them")
	}
	// listener'ы и таблицы резолвера relay - после включения групп
	// (восстановление IP Override после перезапуска, ТЗ §24.2.4)
	a.syncRelay()
	a.nfMu.Unlock()
	defer func() {
		a.nfMu.Lock()
		defer a.nfMu.Unlock()
		for _, group := range a.ruleSetSnapshot() {
			group := group
			retryShutdownCleanup(func() error { return group.Disable() }, time.Second, func(err error, attempt int) {
				if attempt == 1 || attempt%30 == 0 {
					log.Error().Err(err).Str("group", group.DisplayName()).Int("attempt", attempt).
						Msg("shutdown is waiting for relay interception cleanup before closing listeners")
				}
			})
		}
	}()

	go a.StartSubscriptionAutoUpdate(newCtx)

	// reconcile-тик: верификация живых хуков всех включённых групп +
	// дифф-коммит модели (см. reconcile.go). Единственный до этого
	// механизм - netfilter.d - терял события и падал на локах, из-за чего
	// группы "работали -> отваливались" без смены конфигурации.
	reconcileTicker := time.NewTicker(reconcileInterval)
	defer reconcileTicker.Stop()

	for {
		select {
		case event := <-linkUpdateChannel:
			a.handleLink(event)
		case event := <-addrUpdateChannel:
			a.handleAddr(event)
		case err := <-errChan:
			return err
		case <-reconcileTicker.C:
			a.reconcileOnce()
		case <-ctx.Done():
			return nil
		}
	}
}

// retryShutdownCleanup keeps relay listeners alive until interception and
// routing cleanup succeeds. It runs synchronously during shutdown.
//
// Вечный ретрай здесь = вечный клин: очистка идёт под nfMu, все записи
// групп висят в её очереди, а SIGTERM не завершает процесс - деферы
// после этого не выполняются, нужен только kill -9 (прод-Кинетик
// 18.12.2026: дамп стеков - горутина shutdown-петли в Disable держала
// nfMu минутами на вечно падающем коммите). Провал очистки не фатален:
// стартовая чистка и пересборка с диска схлопывают остатки.
const shutdownCleanupMaxAttempts = 5

func retryShutdownCleanup(cleanup func() error, retryInterval time.Duration, report func(error, int)) {
	attempt := 0
	for {
		if err := cleanup(); err == nil {
			return
		} else {
			attempt++
			if report != nil {
				report(err, attempt)
			}
		}
		if attempt >= shutdownCleanupMaxAttempts {
			return
		}
		time.Sleep(retryInterval)
	}
}

func (a *App) ForceCommitIPTables() error {
	a.nfMu.Lock()
	defer a.nfMu.Unlock()
	return a.forceCommitIPTablesNF()
}

// forceCommitIPTablesNF - вариант для вызовов, уже держащих nfMu
// (reconcile-тик; иначе взаимоблокировка с не-реентерабельным мьютексом).
func (a *App) forceCommitIPTablesNF() error {
	if a.nfHelper == nil {
		return nil
	}

	if a.nfHelper.IPTables4 != nil {
		err := a.nfHelper.IPTables4.Commit()
		if err != nil {
			return fmt.Errorf("failed to commit iptables rules: %w", err)
		}
	}

	if a.nfHelper.IPTables6 != nil {
		err := a.nfHelper.IPTables6.Commit()
		if err != nil {
			return fmt.Errorf("failed to commit iptables rules: %w", err)
		}
	}

	return nil
}

func (a *App) setupLogging() {
	level, ok := zerologLevelByName(a.config.LogLevel)
	if !ok {
		level = zerolog.InfoLevel
	}
	zerolog.SetGlobalLevel(level)
}
