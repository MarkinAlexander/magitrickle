package netfilterTools

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"

	"magitrickle/utils/iptables"

	"github.com/rs/zerolog/log"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

const Blackhole = "blackhole"

type IPSetToLink struct {
	enabled atomic.Bool
	locker  sync.Mutex

	chainName string
	ifaceName string
	startIdx  uint32
	ipset     *IPSet
	srcIPSet  *IPSet
	localOnly bool
	nh        *Helper
	mark      uint32
	table     int
	ip4Rule   *netlink.Rule
	ip6Rule   *netlink.Rule
	ip4Route  [2]*netlink.Route
	ip6Route  [2]*netlink.Route

	// IP Override (ТЗ §9-§11): исходные CIDR активных правил подмены и
	// порт listener'а группы. Пустые CIDR / relayPort==0 - функция
	// выключена: правил перехвата, relay-марки и fwmark-правила нет.
	overrideCIDRs []string
	relayPort     int
	relayMark     uint32
	ovrRule4      *netlink.Rule
	ovrRule6      *netlink.Rule
}

// SetOverride настраивает IP Override группы: исходные CIDR активных
// правил подмены и порт listener'а. Вызывается ДО Enable(): марка и
// fwmark-правило relay-марки назначаются внутри Enable. Валидирует
// правила целиком (ТЗ §13: не публиковать частично применённую
// конфигурацию); пустой список выключает функцию.
func (r *IPSetToLink) SetOverride(prefixes []netip.Prefix, port int) error {
	if len(prefixes) == 0 {
		r.locker.Lock()
		defer r.locker.Unlock()
		r.overrideCIDRs, r.relayPort = nil, 0
		return nil
	}
	if port <= 0 {
		return fmt.Errorf("invalid relay port %d", port)
	}
	cidrs := make([]string, 0, len(prefixes))
	seen := make(map[string]struct{}, len(prefixes))
	for _, prefix := range prefixes {
		if !prefix.IsValid() || !prefix.Addr().Is4() {
			return fmt.Errorf("invalid override source %q", prefix)
		}
		canonical := prefix.Masked().String()
		if _, ok := seen[canonical]; ok {
			continue
		}
		seen[canonical] = struct{}{}
		cidrs = append(cidrs, canonical)
	}
	r.locker.Lock()
	defer r.locker.Unlock()
	r.overrideCIDRs = cidrs
	r.relayPort = port
	return nil
}

// overrideActive - IP Override группы включён и готов к перехвату.
func (r *IPSetToLink) overrideActive() bool {
	return len(r.overrideCIDRs) > 0 && r.relayPort > 0
}

// RelayRoute - маршрутизация исходящего сокета relay группы: выделенная
// марка (fwmark -> policy-таблица группы) и системный интерфейс
// (SO_BINDTODEVICE). ok=false - группа выключена, IP Override не
// настроен или интерфейс blackhole: relay не звонит (fail closed).
func (r *IPSetToLink) RelayRoute() (mark uint32, iface string, ok bool) {
	r.locker.Lock()
	defer r.locker.Unlock()
	if !r.enabled.Load() || r.relayMark == 0 || r.ifaceName == Blackhole {
		return 0, "", false
	}
	return r.relayMark, r.ifaceName, true
}

func (r *IPSetToLink) insertIPTablesRules(ipt *iptables.IPTables) error {
	if ipt == nil {
		return nil
	}
	if r.overrideActive() {
		port := strconv.Itoa(r.relayPort)
		guardChain := r.chainName + "_relay"
		if err := ipt.RegisterChainOverride("filter", guardChain); err != nil {
			return fmt.Errorf("failed to create relay input guard: %w", err)
		}
		if ipt.Proto() == iptables.ProtocolIPv4 {
			for _, cidr := range r.overrideCIDRs {
				if err := ipt.Append("filter", guardChain,
					"-p", "tcp", "--dport", port,
					"-m", "mark", "--mark", strconv.Itoa(int(r.mark)),
					"-m", "conntrack", "--ctorigdst", cidr,
					"-j", "ACCEPT"); err != nil {
					return fmt.Errorf("failed to allow redirected relay input: %w", err)
				}
			}
		}
		if err := ipt.Append("filter", guardChain, "-p", "tcp", "--dport", port, "-j", "DROP"); err != nil {
			return fmt.Errorf("failed to block direct relay input: %w", err)
		}
		if err := ipt.Insert("filter", "INPUT", 1, "-j", guardChain); err != nil {
			return fmt.Errorf("failed to insert relay input guard: %w", err)
		}
	}

	ipsetName := r.ipset.ipsetName
	if ipt.Proto() == iptables.ProtocolIPv4 {
		ipsetName += "_4"
	} else {
		ipsetName += "_6"
	}

	/*
		Filter Forward
	*/

	err := ipt.RegisterChainOverride("filter", r.chainName)
	if err != nil {
		return fmt.Errorf("failed to create chain: %w", err)
	}

	if r.ifaceName != Blackhole {
		err = ipt.Append("filter", r.chainName, "-o", r.ifaceName, "-m", "set", "--match-set", ipsetName, "dst", "-j", "ACCEPT")
		if err != nil {
			return fmt.Errorf("failed to fix protect for IPv4: %w", err)
		}
	}

	err = ipt.Append("filter", "FORWARD", "-j", r.chainName)
	if err != nil {
		return fmt.Errorf("failed to append rule to PREROUTING: %w", err)
	}

	/*
		Mangle Prerouting
	*/

	err = ipt.RegisterChainOverride("mangle", r.chainName)
	if err != nil {
		return fmt.Errorf("failed to create chain: %w", err)
	}

	// ограничение источников группы: первое правило возвращает пакеты с
	// чужих источников, не доходя до MARK (немаркированный пакет не уходит
	// в интерфейс группы по ip rule, поэтому filter/nat гвардить не нужно).
	// Пустой список источников = правило не ставится, группа ловит всю сеть
	if r.srcIPSet != nil {
		srcIPSetName := r.srcIPSet.ipsetName
		if ipt.Proto() == iptables.ProtocolIPv4 {
			srcIPSetName += "_4"
		} else {
			srcIPSetName += "_6"
		}
		err = ipt.Append("mangle", r.chainName, "-m", "set", "!", "--match-set", srcIPSetName, "src", "-j", "RETURN")
		if err != nil {
			return fmt.Errorf("failed to append source guard rule: %w", err)
		}
	}

	markStr := strconv.Itoa(int(r.mark))
	// Терминальный ACCEPT после save-mark (кейс 08.12): MARK нетерминален, и
	// при пересечении адресов групп (Cloudflare и др.) марку перезаписывала
	// ПОСЛЕДНЯЯ совпавшая цепочка - порядок списка работал наоборот, а после
	// одиночного ре-Enable группы её джамп уезжал в конец PREROUTING и молча
	// делал группу самой приоритетной. Первый совпавший джамп теперь ставит
	// марку и завершает обход mangle: приоритет = позиция группы в конфиге,
	// верхняя выигрывает. Цель именно ACCEPT, не RETURN: RETURN лишь выходит
	// из цепочки группы назад в PREROUTING, и пакет доходит до следующих
	// джампов (живая проверка 08.12: обе цепочки промаркировали одни и те же
	// пакеты). ACCEPT в mangle останавливает обход таблицы целиком; src-гвард
	// и REPLY-RETURN выше остаются RETURN - они должны ПРОПУСТИТЬ группу и
	// отдать пакет следующим.
	for _, iptablesArgs := range [][]string{
		{"-m", "conntrack", "--ctdir", "REPLY", "-j", "RETURN"},
		{"-m", "set", "--match-set", ipsetName, "dst", "-j", "MARK", "--set-mark", markStr},
		{"-m", "set", "--match-set", ipsetName, "dst", "-j", "CONNMARK", "--save-mark"}, // Without this rule, routing on Keenetic routers did not work; DO NOT REMOVE!
		{"-m", "set", "--match-set", ipsetName, "dst", "-j", "ACCEPT"},
	} {
		err = ipt.Append("mangle", r.chainName, iptablesArgs...)
		if err != nil {
			return fmt.Errorf("failed to append rule: %w", err)
		}
	}

	err = ipt.Append("mangle", "PREROUTING", "-j", r.chainName)
	if err != nil {
		return fmt.Errorf("failed to append rule to PREROUTING: %w", err)
	}

	/*
		Mangle Output - трафик САМОГО роутера (dns-proxy, зонды контроллера).
		Джамп в ту же цепочку (правила в ней не зависят от пути), иначе
		каждый Commit вытесняет внешние OUTPUT-джампы - DNS-каскад на
		роутерном трафике приходилось разводить руками (64-док §5).
		С source-гвардией группы трафик роутера маркируется только когда
		его адрес в src-наборе (43-док §2.5).
		localOnly: прыжка нет вовсе - роутер вне группы («вся локалка»
		контроллера не ловит его пробы; инцидент затора 21.11), флип флага
		на пересборке группы добавляет/снимает прыжок через disable/enable.
	*/

	if r.overrideActive() && r.relayMark != 0 {
		if err := ipt.Insert("mangle", "OUTPUT", 1,
			"-m", "mark", "--mark", strconv.Itoa(int(r.relayMark)), "-j", "ACCEPT"); err != nil {
			return fmt.Errorf("failed to exclude relay socket from OUTPUT classification: %w", err)
		}
	}

	if !r.localOnly {
		err = ipt.Append("mangle", "OUTPUT", "-j", r.chainName)
		if err != nil {
			return fmt.Errorf("failed to append rule to OUTPUT: %w", err)
		}
	}

	/*
		NAT Postrouting
	*/

	err = ipt.RegisterChainOverride("nat", r.chainName)
	if err != nil {
		return fmt.Errorf("failed to create chain: %w", err)
	}

	err = ipt.Append("nat", r.chainName, "-m", "set", "--match-set", ipsetName, "dst", "-j", "MASQUERADE")
	if err != nil {
		return fmt.Errorf("failed to create rule: %w", err)
	}

	err = ipt.Append("nat", "POSTROUTING", "-j", r.chainName)
	if err != nil {
		return fmt.Errorf("failed to append rule to POSTROUTING: %w", err)
	}

	/*
		NAT Prerouting - IP Override (ТЗ §10)

		REDIRECT перехвата соединений группы с активными правилами
		подмены. Джамп ставится В НАЧАЛО nat PREROUTING: на Keenetic
		REDIRECT должен исполниться до завершающих verdict цепочек NDM
		(проверено live, docs/native-relay.md). Матчи: марка победившей
		группы (классификация mangle PREROUTING уже прошла - приоритет
		и ограничения источников учтены) + исходный CIDR правила + TCP
		(UDP - этап 2). Пакеты без совпадения идут обычной маршрутизацией.
	*/
	if r.overrideActive() && ipt.Proto() == iptables.ProtocolIPv4 {
		ovrChain := r.chainName + "_ovr"
		err = ipt.RegisterChainOverride("nat", ovrChain)
		if err != nil {
			return fmt.Errorf("failed to create override chain: %w", err)
		}
		for _, cidr := range r.overrideCIDRs {
			err = ipt.Append("nat", ovrChain,
				"-m", "mark", "--mark", markStr,
				"-p", "tcp", "-d", cidr,
				"-j", "REDIRECT", "--to-ports", strconv.Itoa(r.relayPort))
			if err != nil {
				return fmt.Errorf("failed to append override redirect rule: %w", err)
			}
		}
		err = ipt.Insert("nat", "PREROUTING", 1, "-j", ovrChain)
		if err != nil {
			return fmt.Errorf("failed to insert override jump: %w", err)
		}
	}

	err = ipt.Commit()
	if err != nil {
		return fmt.Errorf("failed to commit iptables rules: %w", err)
	}
	return nil
}

func (r *IPSetToLink) deleteIPTablesRules(ipt *iptables.IPTables) error {
	if ipt == nil {
		return nil
	}
	var errs []error
	if r.overrideActive() {
		guardChain := r.chainName + "_relay"
		if err := ipt.Delete("filter", "INPUT", "-j", guardChain); err != nil {
			errs = append(errs, fmt.Errorf("failed to remove relay input guard jump: %w", err))
		}
		if err := ipt.RegisterChainDelete("filter", guardChain); err != nil {
			errs = append(errs, fmt.Errorf("failed to remove relay input guard chain: %w", err))
		}
	}

	/*
		Filter Forward
	*/

	err := ipt.RegisterChainDelete("filter", r.chainName)
	if err != nil {
		errs = append(errs, fmt.Errorf("failed to clear chain: %w", err))
	}

	err = ipt.Delete("filter", "FORWARD", "-j", r.chainName)
	if err != nil {
		errs = append(errs, fmt.Errorf("failed to unlinking chain: %w", err))
	}

	/*
		Mangle Prerouting
	*/

	err = ipt.RegisterChainDelete("mangle", r.chainName)
	if err != nil {
		errs = append(errs, fmt.Errorf("failed to delete chain: %w", err))
	}

	err = ipt.Delete("mangle", "PREROUTING", "-j", r.chainName)
	if err != nil {
		errs = append(errs, fmt.Errorf("failed to unlinking chain: %w", err))
	}

	// Mangle Output (64-док §5): зеркальный анлинк роутерного джампа
	err = ipt.Delete("mangle", "OUTPUT", "-j", r.chainName)
	if err != nil {
		errs = append(errs, fmt.Errorf("failed to unlinking chain: %w", err))
	}
	if r.relayMark != 0 {
		err = ipt.Delete("mangle", "OUTPUT", "-m", "mark", "--mark", strconv.Itoa(int(r.relayMark)), "-j", "ACCEPT")
		if err != nil {
			errs = append(errs, fmt.Errorf("failed to remove relay OUTPUT exclusion: %w", err))
		}
	}

	/*
		NAT Postrouting
	*/

	err = ipt.RegisterChainDelete("nat", r.chainName)
	if err != nil {
		errs = append(errs, fmt.Errorf("failed to delete chain: %w", err))
	}

	err = ipt.Delete("nat", "POSTROUTING", "-j", r.chainName)
	if err != nil {
		errs = append(errs, fmt.Errorf("failed to unlinking chain: %w", err))
	}

	// IP Override: анлинк и удаление перехвата (если функция была настроена)
	if r.overrideActive() && ipt.Proto() == iptables.ProtocolIPv4 {
		err = ipt.Delete("nat", "PREROUTING", "-j", r.chainName+"_ovr")
		if err != nil {
			errs = append(errs, fmt.Errorf("failed to unlinking override chain: %w", err))
		}
		err = ipt.RegisterChainDelete("nat", r.chainName+"_ovr")
		if err != nil {
			errs = append(errs, fmt.Errorf("failed to delete override chain: %w", err))
		}
	}

	err = ipt.Commit()
	if err != nil {
		errs = append(errs, fmt.Errorf("failed to commit iptables rules: %w", err))
	}
	return errors.Join(errs...)
}

func (r *IPSetToLink) insertIPRule() error {
	if r.nh.IPTables4 != nil {
		rule := netlink.NewRule()
		rule.Mark = r.mark
		rule.Table = r.table
		rule.Family = nl.FAMILY_V4
		_ = netlink.RuleDel(rule)
		err := netlink.RuleAdd(rule)
		if err != nil {
			return fmt.Errorf("error while mapping marked packages to table: %w", err)
		}
		r.ip4Rule = rule
	}

	if r.nh.IPTables6 != nil {
		rule := netlink.NewRule()
		rule.Mark = r.mark
		rule.Table = r.table
		rule.Family = nl.FAMILY_V6
		_ = netlink.RuleDel(rule)
		err := netlink.RuleAdd(rule)
		if err != nil {
			return fmt.Errorf("error while mapping marked packages to table: %w", err)
		}
		r.ip6Rule = rule
	}

	// fwmark-правило relay-марки: исходящие сокеты Native Relay
	// маршрутизируются в policy-таблицу группы своей выделенной маркой
	// (обе семьи: relay может звонить на IPv6-цели подмены)
	if r.relayMark != 0 {
		if r.nh.IPTables4 != nil {
			rule := netlink.NewRule()
			rule.Mark = r.relayMark
			rule.Table = r.table
			rule.Family = nl.FAMILY_V4
			_ = netlink.RuleDel(rule)
			if err := netlink.RuleAdd(rule); err != nil {
				return fmt.Errorf("error while mapping relay mark to table: %w", err)
			}
			r.ovrRule4 = rule
		}
		if r.nh.IPTables6 != nil {
			rule := netlink.NewRule()
			rule.Mark = r.relayMark
			rule.Table = r.table
			rule.Family = nl.FAMILY_V6
			_ = netlink.RuleDel(rule)
			if err := netlink.RuleAdd(rule); err != nil {
				return fmt.Errorf("error while mapping relay mark v6 to table: %w", err)
			}
			r.ovrRule6 = rule
		}
	}

	return nil
}

func (r *IPSetToLink) deleteIPRule() error {
	var errs []error

	if r.ip4Rule != nil {
		err := netlink.RuleDel(r.ip4Rule)
		if err != nil && !errors.Is(err, unix.ENOENT) {
			errs = append(errs, fmt.Errorf("error while deleting rule: %w", err))
		}
		r.ip4Rule = nil
	}

	if r.ip6Rule != nil {
		err := netlink.RuleDel(r.ip6Rule)
		if err != nil && !errors.Is(err, unix.ENOENT) {
			errs = append(errs, fmt.Errorf("error while deleting rule: %w", err))
		}
		r.ip6Rule = nil
	}

	for _, rule := range []*netlink.Rule{r.ovrRule4, r.ovrRule6} {
		if rule == nil {
			continue
		}
		if err := netlink.RuleDel(rule); err != nil && !errors.Is(err, unix.ENOENT) {
			errs = append(errs, fmt.Errorf("error while deleting relay rule: %w", err))
		}
	}
	r.ovrRule4, r.ovrRule6 = nil, nil

	return errors.Join(errs...)
}

func (r *IPSetToLink) insertIPRoute() error {
	if r.nh.IPTables4 != nil {
		route := &netlink.Route{
			Priority: 20,
			Dst:      &net.IPNet{IP: []byte{0, 0, 0, 0}, Mask: []byte{0, 0, 0, 0}},
			Table:    r.table,
			Type:     unix.RTN_BLACKHOLE,
			Family:   nl.FAMILY_V4,
		}
		if err := netlink.RouteAdd(route); err != nil && !errors.Is(err, unix.EEXIST) {
			return fmt.Errorf("error while adding ipv4 blackhole route: %w", err)
		}
		r.ip4Route[0] = route
	}

	if r.nh.IPTables6 != nil {
		route := &netlink.Route{
			Priority: 20,
			Dst:      &net.IPNet{IP: []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, Mask: []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
			Table:    r.table,
			Type:     unix.RTN_BLACKHOLE,
			Family:   nl.FAMILY_V6,
		}
		if err := netlink.RouteAdd(route); err != nil && !errors.Is(err, unix.EEXIST) {
			return fmt.Errorf("error while adding ipv6 blackhole route: %w", err)
		}
		r.ip6Route[0] = route
	}

	if r.ifaceName == Blackhole {
		return nil
	}

	iface, err := netlink.LinkByName(r.ifaceName)
	if err != nil {
		if errors.As(err, &netlink.LinkNotFoundError{}) {
			log.Warn().Str("iface", r.ifaceName).Msg("interface not found, it can be catched later")
			return nil
		}
		return fmt.Errorf("error while getting interface: %w", err)
	}
	if iface.Attrs().Flags&net.FlagUp == 0 {
		log.Warn().Str("iface", r.ifaceName).Msg("interface is down")
		return nil
	}

	var errs []error
	if r.nh.IPTables4 != nil {
		r.ip4Route[1], err = r.updateIfaceRoute(iface, nl.FAMILY_V4, r.ip4Route[1])
		errs = append(errs, err)
	}
	if r.nh.IPTables6 != nil {
		r.ip6Route[1], err = r.updateIfaceRoute(iface, nl.FAMILY_V6, r.ip6Route[1])
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (r *IPSetToLink) updateIfaceRoute(iface netlink.Link, family int, current *netlink.Route) (*netlink.Route, error) {
	ipLen := net.IPv4len
	if family == nl.FAMILY_V6 {
		ipLen = net.IPv6len
	}

	route := &netlink.Route{
		Priority:  10,
		LinkIndex: iface.Attrs().Index,
		Table:     r.table,
		Family:    family,
		Dst:       &net.IPNet{IP: make(net.IP, ipLen), Mask: make(net.IPMask, ipLen)},
	}

	if iface.Attrs().Flags&net.FlagPointToPoint == 0 {
		gateway, err := getGwFromIface(iface, family)
		if err != nil {
			log.Warn().Str("iface", r.ifaceName).Err(err).Int("family", family).Msg("gateway not found")
		} else {
			route.Gw = gateway
		}
	}

	deleted := false
	if current != nil {
		if route.Gw != nil && route.Gw.Equal(current.Gw) {
			return current, nil
		}
		if route.Gw != nil {
			if err := netlink.RouteDel(current); err != nil && !errors.Is(err, unix.ESRCH) {
				return current, fmt.Errorf("error deleting iface route: %w", err)
			}
			deleted = true
		}
	}

	if err := netlink.RouteAdd(route); err != nil {
		if errors.Is(err, unix.ENODEV) {
			log.Warn().Str("iface", r.ifaceName).Int("family", family).Msg("interface not ready for this IP family, skipping route")
			if deleted {
				return nil, nil
			}
			return current, nil
		}
		if !errors.Is(err, unix.EEXIST) {
			return nil, fmt.Errorf("error adding iface route: %w", err)
		}
	}
	return route, nil
}

func getGwFromIface(iface netlink.Link, family int) (net.IP, error) {
	routes, err := netlink.RouteListFiltered(family, &netlink.Route{
		LinkIndex: iface.Attrs().Index,
	}, netlink.RT_FILTER_OIF)
	if err != nil {
		return nil, err
	}
	for _, route := range routes {
		if route.Gw != nil {
			return route.Gw, nil
		}
	}
	return nil, fmt.Errorf("no gateway found for interface %s", iface.Attrs().Name)
}

func (r *IPSetToLink) deleteIPRoute() error {
	errs := make([]error, 0)

	for i := 1; i >= 0; i-- {
		if r.ip4Route[i] == nil {
			continue
		}
		err := netlink.RouteDel(r.ip4Route[i])
		if err != nil && !errors.Is(err, unix.ESRCH) {
			errs = append(errs, fmt.Errorf("error while deleting route: %w", err))
		}
		r.ip4Route[i] = nil
	}

	for i := 1; i >= 0; i-- {
		if r.ip6Route[i] == nil {
			continue
		}
		err := netlink.RouteDel(r.ip6Route[i])
		if err != nil && !errors.Is(err, unix.ESRCH) {
			errs = append(errs, fmt.Errorf("error while deleting route: %w", err))
		}
		r.ip6Route[i] = nil
	}

	return errors.Join(errs...)
}

func (r *IPSetToLink) getUnusedMarkAndTable() (idx uint32, err error) {
	// Find unused mark and table
	tableMap := map[int]struct{}{0: {}, 253: {}, 254: {}, 255: {}}

	rules, err := netlink.RuleList(nl.FAMILY_ALL)
	if err != nil {
		return 0, fmt.Errorf("error while getting rules: %w", err)
	}
	for _, rule := range rules {
		tableMap[rule.Table] = struct{}{}
	}

	routes, err := netlink.RouteListFiltered(nl.FAMILY_ALL, &netlink.Route{}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return 0, fmt.Errorf("error while getting routes: %w", err)
	}
	for _, route := range routes {
		tableMap[route.Table] = struct{}{}
	}

	for idx = r.startIdx; idx < 0x7ffffffe; idx++ {
		_, tableExists := tableMap[int(idx)]
		if !tableExists && !markMatchesExistingRule(idx, rules) {
			return idx, nil
		}
	}
	return 0, errors.New("no free mark and routing table")
}

func markMatchesExistingRule(mark uint32, rules []netlink.Rule) bool {
	for _, rule := range rules {
		mask := ^uint32(0)
		if rule.Mask != nil {
			mask = *rule.Mask
		}
		if mark&mask == rule.Mark&mask {
			return true
		}
	}
	return false
}

// getUnusedRelayMark reuses the configured mark allocator and avoids marks
// matched by existing exact or masked policy rules.
func (r *IPSetToLink) getUnusedRelayMark() (uint32, error) {
	rules, err := netlink.RuleList(nl.FAMILY_ALL)
	if err != nil {
		return 0, fmt.Errorf("error while getting rules: %w", err)
	}
	for mark := r.startIdx; mark < 0x7ffffffe; mark++ {
		if mark != r.mark && !markMatchesExistingRule(mark, rules) {
			return mark, nil
		}
	}
	return 0, errors.New("no free relay mark")
}

func (r *IPSetToLink) enable() error {
	if !r.enabled.CompareAndSwap(false, true) {
		return nil
	}

	var err error
	idx, err := r.getUnusedMarkAndTable()
	if err != nil {
		return err
	}
	r.mark, r.table = idx, int(idx)

	// IP Override: отдельная свободная марка relay-сокета и fwmark-правило
	// в policy-таблицу группы. OUTPUT исключает только этот точный mark.
	if r.overrideActive() {
		relayMark, err := r.getUnusedRelayMark()
		if err != nil {
			return err
		}
		r.relayMark = relayMark
	}

	err = r.insertIPRule()
	if err != nil {
		return err
	}

	err = r.insertIPRoute()
	if err != nil {
		return err
	}

	err = r.insertIPTablesRules(r.nh.IPTables4)
	if err != nil {
		return err
	}

	err = r.insertIPTablesRules(r.nh.IPTables6)
	if err != nil {
		return err
	}

	return nil
}

func (r *IPSetToLink) Enable() error {
	r.locker.Lock()
	defer r.locker.Unlock()

	err := r.enable()
	if err != nil {
		r.disable()
	} else {
		log.Debug().
			Int("table", r.table).
			Int("mark", int(r.mark)).
			Msg("using ip table and mark")
	}

	return err
}

func (r *IPSetToLink) disable() error {
	if !r.enabled.Load() {
		return nil
	}
	defer r.enabled.Store(false)

	var errs []error
	errs = append(errs, r.deleteIPRoute())
	errs = append(errs, r.deleteIPRule())
	errs = append(errs, r.deleteIPTablesRules(r.nh.IPTables4))
	errs = append(errs, r.deleteIPTablesRules(r.nh.IPTables6))
	return errors.Join(errs...)
}

func (r *IPSetToLink) Disable() error {
	r.locker.Lock()
	defer r.locker.Unlock()

	return r.disable()
}

func (r *IPSetToLink) ClearIfDisabled() error {
	r.locker.Lock()
	defer r.locker.Unlock()

	if r.enabled.Load() {
		return nil
	}

	var errs []error
	errs = append(errs, r.deleteIPRoute())
	errs = append(errs, r.deleteIPRule())
	errs = append(errs, r.deleteIPTablesRules(r.nh.IPTables4))
	errs = append(errs, r.deleteIPTablesRules(r.nh.IPTables6))
	return errors.Join(errs...)
}

func (r *IPSetToLink) LinkUpHook(event netlink.LinkUpdate) error {
	r.locker.Lock()
	defer r.locker.Unlock()

	if !r.enabled.Load() || event.Link.Attrs().Name != r.ifaceName {
		return nil
	}

	var errs []error
	errs = append(errs, r.insertIPRoute())
	return errors.Join(errs...)
}

func (r *IPSetToLink) AddrChangeHook(event netlink.AddrUpdate) error {
	r.locker.Lock()
	defer r.locker.Unlock()

	if !r.enabled.Load() || r.ifaceName == Blackhole {
		return nil
	}

	iface, err := netlink.LinkByName(r.ifaceName)
	if err != nil {
		return fmt.Errorf("error while getting interface: %w", err)
	}
	if iface.Attrs().Index != event.LinkIndex {
		return nil
	}

	var errs []error
	if r.nh.IPTables4 != nil {
		r.ip4Route[1], err = r.updateIfaceRoute(iface, nl.FAMILY_V4, r.ip4Route[1])
		errs = append(errs, err)
	}
	if r.nh.IPTables6 != nil {
		r.ip6Route[1], err = r.updateIfaceRoute(iface, nl.FAMILY_V6, r.ip6Route[1])
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (nh *Helper) IPSetToLink(name string, ifaceName string, ipset *IPSet, srcIPSet *IPSet, localOnly bool) *IPSetToLink {
	return &IPSetToLink{
		nh:        nh,
		chainName: nh.ChainPrefix + name,
		ifaceName: ifaceName,
		ipset:     ipset,
		srcIPSet:  srcIPSet,
		localOnly: localOnly,
		startIdx:  nh.StartIdx,
	}
}
