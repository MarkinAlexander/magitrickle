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

// The policy-mark allocator stays below this bit; NAT sets it only on MT relay flows.
const relayConntrackProofFlag uint32 = 1 << 31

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
	overrideCIDRs    []string
	relayPort        int
	redirectDetached bool
	relayMark        uint32
	ovrRule4         *netlink.Rule
	ovrRule6         *netlink.Rule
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
		r.redirectDetached = true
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
	r.redirectDetached = false
	return nil
}

// DisableOverrideRedirect removes only the TCP interception jump. The
// caller keeps the listener and policy route alive if this commit fails.
func (r *IPSetToLink) DisableOverrideRedirect() error {
	r.locker.Lock()
	defer r.locker.Unlock()
	return r.disableOverrideRedirect(r.nh.IPTables4)
}

func (r *IPSetToLink) disableOverrideRedirect(ipt *iptables.IPTables) error {
	if !r.overrideActive() || r.redirectDetached || ipt == nil {
		return nil
	}
	live, err := ipt.GetCurrentRules()
	if err != nil {
		return fmt.Errorf("failed to inspect override jump: %w", err)
	}
	chain := r.chainName + "_ovr"
	jumpPresent := false
	for _, rule := range live["nat"]["PREROUTING"] {
		if len(rule) == 2 && string(rule[0]) == "-j" && string(rule[1]) == chain {
			jumpPresent = true
			break
		}
	}
	if !jumpPresent {
		if err := ipt.RegisterChainDelete("nat", chain); err != nil {
			return fmt.Errorf("failed to delete detached override chain: %w", err)
		}
		if err := ipt.Commit(); err != nil {
			return fmt.Errorf("failed to commit detached override cleanup: %w", err)
		}
		r.redirectDetached = true
		return nil
	}
	if err := ipt.Delete("nat", "PREROUTING", "-j", chain); err != nil {
		return fmt.Errorf("failed to unlink override jump: %w", err)
	}
	if err := ipt.RegisterChainDelete("nat", chain); err != nil {
		return fmt.Errorf("failed to delete override chain: %w", err)
	}
	if err := ipt.Commit(); err != nil {
		return fmt.Errorf("failed to commit override shutdown: %w", err)
	}
	r.redirectDetached = true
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

// RouteSpec - текущие марка, таблица и relay-марка группы для аудиторов
// свипа. ok=false: группа не включена, в ядре беречь нечего.
func (r *IPSetToLink) RouteSpec() (mark uint32, table int, relayMark uint32, ok bool) {
	r.locker.Lock()
	defer r.locker.Unlock()
	if !r.enabled.Load() {
		return 0, 0, 0, false
	}
	return r.mark, r.table, r.relayMark, true
}

func (r *IPSetToLink) mangleOutputChain() string {
	return r.nh.ChainPrefix + "OUTPUT"
}

func (r *IPSetToLink) ensureMangleOutputChain(ipt *iptables.IPTables) error {
	chain := r.mangleOutputChain()
	if err := ipt.RegisterChainPatch("mangle", chain); err != nil {
		return fmt.Errorf("failed to register shared OUTPUT chain: %w", err)
	}
	live, err := ipt.GetCurrentRules()
	if err != nil {
		return fmt.Errorf("failed to inspect mangle OUTPUT: %w", err)
	}
	for _, rule := range live["mangle"]["OUTPUT"] {
		if len(rule) == 2 && string(rule[0]) == "-j" && string(rule[1]) == chain {
			return nil
		}
	}
	if err := ipt.Insert("mangle", "OUTPUT", 1, "-j", chain); err != nil {
		return fmt.Errorf("failed to link shared OUTPUT chain: %w", err)
	}
	return nil
}

func (r *IPSetToLink) insertIPTablesRules(ipt *iptables.IPTables) error {
	if ipt == nil {
		return nil
	}
	if r.overrideActive() {
		port := strconv.Itoa(r.relayPort)
		proofMark := strconv.FormatUint(uint64(relayConntrackProofFlag), 10)
		proofMask := proofMark + "/" + proofMark
		guardChain := r.chainName + "_relay"
		if err := ipt.RegisterChainOverride("filter", guardChain); err != nil {
			return fmt.Errorf("failed to create relay input guard: %w", err)
		}
		if ipt.Proto() == iptables.ProtocolIPv4 {
			for _, iface := range r.nh.TrustedInputInterfaces {
				for _, cidr := range r.overrideCIDRs {
					if err := ipt.Append("filter", guardChain,
						"-i", iface, "-p", "tcp", "--dport", port,
						"-m", "mark", "--mark", strconv.Itoa(int(r.mark)),
						"-m", "connmark", "--mark", proofMask,
						"-m", "conntrack", "--ctorigdst", cidr,
						"-j", "ACCEPT"); err != nil {
						return fmt.Errorf("failed to allow redirected relay input: %w", err)
					}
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
	saveMarkRule := []string{"-m", "set", "--match-set", ipsetName, "dst", "-j", "CONNMARK", "--save-mark"}
	if r.overrideActive() {
		preserveMask := strconv.FormatUint(uint64(^relayConntrackProofFlag), 10)
		saveMarkRule = append(saveMarkRule, "--nfmask", preserveMask, "--ctmask", preserveMask)
	}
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
		saveMarkRule, // Without this rule, routing on Keenetic routers did not work; DO NOT REMOVE!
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
		Mangle Output: a single owned chain contains the group classifier jumps
		and the relay-mark RETURN rules. RETURN skips only MagiTrickle's own
		classification; later mangle OUTPUT consumers still see the packet.
		localOnly: прыжка нет вовсе - роутер вне группы («вся локалка»
		контроллера не ловит его пробы; инцидент затора 21.11), флип флага
		на пересборке группы добавляет/снимает прыжок через disable/enable.
	*/

	if !r.localOnly || (r.overrideActive() && r.relayMark != 0) {
		if err := r.ensureMangleOutputChain(ipt); err != nil {
			return err
		}
		if r.overrideActive() && r.relayMark != 0 {
			if err := ipt.Insert("mangle", r.mangleOutputChain(), 1,
				"-m", "mark", "--mark", strconv.Itoa(int(r.relayMark)), "-j", "RETURN"); err != nil {
				return fmt.Errorf("failed to add relay OUTPUT bypass: %w", err)
			}
		}
		if !r.localOnly {
			if err := ipt.Append("mangle", r.mangleOutputChain(), "-j", r.chainName); err != nil {
				return fmt.Errorf("failed to append group jump to shared OUTPUT chain: %w", err)
			}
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
		proofMark := strconv.FormatUint(uint64(relayConntrackProofFlag), 10)
		proofMask := proofMark + "/" + proofMark
		for _, iface := range r.nh.TrustedInputInterfaces {
			for _, cidr := range r.overrideCIDRs {
				match := []string{"-i", iface, "-m", "mark", "--mark", markStr, "-p", "tcp", "-d", cidr}
				markerArgs := append(append([]string(nil), match...), "-j", "CONNMARK", "--set-xmark", proofMask)
				if err := ipt.Append("nat", ovrChain, markerArgs...); err != nil {
					return fmt.Errorf("failed to mark relay redirect provenance: %w", err)
				}
				err = ipt.Append("nat", ovrChain, append(match, "-j", "REDIRECT", "--to-ports", strconv.Itoa(r.relayPort))...)
				if err != nil {
					return fmt.Errorf("failed to append override redirect rule: %w", err)
				}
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
	if r.overrideActive() && ipt.Proto() == iptables.ProtocolIPv4 {
		r.redirectDetached = false
	}
	return nil
}

func ruleHasArgs(rule iptables.Rule, args ...string) bool {
	if len(rule) != len(args) {
		return false
	}
	for i, arg := range args {
		if string(rule[i]) != arg {
			return false
		}
	}
	return true
}

func (r *IPSetToLink) deleteMangleOutputRules(ipt *iptables.IPTables) error {
	if r.localOnly && (!r.overrideActive() || r.relayMark == 0) {
		return nil
	}
	chain := r.mangleOutputChain()
	live, err := ipt.GetCurrentRules()
	if err != nil {
		return fmt.Errorf("failed to inspect shared OUTPUT chain: %w", err)
	}
	liveRules, exists := live["mangle"][chain]
	if !exists {
		return nil
	}
	if err := ipt.RegisterChainPatch("mangle", chain); err != nil {
		return fmt.Errorf("failed to register shared OUTPUT chain for cleanup: %w", err)
	}
	markRule := []string{"-m", "mark", "--mark", strconv.Itoa(int(r.relayMark)), "-j", "RETURN"}
	groupRule := []string{"-j", r.chainName}
	var errs []error
	if r.overrideActive() && r.relayMark != 0 {
		if err := ipt.Delete("mangle", chain, markRule...); err != nil {
			errs = append(errs, fmt.Errorf("failed to remove relay OUTPUT bypass: %w", err))
		}
	}
	if !r.localOnly {
		if err := ipt.Delete("mangle", chain, groupRule...); err != nil {
			errs = append(errs, fmt.Errorf("failed to remove group OUTPUT jump: %w", err))
		}
	}
	remaining := 0
	markRemoved, groupRemoved := false, false
	for _, rule := range liveRules {
		if r.overrideActive() && r.relayMark != 0 && !markRemoved && ruleHasArgs(rule, markRule...) {
			markRemoved = true
			continue
		}
		if !r.localOnly && !groupRemoved && ruleHasArgs(rule, groupRule...) {
			groupRemoved = true
			continue
		}
		remaining++
	}
	if remaining == 0 {
		for _, rule := range live["mangle"]["OUTPUT"] {
			if ruleHasArgs(rule, "-j", chain) {
				if err := ipt.Delete("mangle", "OUTPUT", "-j", chain); err != nil {
					errs = append(errs, fmt.Errorf("failed to unlink shared OUTPUT chain: %w", err))
				}
				break
			}
		}
		if err := ipt.RegisterChainDelete("mangle", chain); err != nil {
			errs = append(errs, fmt.Errorf("failed to remove shared OUTPUT chain: %w", err))
		}
	}
	return errors.Join(errs...)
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

	// Relay exclusions and router classification share one owned chain.
	if err := r.deleteMangleOutputRules(ipt); err != nil {
		errs = append(errs, err)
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
		if err := r.disableOverrideRedirect(ipt); err != nil {
			errs = append(errs, err)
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
	deleteRule := func(rule *netlink.Rule, label string) *netlink.Rule {
		if rule == nil {
			return nil
		}
		if err := netlink.RuleDel(rule); err != nil && !errors.Is(err, unix.ENOENT) {
			errs = append(errs, fmt.Errorf("error while deleting %s rule: %w", label, err))
			return rule
		}
		return nil
	}
	r.ip4Rule = deleteRule(r.ip4Rule, "ipv4")
	r.ip6Rule = deleteRule(r.ip6Rule, "ipv6")
	r.ovrRule4 = deleteRule(r.ovrRule4, "relay ipv4")
	r.ovrRule6 = deleteRule(r.ovrRule6, "relay ipv6")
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
			continue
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
			continue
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

	reserved := make(map[uint32]struct{}, len(tableMap))
	for table := range tableMap {
		if table >= 0 && uint64(table) < uint64(maxMarkExclusive) {
			reserved[uint32(table)] = struct{}{}
		}
	}
	idx, err = findFreeMark(r.startIdx, rules, r.configuredMarkRulePriorities(rules), reserved)
	if err != nil {
		return 0, fmt.Errorf("no free mark and routing table: %w", err)
	}
	return idx, nil
}

// markRulePriorities treats fwmark rules before the main-table lookup as active.
func markRulePriorities(rules []netlink.Rule) map[int]int {
	byFamily := make(map[int][]netlink.Rule)
	for _, rule := range rules {
		byFamily[rule.Family] = append(byFamily[rule.Family], rule)
	}
	priorities := make(map[int]int, len(byFamily))
	for family, familyRules := range byFamily {
		priority, mainPriority := -1, -1
		for _, rule := range familyRules {
			if rule.Priority > priority {
				priority = rule.Priority
			}
			if rule.Table == 254 && rule.Priority >= 0 && (mainPriority < 0 || rule.Priority < mainPriority) {
				mainPriority = rule.Priority
			}
		}
		if mainPriority >= 0 {
			priority = mainPriority - 1
		}
		priorities[family] = priority
	}
	return priorities
}

const (
	maxMarkExclusive        uint32 = 0x7ffffffe
	maxMarkSearchCandidates        = 4096
)

func (r *IPSetToLink) configuredMarkRulePriorities(rules []netlink.Rule) map[int]int {
	priorities := markRulePriorities(rules)
	if r.nh == nil || r.nh.IPTables4 == nil {
		delete(priorities, nl.FAMILY_V4)
	}
	if r.nh == nil || r.nh.IPTables6 == nil {
		delete(priorities, nl.FAMILY_V6)
	}
	return priorities
}

func findFreeMark(start uint32, rules []netlink.Rule, priorities map[int]int, reserved map[uint32]struct{}) (uint32, error) {
	if start == 0 {
		start = 1
	}
	if start >= maxMarkExclusive {
		return 0, fmt.Errorf("start mark %#x is outside the allocator range", start)
	}
	candidate := start
	checks := 0
	for ; candidate < maxMarkExclusive && checks < maxMarkSearchCandidates; checks++ {
		if _, tableOrGroupMark := reserved[candidate]; !tableOrGroupMark && !markConflictsWithRules(candidate, rules, priorities) {
			return candidate, nil
		}
		candidate++
	}
	if candidate >= maxMarkExclusive {
		return 0, errors.New("no free mark in the supported allocator range")
	}
	return 0, fmt.Errorf("mark search limit exceeded after %d candidate checks starting at %#x", checks, start)
}

func markMatchesExistingRule(mark uint32, rules []netlink.Rule) bool {
	return markConflictsWithRules(mark, rules, markRulePriorities(rules))
}

func markConflictsWithRules(mark uint32, rules []netlink.Rule, priorities map[int]int) bool {
	for _, rule := range rules {
		priority, familyEnabled := priorities[rule.Family]
		if !familyEnabled || rule.Priority > priority {
			continue
		}
		mask, hasMark := ruleMarkMask(rule)
		if !hasMark {
			continue
		}
		matches := mark&mask == rule.Mark&mask
		if rule.Invert {
			matches = !matches
		}
		if matches {
			return true
		}
	}
	return false
}

func ruleMarkMask(rule netlink.Rule) (uint32, bool) {
	if rule.Mask != nil {
		return *rule.Mask, true
	}
	if rule.Mark != 0 {
		return ^uint32(0), true
	}
	return 0, false
}

// getUnusedRelayMark reuses the configured mark allocator and avoids marks
// matched by existing exact or masked policy rules.
func (r *IPSetToLink) getUnusedRelayMark() (uint32, error) {
	rules, err := netlink.RuleList(nl.FAMILY_ALL)
	if err != nil {
		return 0, fmt.Errorf("error while getting rules: %w", err)
	}
	reserved := map[uint32]struct{}{r.mark: {}}
	mark, err := findFreeMark(r.startIdx, rules, r.configuredMarkRulePriorities(rules), reserved)
	if err != nil {
		return 0, fmt.Errorf("no free relay mark: %w", err)
	}
	return mark, nil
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

	// в таблицу группы должны вести только текущие марки (группы и
	// relay): схлопываем осиротевшие правила прошлых включений
	r.sweepStaleTableRules(r.mark, r.relayMark)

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

// sweepStaleTableRules - удаляет fwmark-правила, ведущие в таблицу
// группы, кроме перечисленных марок. Утечка relay-марок (слово владельца
// 17.12.2026): после рестарта демона или сорванного teardown в kernel
// остаются правила со старыми марками - распределитель считает их
// занятыми и выделяет новые, старые не схлопываются. Групповая марка
// равна номеру таблицы (getUnusedMarkAndTable), поэтому признак чужого
// правила - наша таблица с другой маркой. Чистка не валит включение:
// неудача значит лишь, что утечка останется до следующей попытки.
func (r *IPSetToLink) sweepStaleTableRules(keep ...uint32) {
	rules, err := netlink.RuleList(nl.FAMILY_ALL)
	if err != nil {
		log.Warn().Err(err).Msg("relay mark sweep: rule list failed")
		return
	}
	keepSet := make(map[uint32]bool, len(keep))
	for _, mark := range keep {
		keepSet[mark] = true
	}
	swept := 0
	for i := range rules {
		rule := rules[i]
		if rule.Table != r.table || keepSet[rule.Mark] {
			continue
		}
		if err := netlink.RuleDel(&rule); err != nil && !errors.Is(err, unix.ENOENT) {
			log.Warn().Err(err).Uint32("mark", rule.Mark).Int("table", rule.Table).
				Msg("relay mark sweep: delete failed")
			continue
		}
		swept++
	}
	if swept > 0 {
		log.Info().Int("table", r.table).Int("swept", swept).
			Msg("swept stale fwmark rules into group table")
	}
}

func (r *IPSetToLink) disable() error {
	if !r.enabled.Load() {
		return nil
	}
	// best-effort целиком: ранний выход при сбое deleteIPTablesRules
	// оставлял маршруты/fwmark-правила в ядре навсегда - аллокатор считает
	// таблицу занятой, метки уходят вверх (утечка, слово владельца
	// 17.12.2026). Сбой iptables не должен блокировать netlink-чистку:
	// iptables-остатки дошлиивают последующие коммиты желаний, у netlink
	// модели нет - здесь последний шанс.
	errs := []error{
		r.deleteIPTablesRules(r.nh.IPTables4),
		r.deleteIPTablesRules(r.nh.IPTables6),
		r.deleteIPRoute(),
		r.deleteIPRule(),
	}
	// таблица уходит целиком: снести и правила, которые указатели не
	// помнили (утечка прошлых инкарнаций)
	r.sweepStaleTableRules()
	r.enabled.Store(false)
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
	// best-effort: как в disable() - сбой iptables не отменяет netlink-чистку
	errs := []error{
		r.deleteIPTablesRules(r.nh.IPTables4),
		r.deleteIPTablesRules(r.nh.IPTables6),
		r.deleteIPRoute(),
		r.deleteIPRule(),
	}
	// восстановление после сбоя: память о правилах могла умереть вместе
	// с прошлой инкарнацией - снести всё, что ведёт в нашу таблицу
	r.sweepStaleTableRules()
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
