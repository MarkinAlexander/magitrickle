package magitrickle

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"magitrickle/models"
	"magitrickle/relay"
	"magitrickle/rulesets"
	"magitrickle/utils/intID"
	"magitrickle/utils/netfilterTools"

	"github.com/rs/zerolog/log"
	"github.com/vishvananda/netlink"
)

type RuleSet struct {
	spec rulesets.Spec

	// specFingerprint - отпечаток spec на момент сборки (specFingerprint
	// в subscriptions.go): база инкрементальной пересборки подписок,
	// чтобы не трогать хуки неизменивших групп.
	specFingerprintStr string

	enabled        atomic.Bool
	disablePending atomic.Bool
	applyFailed    atomic.Bool
	lastApplyError atomic.Value // string
	locker         sync.Mutex

	app              *App
	ipset            *netfilterTools.IPSet
	srcIPSet         *netfilterTools.IPSet
	ipsetToLink      *netfilterTools.IPSetToLink
	compiledOverride []relay.CompiledRule
	relayRoute       atomic.Pointer[relayRouteSnapshot]
}

type relayRouteSnapshot struct {
	mark   uint32
	device string
}

func (g *RuleSet) specFingerprint() string {
	return g.specFingerprintStr
}

// parseSourceSubnets разбирает элемент списка источников группы: одиночный
// IP или CIDR, v4 и v6
func parseSourceSubnets(src string) ([]netfilterTools.IPv4Subnet, []netfilterTools.IPv6Subnet, error) {
	if strings.Contains(src, ":") {
		ip, ipNet, err := net.ParseCIDR(src)
		if err != nil {
			ip = net.ParseIP(src)
			if ip == nil {
				return nil, nil, fmt.Errorf("not an IPv6 address or CIDR")
			}
			ipNet = &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}
		}
		ones, bits := ipNet.Mask.Size()
		if bits != 128 || ones > 128 {
			return nil, nil, fmt.Errorf("not an IPv6 CIDR")
		}
		var addr [16]byte
		copy(addr[:], ipNet.IP.Mask(ipNet.Mask).To16())
		return nil, []netfilterTools.IPv6Subnet{{Address: addr, CIDR: uint8(ones)}}, nil
	}
	ip, ipNet, err := net.ParseCIDR(src)
	if err != nil {
		ip = net.ParseIP(src)
		if ip == nil {
			return nil, nil, fmt.Errorf("not an IPv4 address or CIDR")
		}
		ipNet = &net.IPNet{IP: ip.To4(), Mask: net.CIDRMask(32, 32)}
	}
	ones, bits := ipNet.Mask.Size()
	if bits != 32 || ones > 32 {
		return nil, nil, fmt.Errorf("not an IPv4 CIDR")
	}
	var addr [4]byte
	copy(addr[:], ipNet.IP.Mask(ipNet.Mask).To4())
	return []netfilterTools.IPv4Subnet{{Address: addr, CIDR: uint8(ones)}}, nil, nil
}

func (g *RuleSet) Enabled() bool {
	return g.enabled.Load()
}

func newRuleSet(spec rulesets.Spec, app *App) (*RuleSet, error) {
	return &RuleSet{
		spec:               spec,
		specFingerprintStr: specFingerprint(spec),
		app:                app,
	}, nil
}

func NewRuleSet(spec rulesets.Spec, app *App) (*RuleSet, error) {
	return newRuleSet(spec, app)
}

func (g *RuleSet) Model() *models.Group {
	return g.spec.Model
}

func (g *RuleSet) IDValue() intID.ID {
	if g.spec.Model != nil {
		return g.spec.Model.ID
	}
	return g.spec.ID
}

func (g *RuleSet) RuntimeKey() string {
	return g.spec.RuntimeKey
}

func (g *RuleSet) DisplayName() string {
	if g.spec.Model != nil {
		return g.spec.Model.Name
	}
	return g.spec.Name
}

func (g *RuleSet) RouteInterface() string {
	if g.spec.Model != nil {
		return g.spec.Model.Interface
	}
	return g.spec.Interface
}

func (g *RuleSet) RuleModels() []*models.Rule {
	if g.spec.Model != nil {
		return g.spec.Model.Rules
	}
	return g.spec.Rules
}

func (g *RuleSet) ConfiguredEnabled() bool {
	if g.spec.Model != nil {
		return g.spec.Model.Enable
	}
	return g.spec.Enable
}

func (g *RuleSet) NeedsReconcile() bool {
	return g.ConfiguredEnabled() && g.applyFailed.Load()
}

func (g *RuleSet) LastApplyError() string {
	if value := g.lastApplyError.Load(); value != nil {
		return value.(string)
	}
	return ""
}

func (g *RuleSet) recordApplyError(err error) {
	if err == nil {
		g.lastApplyError.Store("")
		g.applyFailed.Store(false)
		return
	}
	g.lastApplyError.Store(err.Error())
	g.applyFailed.Store(true)
}

// OverrideActive - IP Override включён и есть хотя бы одно активное
// правило (Enabled без правил = функция выключена: ни listener'ов, ни
// перехвата). Используется enable(), syncRelay и reconcile-верификацией.
func (g *RuleSet) OverrideActive() bool {
	m := g.spec.Model
	if g.disablePending.Load() || !g.Enabled() || !g.ConfiguredEnabled() || m == nil || m.IpOverride == nil || !m.IpOverride.Enabled {
		return false
	}
	for _, rule := range m.IpOverride.Rules {
		if rule.RuleOn() && len(rule.Sources) > 0 {
			return true
		}
	}
	return false
}

func (g *RuleSet) compiledOverrideRules() []relay.CompiledRule {
	g.locker.Lock()
	defer g.locker.Unlock()
	return append([]relay.CompiledRule(nil), g.compiledOverride...)
}

// RelayRoute - маршрутизация группы для исходящего сокета Native Relay
// (relay-марка + интерфейс). ok=false - группа не включена или
// маршрутизация недоступна: relay не звонит (fail closed, ТЗ §11.3).
func (g *RuleSet) RelayRoute() (mark uint32, device string, ok bool) {
	route := g.relayRoute.Load()
	if route == nil {
		return 0, "", false
	}
	return route.mark, route.device, true
}

// routeSpecSnapshot - марка/таблица/relay-марка включённой группы для
// аудита свипа (reconcile). ok=false - группа выключена.
func (g *RuleSet) routeSpecSnapshot() (mark uint32, table int, relayMark uint32, ok bool) {
	g.locker.Lock()
	defer g.locker.Unlock()
	if g.ipsetToLink == nil {
		return 0, 0, 0, false
	}
	return g.ipsetToLink.RouteSpec()
}

func (g *RuleSet) addIPv4Subnet(subnet netfilterTools.IPv4Subnet, ttl netfilterTools.IPSetTimeout) error {
	return g.ipset.AddIPv4Subnet(subnet, ttl)
}

func (g *RuleSet) AddIPv4Subnet(subnet netfilterTools.IPv4Subnet, ttl netfilterTools.IPSetTimeout) error {
	g.locker.Lock()
	defer g.locker.Unlock()
	if !g.Enabled() {
		return nil
	}

	if !g.ConfiguredEnabled() {
		return nil
	}

	return g.addIPv4Subnet(subnet, ttl)
}

func (g *RuleSet) addIPv6Subnet(subnet netfilterTools.IPv6Subnet, ttl netfilterTools.IPSetTimeout) error {
	return g.ipset.AddIPv6Subnet(subnet, ttl)
}

func (g *RuleSet) AddIPv6Subnet(subnet netfilterTools.IPv6Subnet, ttl netfilterTools.IPSetTimeout) error {
	g.locker.Lock()
	defer g.locker.Unlock()
	if !g.Enabled() {
		return nil
	}

	if !g.ConfiguredEnabled() {
		return nil
	}

	return g.addIPv6Subnet(subnet, ttl)
}

func (g *RuleSet) delIPv4Subnet(subnet netfilterTools.IPv4Subnet) error {
	return g.ipset.DelIPv4Subnet(subnet)
}

func (g *RuleSet) DelIPv4Subnet(subnet netfilterTools.IPv4Subnet) error {
	g.locker.Lock()
	defer g.locker.Unlock()
	if !g.Enabled() {
		return nil
	}

	if !g.ConfiguredEnabled() {
		return nil
	}

	return g.delIPv4Subnet(subnet)
}

func (g *RuleSet) delIPv6Subnet(subnet netfilterTools.IPv6Subnet) error {
	return g.ipset.DelIPv6Subnet(subnet)
}

func (g *RuleSet) DelIPv6Subnet(subnet netfilterTools.IPv6Subnet) error {
	g.locker.Lock()
	defer g.locker.Unlock()
	if !g.Enabled() {
		return nil
	}

	if !g.ConfiguredEnabled() {
		return nil
	}

	return g.delIPv6Subnet(subnet)
}

func (g *RuleSet) listIPv4Subnets() (map[netfilterTools.IPv4Subnet]netfilterTools.IPSetTimeout, error) {
	return g.ipset.ListIPv4Subnets()
}

func (g *RuleSet) ListIPv4Subnets() (map[netfilterTools.IPv4Subnet]netfilterTools.IPSetTimeout, error) {
	g.locker.Lock()
	defer g.locker.Unlock()
	if !g.Enabled() {
		return nil, nil
	}

	if !g.ConfiguredEnabled() {
		return nil, nil
	}

	return g.listIPv4Subnets()
}

func (g *RuleSet) listIPv6Subnets() (map[netfilterTools.IPv6Subnet]netfilterTools.IPSetTimeout, error) {
	return g.ipset.ListIPv6Subnets()
}

func (g *RuleSet) ListIPv6Subnets() (map[netfilterTools.IPv6Subnet]netfilterTools.IPSetTimeout, error) {
	g.locker.Lock()
	defer g.locker.Unlock()
	if !g.Enabled() {
		return nil, nil
	}

	if !g.ConfiguredEnabled() {
		return nil, nil
	}

	return g.listIPv6Subnets()
}

func (g *RuleSet) SourceModels() []string {
	if g.spec.Model != nil {
		return g.spec.Model.Sources
	}
	return g.spec.Sources
}

// localOnly - модель группы просит не обрабатывать трафик самого роутера
// (OUTPUT-прыжок не ставится); у подписочных наборов без модели - false
func (g *RuleSet) localOnly() bool {
	if g.spec.Model != nil {
		return g.spec.Model.LocalOnly
	}
	return false
}

func (g *RuleSet) enable() error {
	if !g.enabled.CompareAndSwap(false, true) {
		return nil
	}

	if !g.ConfiguredEnabled() {
		return nil
	}

	// ограничение источников: отдельный постоянный ipset, guard-правило
	// в цепочке группы ссылается только на него - и то и другое живёт и
	// умирает вместе с основным ipset, чтобы не ловить "ipset busy"
	sources := g.SourceModels()
	var srcIPSet *netfilterTools.IPSet
	if len(sources) > 0 {
		srcIPSet = g.app.nfHelper.IPSet(g.RuntimeKey() + "_src")
	}
	ipset := g.app.nfHelper.IPSet(g.RuntimeKey())
	ipsetToLink := g.app.nfHelper.IPSetToLink(g.RuntimeKey(), g.RouteInterface(), ipset, srcIPSet, g.localOnly())
	// IP Override: настройка перехвата ДО Enable (relay-марка и
	// fwmark-правило назначаются внутри Enable). Порт стабилен для
	// группы (аллокатор App): listener и REDIRECT-правило ссылаются на
	// один порт. Ошибка валидации - группа не включается с частично
	// применённой подменой (ТЗ §13).
	if g.OverrideActive() {
		if g.app.nfHelper == nil || len(g.app.nfHelper.TrustedInputInterfaces) == 0 {
			return errors.New("IP Override requires a configured trusted LAN input interface")
		}
		rules, err := relay.CompileRules(g.IDValue().String(), g.spec.Model.IpOverride.Rules)
		if err != nil {
			return fmt.Errorf("failed to compile IP Override: %w", err)
		}
		port, err := g.app.prepareRelayGroup(g.IDValue().String(), rules)
		if err != nil {
			return err
		}
		g.compiledOverride = rules
		var prefixes []netip.Prefix
		for _, rule := range rules {
			prefixes = append(prefixes, rule.SourcePrefixValues()...)
		}
		if err := ipsetToLink.SetOverride(prefixes, port); err != nil {
			return fmt.Errorf("failed to configure IP Override: %w", err)
		}
	}
	g.ipsetToLink = ipsetToLink
	if err := ipsetToLink.ClearIfDisabled(); err != nil {
		return fmt.Errorf("failed to clear iptables: %w", err)
	}

	if err := ipset.Enable(); err != nil {
		return fmt.Errorf("failed to initialize ipset: %w", err)
	}
	g.ipset = ipset

	if srcIPSet != nil {
		if err := srcIPSet.Enable(); err != nil {
			return fmt.Errorf("failed to initialize source ipset: %w", err)
		}
		g.srcIPSet = srcIPSet
		// записи постоянные (nil-таймаут): список источников - конфиг,
		// а не DNS-кэш; заполнение строго ДО ipsetToLink.Enable(), иначе
		// iptables-restore упрётся в несуществующий сет
		for _, src := range sources {
			v4, v6, err := parseSourceSubnets(src)
			if err != nil {
				log.Warn().Str("source", src).Err(err).Msg("skipping invalid group source")
				continue
			}
			for _, subnet := range v4 {
				if err := srcIPSet.AddIPv4Subnet(subnet, nil); err != nil {
					return fmt.Errorf("failed to populate source ipset: %w", err)
				}
			}
			for _, subnet := range v6 {
				if err := srcIPSet.AddIPv6Subnet(subnet, nil); err != nil {
					return fmt.Errorf("failed to populate source ipset: %w", err)
				}
			}
		}
	}

	if err := ipsetToLink.Enable(); err != nil {
		return fmt.Errorf("failed to link ipset to interface: %w", err)
	}
	if mark, device, ok := ipsetToLink.RelayRoute(); ok {
		g.relayRoute.Store(&relayRouteSnapshot{mark: mark, device: device})
	}

	return nil
}

func (g *RuleSet) Enable() error {
	g.locker.Lock()
	defer g.locker.Unlock()
	if g.disablePending.Load() {
		if err := g.app.removeRelayGroup(g.IDValue().String(), g.ipsetToLink); err != nil {
			err = fmt.Errorf("failed to finish relay shutdown: %w", err)
			g.recordApplyError(err)
			return err
		}
		if err := g.disable(); err != nil {
			g.recordApplyError(err)
			return err
		}
		g.disablePending.Store(false)
	}
	if err := g.enable(); err != nil {
		if g.ipsetToLink != nil {
			if detachErr := g.ipsetToLink.DisableOverrideRedirect(); detachErr != nil {
				g.relayRoute.Store(nil)
				g.disablePending.Store(true)
				combined := errors.Join(err, fmt.Errorf("failed to remove IP Override interception after enable error: %w", detachErr))
				g.recordApplyError(combined)
				return combined
			}
		}
		g.relayRoute.Store(nil)
		g.disablePending.Store(true)
		if removeErr := g.app.removeRelayGroup(g.IDValue().String(), g.ipsetToLink); removeErr != nil {
			combined := errors.Join(err, fmt.Errorf("failed to drain relay after enable error: %w", removeErr))
			g.recordApplyError(combined)
			return combined
		}
		cleanupErr := g.disable()
		if cleanupErr == nil {
			g.disablePending.Store(false)
		}
		combined := errors.Join(err, cleanupErr)
		g.recordApplyError(combined)
		return combined
	}
	g.recordApplyError(nil)
	return nil
}

func (g *RuleSet) disable() error {
	if !g.Enabled() {
		return nil
	}
	// RouteProvider is lock-free so a draining session never blocks on
	// g.locker while Disable waits for that session to finish.
	g.relayRoute.Store(nil)
	if !g.ConfiguredEnabled() {
		g.enabled.Store(false)
		return nil
	}

	// best-effort: сбой одной поверхности не должен останавливать очистку
	// остальных и оставлять группу с enabled=true - следующий Enable()
	// тогда no-op (CAS) и группа висит полумёртвой до бесконечных
	// «cleanup before retry failed» в reconcile. Неудающиеся поверхности
	// не зануляю: живой указатель позволяет следующему Disable дочистить.
	var errs []error
	if g.ipsetToLink != nil {
		if err := g.ipsetToLink.Disable(); err != nil {
			errs = append(errs, fmt.Errorf("failed to unlink ipset from interface: %w", err))
		} else {
			g.ipsetToLink = nil
		}
	}
	if g.ipset != nil {
		if err := g.ipset.Disable(); err != nil {
			errs = append(errs, fmt.Errorf("failed to destroy ipset: %w", err))
		} else {
			g.ipset = nil
		}
	}
	if g.srcIPSet != nil {
		if err := g.srcIPSet.Disable(); err != nil {
			errs = append(errs, fmt.Errorf("failed to destroy source ipset: %w", err))
		} else {
			g.srcIPSet = nil
		}
	}
	g.enabled.Store(false)
	return errors.Join(errs...)
}

func (g *RuleSet) Disable() error {
	g.locker.Lock()
	defer g.locker.Unlock()
	if g.ipsetToLink != nil {
		if err := g.ipsetToLink.DisableOverrideRedirect(); err != nil {
			return fmt.Errorf("failed to remove IP Override interception: %w", err)
		}
	}
	g.relayRoute.Store(nil)
	g.disablePending.Store(true)
	if err := g.app.removeRelayGroup(g.IDValue().String(), g.ipsetToLink); err != nil {
		return fmt.Errorf("failed to drain relay group: %w", err)
	}
	err := g.disable()
	if err == nil {
		g.disablePending.Store(false)
	}
	return err
}

func (g *RuleSet) sync() error {
	now := time.Now()
	newIPv4SubnetList := make(map[netfilterTools.IPv4Subnet]netfilterTools.IPSetTimeout)
	newIPv6SubnetList := make(map[netfilterTools.IPv6Subnet]netfilterTools.IPSetTimeout)
	knownDomains := g.app.recordsCache.ListKnownDomains()
	for _, domain := range g.RuleModels() {
		if !domain.IsEnabled() {
			continue
		}
		switch domain.Type {
		case models.RuleTypeSubnet:
			ip, ipNet, err := net.ParseCIDR(domain.Rule)
			if err != nil {
				ip = net.ParseIP(domain.Rule)
				if ip == nil {
					continue
				}

				ip = ip.To4()
				if ip == nil {
					continue
				}

				ipNet = &net.IPNet{
					IP:   ip,
					Mask: net.CIDRMask(32, 32),
				}
			}

			ones, bits := ipNet.Mask.Size()
			if bits != 32 || ones > 32 {
				continue
			}

			var addr [4]byte
			copy(addr[:], ipNet.IP.Mask(ipNet.Mask).To4())
			cidr := uint8(ones)

			if addr == ([4]byte{}) && cidr == 0 {
				// TODO: Fix (remove dirty hack) after resolving https://github.com/vishvananda/netlink/issues/1091
				newIPv4SubnetList[netfilterTools.IPv4Subnet{
					Address: [4]byte{0x00},
					CIDR:    1,
				}] = nil
				newIPv4SubnetList[netfilterTools.IPv4Subnet{
					Address: [4]byte{0x80},
					CIDR:    1,
				}] = nil
			} else {
				newIPv4SubnetList[netfilterTools.IPv4Subnet{
					Address: addr,
					CIDR:    cidr,
				}] = nil
			}

		case models.RuleTypeSubnet6:
			ip, ipNet, err := net.ParseCIDR(domain.Rule)
			if err != nil {
				ip = net.ParseIP(domain.Rule)
				if ip == nil {
					continue
				}

				ip = ip.To16()
				if ip == nil {
					continue
				}

				ipNet = &net.IPNet{
					IP:   ip,
					Mask: net.CIDRMask(128, 128),
				}
			}

			ones, bits := ipNet.Mask.Size()
			if bits != 128 || ones > 128 {
				continue
			}

			var addr [16]byte
			copy(addr[:], ipNet.IP.Mask(ipNet.Mask).To16())
			cidr := uint8(ones)

			if addr == ([16]byte{}) && cidr == 0 {
				newIPv6SubnetList[netfilterTools.IPv6Subnet{
					Address: [16]byte{0x00},
					CIDR:    1,
				}] = nil
				newIPv6SubnetList[netfilterTools.IPv6Subnet{
					Address: [16]byte{0x80},
					CIDR:    1,
				}] = nil
			} else {
				newIPv6SubnetList[netfilterTools.IPv6Subnet{
					Address: addr,
					CIDR:    cidr,
				}] = nil
			}

		default:
			for _, domainName := range knownDomains {
				if !domain.IsMatch(domainName) {
					continue
				}
				domainAddresses := g.app.recordsCache.GetAddresses(domainName)
				for _, address := range domainAddresses {
					ttlDuration := address.Deadline.Sub(now).Seconds()
					if ttlDuration <= 0 {
						continue
					}
					ttl := uint32(ttlDuration)
					if len(address.Address) == net.IPv4len {
						subnet := netfilterTools.IPv4Subnet{Address: [4]byte(address.Address)}
						if oldTTL, exists := newIPv4SubnetList[subnet]; !exists || (oldTTL != nil && ttl > *oldTTL) {
							newIPv4SubnetList[subnet] = &ttl
						}
					} else if len(address.Address) == net.IPv6len {
						subnet := netfilterTools.IPv6Subnet{Address: [16]byte(address.Address)}
						if oldTTL, exists := newIPv6SubnetList[subnet]; !exists || (oldTTL != nil && ttl > *oldTTL) {
							newIPv6SubnetList[subnet] = &ttl
						}
					}
				}
			}
		}
	}

	oldIPv4SubnetList, err := g.listIPv4Subnets()
	if err != nil {
		return fmt.Errorf("failed to get old ipset list: %w", err)
	}
	for subnet, newTTL := range newIPv4SubnetList {
		if oldTTL, ok := oldIPv4SubnetList[subnet]; ok {
			if oldTTL == nil || (newTTL != nil && *newTTL < *oldTTL) {
				continue
			}
		}

		if err := g.addIPv4Subnet(subnet, newTTL); err != nil {
			log.Error().
				Err(err).
				Str("subnet", subnet.String()).
				Msg("failed to add subnet")
		} else {
			log.Debug().
				Str("subnet", subnet.String()).
				Msg("added subnet")
		}
	}
	for subnet := range oldIPv4SubnetList {
		if _, ok := newIPv4SubnetList[subnet]; ok {
			continue
		}

		if err := g.delIPv4Subnet(subnet); err != nil {
			log.Error().
				Err(err).
				Str("subnet", subnet.String()).
				Msg("failed to delete subnet")
		} else {
			log.Debug().
				Str("subnet", subnet.String()).
				Msg("deleted subnet")
		}
	}

	oldIPv6SubnetList, err := g.listIPv6Subnets()
	if err != nil {
		return fmt.Errorf("failed to get old ipset list: %w", err)
	}
	for subnet, newTTL := range newIPv6SubnetList {
		if oldTTL, ok := oldIPv6SubnetList[subnet]; ok {
			if oldTTL == nil || (newTTL != nil && *newTTL < *oldTTL) {
				continue
			}
		}

		if err := g.addIPv6Subnet(subnet, newTTL); err != nil {
			log.Error().
				Err(err).
				Str("subnet", subnet.String()).
				Msg("failed to add subnet")
		} else {
			log.Debug().
				Str("subnet", subnet.String()).
				Msg("added subnet")
		}
	}
	for subnet := range oldIPv6SubnetList {
		if _, ok := newIPv6SubnetList[subnet]; ok {
			continue
		}

		if err := g.delIPv6Subnet(subnet); err != nil {
			log.Error().
				Err(err).
				Str("subnet", subnet.String()).
				Msg("failed to delete subnet")
		} else {
			log.Debug().
				Str("subnet", subnet.String()).
				Msg("deleted subnet")
		}
	}

	return nil
}

func (g *RuleSet) Sync() error {
	g.locker.Lock()
	defer g.locker.Unlock()

	if !g.Enabled() {
		return nil
	}

	if !g.ConfiguredEnabled() {
		return nil
	}

	err := g.sync()
	g.recordApplyError(err)
	return err
}

func (g *RuleSet) LinkUpHook(event netlink.LinkUpdate) error {
	g.locker.Lock()
	defer g.locker.Unlock()

	if !g.Enabled() {
		return nil
	}

	if !g.ConfiguredEnabled() {
		return nil
	}

	return g.ipsetToLink.LinkUpHook(event)
}

func (g *RuleSet) AddrChangeHook(event netlink.AddrUpdate) error {
	g.locker.Lock()
	defer g.locker.Unlock()

	if !g.Enabled() {
		return nil
	}

	if !g.ConfiguredEnabled() {
		return nil
	}

	return g.ipsetToLink.AddrChangeHook(event)
}
