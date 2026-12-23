// Package relay - Native Relay MagiTrickle: лёгкое прозрачное
// проксирование TCP-соединений через системные интерфейсы групп с
// подменой адреса назначения (IP Override).
//
// Архитектура (док docs/native-relay.md): netfilter-перехват (REDIRECT
// в nat PREROUTING по марке победившей группы) ведёт соединение на
// локальный порт группы; DestinationResolver определяет конечный адрес
// из оригинального; исходящее соединение помечается маркой группы
// (SO_MARK) и привязывается к её интерфейсу (SO_BINDTODEVICE) -
// политика маршрутизации существующая (policy-таблицы групп MT),
// глобальных per-target маршрутов нет. Через userspace проходит только
// трафик с активными правилами подмены - остальная маршрутизация
// остаётся нативной.
//
// Этапы 2-3 (UDP relay, FakeIP) - архитектурный ориентир, не
// реализован: DestinationResolver - точка расширения (FakeIPResolver
// подменит StaticResolver без изменения relay).
package relay

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"

	"magitrickle/models"
)

// DefaultPort - базовый локальный TCP-порт listener'а IP Override.
// На каждую активную relay-группу выделяется порт base+порядковый номер
// (локальный порт идентифицирует группу для соединения). Порт
// слушается на 0.0.0.0 (Keenetic REDIRECT доставляет соединение на
// адрес приёмлемого интерфейса, не на 127.0.0.1 - проверено live);
// защита от WAN - SO_ORIGINAL_DST недоступен без NAT-перенаправления
// (прямое подключение отклоняется) + таблица правил резолвера.
const DefaultPort = 9050

// Target - определённое назначение соединения: адрес с портом.
// Порт оригинала сохраняется всегда.
type Target struct {
	Address netip.AddrPort
	GroupID string
}

// ErrNoRule - оригинальный адрес не покрыт ни одним активным правилом
// группы: соединение отклоняется (неявного выхода в WAN нет).
var ErrNoRule = errors.New("нет правила IP Override для адреса")

// FlowContext - контекст соединения для резолвера: группа, чьё
// перенаправленное соединение обработано (идентифицируется локальным
// портом listener'а), источник и оригинальное назначение.
type FlowContext struct {
	GroupID string
	Source  netip.AddrPort
	Original netip.AddrPort
	Network string // "tcp" (UDP - этап 2)
}

// DestinationResolver - определение конечного адреса назначения.
// Этап 1 реализует Resolver (таблица IP Override по группам); этап 3
// (FakeIPResolver) подключится к тому же интерфейсу, не меняя relay.
// Resolve вызывается один раз на соединение - правки таблицы не
// затрагивают уже установленные соединения.
type DestinationResolver interface {
	Resolve(flow FlowContext) (Target, error)
}

// CompiledRule - правило подмены в готовом к поиску виде.
type CompiledRule struct {
	sources []netip.Prefix
	target  netip.Addr
}

// SourcePrefixes - исходные CIDR правила (для правил перехвата
// netfilter: REDIRECT матчит марку победившей группы + исходный адрес).
func (c CompiledRule) SourcePrefixes() []string {
	out := make([]string, 0, len(c.sources))
	for _, s := range c.sources {
		out = append(out, s.String())
	}
	return out
}

// SourcePrefixValues returns canonical source prefixes for Netfilter setup.
func (c CompiledRule) SourcePrefixValues() []netip.Prefix {
	return append([]netip.Prefix(nil), c.sources...)
}

// Resolver - таблицы правил IP Override по группам: первое подходящее
// активное правило группы побеждает (порядок из конфига значим, не
// сортируется). Таблицы хранятся атомарным снимком: гонок между Sync и
// соединениями нет, обновление не блокирует резолв.
type Resolver struct {
	writeMu sync.Mutex
	tables atomic.Pointer[map[string][]CompiledRule]
}

// NewResolver - резолвер с готовыми таблицами.
func NewResolver(tables map[string][]CompiledRule) *Resolver {
	r := &Resolver{}
	r.SetTables(tables)
	return r
}

// SetTables - атомарная подмена таблиц правил.
func (r *Resolver) SetTables(tables map[string][]CompiledRule) {
	r.writeMu.Lock()
	defer r.writeMu.Unlock()
	r.tables.Store(&tables)
}

// SetGroupRules atomically replaces or removes one group's compiled rules.
func (r *Resolver) SetGroupRules(groupID string, rules []CompiledRule) {
	r.writeMu.Lock()
	defer r.writeMu.Unlock()
	next := make(map[string][]CompiledRule)
	if current := r.tables.Load(); current != nil {
		for id, existing := range *current {
			next[id] = existing
		}
	}
	if len(rules) == 0 {
		delete(next, groupID)
	} else {
		next[groupID] = append([]CompiledRule(nil), rules...)
	}
	r.tables.Store(&next)
}

// Resolve - назначение для оригинального адреса соединения группы
// flow.GroupID: адрес правила + оригинальный порт.
func (r *Resolver) Resolve(flow FlowContext) (Target, error) {
	for _, rule := range (*r.tables.Load())[flow.GroupID] {
		for _, src := range rule.sources {
			if src.Contains(flow.Original.Addr()) {
				return Target{
					Address: netip.AddrPortFrom(rule.target, flow.Original.Port()),
					GroupID: flow.GroupID,
				}, nil
			}
		}
	}
	return Target{}, ErrNoRule
}

// CompileRules - правила группы в рабочий вид: источники - IPv4/CIDR
// (перехват исходных IPv6-соединений вне рамок первой версии), цель -
// IPv4 или IPv6. Выключенные правила (RuleOn()==false) пропускаются.
// Порядок сохраняется. Ошибки - с указанием индекса правила.
func CompileRules(groupID string, rules []models.OverrideRule) ([]CompiledRule, error) {
	out := make([]CompiledRule, 0, len(rules))
	for i, rule := range rules {
		if !rule.RuleOn() {
			continue
		}
		if len(rule.Sources) == 0 {
			return nil, fmt.Errorf("правило %d: нет исходных адресов", i+1)
		}
		srcs := make([]netip.Prefix, 0, len(rule.Sources))
		for _, s := range rule.Sources {
			p, err := ParseSource(s)
			if err != nil {
				return nil, fmt.Errorf("правило %d: %w", i+1, err)
			}
			srcs = append(srcs, p)
		}
		target, err := ParseTarget(rule.Target)
		if err != nil {
			return nil, fmt.Errorf("правило %d: %w", i+1, err)
		}
		out = append(out, CompiledRule{sources: srcs, target: target})
	}
	return out, nil
}

// ParseSource - исходный адрес правила: IPv4 или IPv4/CIDR (каноническая
// форма; IPv6-источники в первой версии не перехватываются).
func ParseSource(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Prefix{}, errors.New("пустой исходный адрес")
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		if p.Addr().Is4() {
			return p, nil
		}
		return netip.Prefix{}, fmt.Errorf("%s: IPv6-источники пока не поддерживаются", s)
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%s: не IP и не подсеть", s)
	}
	if !addr.Is4() {
		return netip.Prefix{}, fmt.Errorf("%s: IPv6-источники пока не поддерживаются", s)
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// ParseTarget - адрес назначения: IPv4 или IPv6 (без порта - порт
// сохраняется из оригинального соединения).
func ParseTarget(s string) (netip.Addr, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Addr{}, errors.New("пустой адрес назначения")
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%s: не IP-адрес", s)
	}
	return addr, nil
}