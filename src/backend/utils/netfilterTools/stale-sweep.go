package netfilterTools

// Свип чужого netlink-состояния: fwmark-правила и policy-таблицы прошлых
// инкарнаций групп (kill -9, сорванный teardown, провалившийся disable).
// Аллокатор getUnusedMarkAndTable считает занятые таблицы/марки навсегда -
// новые группы уходят вверх по диапазону (утечка, слово владельца
// 17.12.2026; прод-Кинетик 25.12.2026: 231 правило и 240 таблиц при 9
// группах). Диапазон владения тот же, что у чистки relay-conntrack на
// старте: [StartIdx, maxMarkExclusive).
//
// Чужое правило - марка в диапазоне и не в keep-наборе, при этом:
//  1. table == mark: identity-сигнатура группового правила
//     (getUnusedMarkAndTable назначает mark == table);
//  2. иначе table вне keep-набора таблиц: relay-марки и следы старых
//     версий. Приоритет не проверяем - netlink.NewRule его не выставляет,
//     приоритет назначает ядро и заранее он неизвестен.
// Живые relay-правила (mark != table, table живой группы) сохраняются.

import (
	"errors"
	"fmt"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// planStaleMTRules - чистая классификация без syscalls, тестируется на
// фикстурах.
func planStaleMTRules(rules []netlink.Rule, startIdx uint32, keepMarks map[uint32]struct{}, keepTables map[int]struct{}) []netlink.Rule {
	stale := make([]netlink.Rule, 0)
	for i := range rules {
		rule := rules[i]
		if rule.Mark < startIdx || rule.Mark >= maxMarkExclusive {
			continue
		}
		if _, live := keepMarks[rule.Mark]; live {
			continue
		}
		if rule.Table == int(rule.Mark) {
			stale = append(stale, rule)
			continue
		}
		if _, live := keepTables[rule.Table]; live {
			continue
		}
		stale = append(stale, rule)
	}
	return stale
}

// planStaleMTTables - таблицы диапазона владения с чужими маршрутами.
func planStaleMTTables(routes []netlink.Route, startIdx uint32, keepTables map[int]struct{}) map[int][]netlink.Route {
	stale := make(map[int][]netlink.Route)
	for i := range routes {
		table := routes[i].Table
		if table < 0 || uint32(table) < startIdx || uint32(table) >= maxMarkExclusive {
			continue
		}
		if _, live := keepTables[table]; live {
			continue
		}
		stale[table] = append(stale[table], routes[i])
	}
	return stale
}

// SweepStaleKernelState - сносит чужие fwmark-правила и маршруты чужих
// policy-таблиц обеих семей. Пустые keep-наборы означают «живых групп
// нет» - старт демона, всё диапазона чужое. ESRCH/ENOENT - норма:
// состояние сняли между списком и удалением. Остальные сбои собираются
// в joined error, свип не считается проваленным из-за отдельных позиций.
func (nh *Helper) SweepStaleKernelState(keepMarks map[uint32]struct{}, keepTables map[int]struct{}) (sweptRules, sweptTables int, err error) {
	if nh == nil || nh.StartIdx == 0 {
		// без стартового индекса диапазон владения не определить
		return 0, 0, nil
	}
	startIdx := nh.StartIdx
	var errs []error

	rules, err := netlink.RuleList(nl.FAMILY_ALL)
	if err != nil {
		return 0, 0, fmt.Errorf("stale sweep: rule list failed: %w", err)
	}
	staleRules := planStaleMTRules(rules, startIdx, keepMarks, keepTables)
	for i := range staleRules {
		if err := netlink.RuleDel(&staleRules[i]); err != nil && !errors.Is(err, unix.ENOENT) {
			errs = append(errs, fmt.Errorf("stale rule %#x: %w", staleRules[i].Mark, err))
			continue
		}
		sweptRules++
	}

	routes, err := netlink.RouteListFiltered(nl.FAMILY_ALL, &netlink.Route{}, netlink.RT_FILTER_TABLE)
	if err != nil {
		errs = append(errs, fmt.Errorf("stale sweep: route list failed: %w", err))
		return sweptRules, 0, errors.Join(errs...)
	}
	for table, tableRoutes := range planStaleMTTables(routes, startIdx, keepTables) {
		blocked := false
		for i := range tableRoutes {
			if err := netlink.RouteDel(&tableRoutes[i]); err != nil && !errors.Is(err, unix.ESRCH) {
				errs = append(errs, fmt.Errorf("table %d: %w", table, err))
				blocked = true
				continue
			}
		}
		if !blocked {
			sweptTables++
		}
	}
	return sweptRules, sweptTables, errors.Join(errs...)
}
