package magitrickle

// Периодическая верификация хуков (Кинетик, инцидент 01.11: группы
// «работали -> отвалились» без смены конфигурации).
//
// Корень: ndm Кинетика периодически пересобирает свой фаервол и стирает
// прыжки MT_* из builtin-цепочек, а единственный reconcile - событие
// netfilter.d - ненадёжен: события до поднятия сокета API теряются,
// iptables-restore падает на занятом xtables-lock (частично вылечено -w
// в executable-real.go), и поток.commit может обрываться на середине
// таблиц. Модель желаний при этом сохраняется, поэтому раз в тик:
//  1. ForceCommitIPTables() выкатывает дифф модель<->live (вернуть
//     стёртые прыжки/цепочки);
//  2. каждая включённая группа проверяется на наличие ВСЕХ 4 точек
//     подключения в ЖИВОМ состоянии; у группы с провалом - полный
//     пере-Enable по модели PutGroup (Disable -> Enable -> Sync),
//     это же закрывает случай "модель потеряла желания" после
//     прерванного SIGHUP/PUT-цикла.

import (
	"fmt"
	"time"

	"magitrickle/utils/iptables"

	"github.com/rs/zerolog/log"
)

const reconcileInterval = 30 * time.Second

// rulesetResyncEvery - каждый N-й reconcile-тик включённые группы
// перепроходят Sync(): ipset-записи статических подсетей могут быть
// снесены переходным состоянием (шторм правил off->on) и не
// восстанавливаются до следующей мутации группы - трафик уходит напрямую
// мимо туннеля навсегда (прод-Кинетик 18.12.2026: 6 из 9 подсетей
// telegram отсутствовали в ipset часами). Sync дешёвый (list+diff
// ipset), записи статических подсетей постоянные.
const rulesetResyncEvery = 10

// staleSweepEvery - каждый N-й reconcile-тик аудит netlink-состояния:
// осиротевшие fwmark-правила и policy-таблицы сносятся (stale-sweep.go),
// живые группы не трогаются. Ловит потерянное между стартами и то, что
// не дошло через disable, за 10 минут.
const staleSweepEvery = 20

var reconcileTickCount = 0

var groupHookPoints = []struct{ table, chain string }{
	{"filter", "FORWARD"},
	{"mangle", "PREROUTING"},
	{"nat", "POSTROUTING"},
}

func (a *App) reconcileOnce() {
	if a.nfHelper == nil {
		return
	}
	// весь тик под nfMu: верификация/ре-инаблы/порядок джампов не должны
	// интерливиться с bulk-PUT групп и одиночными правками (шторм 09.12:
	//Enable групп падал на чужих desire-операциях -> 500 и усечения)
	a.nfMu.Lock()
	defer a.nfMu.Unlock()

	// (1) дифф-коммит модели в live: стёртые ndm прыжки/цепочки
	// возвращаются из модели желаний
	if err := a.forceCommitIPTablesNF(); err != nil {
		log.Warn().Err(err).Msg("reconcile: iptables commit failed, will retry next tick")
		return
	}

	// один live-снапшот на тик: прежде groupHooksPresent гонял
	// iptables-save НА КАЖДУЮ группу - 26 групп x каждые 30с держали
	// CPU softfloat-MIPS в потолке (усилитель шторма 09.12)
	live4, live4ok := a.liveRulesSnapshot(a.nfHelper.IPTables4)

	// (2) живая верификация точек подключения по каждой включённой группе
	for _, g := range a.ruleSetSnapshot() {
		if !g.ConfiguredEnabled() {
			continue
		}
		if g.NeedsReconcile() {
			log.Warn().Str("group", g.DisplayName()).Str("last_apply_error", g.LastApplyError()).
				Msg("reconcile: retrying configured group after failed apply")
			if err := g.Disable(); err != nil {
				log.Error().Err(err).Str("group", g.DisplayName()).Msg("reconcile: cleanup before retry failed")
				continue
			}
			if err := g.Enable(); err != nil {
				log.Error().Err(err).Str("group", g.DisplayName()).Msg("reconcile: retry enable failed")
				continue
			}
			if err := g.Sync(); err != nil {
				log.Error().Err(err).Str("group", g.DisplayName()).Msg("reconcile: retry sync failed")
			}
			continue
		}
		if !g.Enabled() {
			continue
		}
		if a.groupHooksPresentLive(g, live4, live4ok) {
			continue
		}
		log.Warn().
			Str("group", g.DisplayName()).
			Str("id", g.RuntimeKey()).
			Msg("reconcile: group hooks missing, re-enabling")
		if err := g.Disable(); err != nil {
			log.Error().Err(err).Str("group", g.DisplayName()).Msg("reconcile: disable failed")
			continue
		}
		if err := g.Enable(); err != nil {
			log.Error().Err(err).Str("group", g.DisplayName()).Msg("reconcile: enable failed")
			continue
		}
		if err := g.Sync(); err != nil {
			log.Error().Err(err).Str("group", g.DisplayName()).Msg("reconcile: sync failed")
		}
	}

	// (3) порядок джампов = приоритет групп (rev25): ре-инабл выше мог
	// увести джамп в конец; чиним и прочий дрейф (no-op без расхождения)
	a.enforceGroupJumpOrderNF(live4, live4ok)

	// (4) каждый N-й тик - полный Sync включённых групп: ipset-записи
	// статических подсетей, снесённые переходным состоянием, восстанавливаются
	reconcileTickCount++
	if reconcileTickCount%rulesetResyncEvery == 0 {
		for _, g := range a.ruleSetSnapshot() {
			if !g.ConfiguredEnabled() || !g.Enabled() {
				continue
			}
			if err := g.Sync(); err != nil {
				log.Warn().Err(err).Str("group", g.DisplayName()).Msg("ruleset resync failed, retry next window")
			}
		}
	}

	// (5) каждый N-й тик - аудит netlink: снести осиротевшие fwmark-правила
	// и policy-таблицы, живые метки/таблицы групп в keep-наборах
	if reconcileTickCount%staleSweepEvery == 0 {
		a.sweepStaleKernelStateNF()
	}

	// (6) relay: listener'ы и таблицы резолвера по текущему списку
	// групп (идемпотентно; покрывает восстановление после ре-инабла
	// группы и после ручных правок конфига)
	a.syncRelay()
}

// sweepStaleKernelStateNF - разовый аудит netlink-состояния, вызывать под
// nfMu. Keep-наборы - метки и таблицы всех включённых групп (включая
// relay-марки IP Override); остальное MT-диапазона - чужое.
func (a *App) sweepStaleKernelStateNF() {
	if a.nfHelper == nil {
		return
	}
	keepMarks := make(map[uint32]struct{})
	keepTables := make(map[int]struct{})
	for _, g := range a.ruleSetSnapshot() {
		mark, table, relayMark, ok := g.routeSpecSnapshot()
		if !ok {
			continue
		}
		keepMarks[mark] = struct{}{}
		if relayMark != 0 {
			keepMarks[relayMark] = struct{}{}
		}
		keepTables[table] = struct{}{}
	}
	sweptRules, sweptTables, err := a.nfHelper.SweepStaleKernelState(keepMarks, keepTables)
	if err != nil {
		log.Warn().Err(err).Msg("reconcile: stale netlink sweep failed partially")
	}
	if sweptRules > 0 || sweptTables > 0 {
		log.Info().Int("rules", sweptRules).Int("tables", sweptTables).
			Msg("reconcile: swept stale fwmark rules and policy tables")
	}
}

// liveRulesSnapshot читает live-iptables один раз (nil IPT - nil, false).
func (a *App) liveRulesSnapshot(ipt *iptables.IPTables) (map[string]map[string][]iptables.Rule, bool) {
	if ipt == nil {
		return nil, false
	}
	live, err := ipt.GetCurrentRules()
	if err != nil {
		log.Warn().Err(err).Msg("reconcile: failed to read live iptables, skipping verification")
		return nil, false
	}
	return live, true
}

// groupHooksPresentLive checks the live chains and the shared OUTPUT
// classifier. localOnly groups have no group jump there, but an active
// override still needs its relay-mark bypass rule.
func (a *App) groupHooksPresentLive(g *RuleSet, live map[string]map[string][]iptables.Rule, ok bool) bool {
	if a.nfHelper == nil || a.nfHelper.IPTables4 == nil {
		return true
	}
	if !ok {
		return true
	}
	runtimeKey := g.RuntimeKey()
	chainName := a.nfHelper.ChainPrefix + runtimeKey
	for _, hp := range groupHookPoints {
		if !tableHasJump(live[hp.table], hp.chain, chainName) {
			return false
		}
	}
	if !g.localOnly() || g.OverrideActive() {
		outputChain := a.nfHelper.ChainPrefix + "OUTPUT"
		if !tableHasJump(live["mangle"], "OUTPUT", outputChain) {
			return false
		}
		if !g.localOnly() && !tableHasJump(live["mangle"], outputChain, chainName) {
			return false
		}
		if g.OverrideActive() {
			if g.ipsetToLink == nil {
				return false
			}
			mark, _, ok := g.ipsetToLink.RelayRoute()
			if !ok || !tableHasExactRule(live["mangle"], outputChain, "-m", "mark", "--mark", fmt.Sprint(mark), "-j", "RETURN") {
				return false
			}
		}
	}
	for _, t := range []string{"filter", "mangle", "nat"} {
		if _, exists := live[t][chainName]; !exists {
			return false
		}
	}
	if g.OverrideActive() && a.nfHelper.IPTables4 != nil {
		ovrChain := chainName + "_ovr"
		if !tableHasJump(live["nat"], "PREROUTING", ovrChain) {
			return false
		}
		if _, exists := live["nat"][ovrChain]; !exists {
			return false
		}
	}
	return true
}

// tableHasJump ищет в живых правилах builtin-цепочки прыжок -j/-g <target>.
func tableHasJump(table map[string][]iptables.Rule, builtinChain, target string) bool {
	for _, rule := range table[builtinChain] {
		for i := 0; i+1 < len(rule); i++ {
			if (string(rule[i]) == "-j" || string(rule[i]) == "-g") && string(rule[i+1]) == target {
				return true
			}
		}
	}
	return false
}

func tableHasExactRule(table map[string][]iptables.Rule, chain string, expected ...string) bool {
	for _, rule := range table[chain] {
		if len(rule) != len(expected) {
			continue
		}
		match := true
		for i, token := range expected {
			if string(rule[i]) != token {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}
