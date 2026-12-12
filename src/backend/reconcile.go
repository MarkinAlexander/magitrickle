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
	"time"

	"magitrickle/utils/iptables"

	"github.com/rs/zerolog/log"
)

const reconcileInterval = 30 * time.Second

var groupHookPoints = []struct{ table, chain string }{
	{"filter", "FORWARD"},
	{"mangle", "PREROUTING"},
	{"mangle", "OUTPUT"},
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
		if !g.Enabled() || !g.ConfiguredEnabled() {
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

	// (4) relay: listener'ы и таблицы резолвера по текущему списку
	// групп (идемпотентно; покрывает восстановление после ре-инабла
	// группы и после ручных правок конфига)
	a.syncRelay()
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

// groupHooksPresentLive проверяет ЖИВОЕ (не модельное) состояние по
// общему снапшоту тика: 4 прыжка -j/-g MT_<id> в builtin-цепочках +
// существование самой цепочки (тела) в filter/mangle/nat. У localOnly-
// группы OUTPUT-прыжка нет по дизайну - без пропуска точка считалась бы
// пропажей каждые 30с (вечный disable/enable). Отсутствие снапшота
// (нет IPT / сбой чтения) не наказывает группу (true), чтобы не
// пересобирать всё при разовом сбое iptables-save.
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
		if g.localOnly() && hp.table == "mangle" && hp.chain == "OUTPUT" {
			continue
		}
		if !tableHasJump(live[hp.table], hp.chain, chainName) {
			return false
		}
	}
	for _, t := range []string{"filter", "mangle", "nat"} {
		// ключ существует даже для пустой цепочки (парсер ":"-строк)
		if _, exists := live[t][chainName]; !exists {
			return false
		}
	}
	// IP Override группы: джамп перехвата в nat PREROUTING и ovr-цепочка
	// верифицируются как основные хуки (стёртые ndm -> ре-инабл группы,
	// которая переставляет и REDIRECT-правила). Только для включённой
	// IPv4: при DisableIPv4 ovr-цепочки нет по дизайну.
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
