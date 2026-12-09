package magitrickle

// Приоритет групп = порядок в конфиге (терминальный RETURN после MARK,
// rev25): первый совпавший джамп забирает пакет, значит позиция джампа в
// mangle и есть приоритет. После старта и bulk-PUT порядок правильный
// (Enable идёт по списку), но одиночный ре-Enable (PutGroup,
// reconcile-хил) аппендит джамп в конец live-цепочки и молча делает
// группу самой приоритетной (кейс 08.12: warp внизу списка перебивал
// геоблок сверху). Здесь live-порядок сверяется с конфигом и чинится.

import (
	"magitrickle/utils/iptables"

	"github.com/rs/zerolog/log"
)

// jumpOrderParents - цепочки, где порядок джампов групп задаёт приоритет.
var jumpOrderParents = []string{"PREROUTING", "OUTPUT"}

// EnforceGroupJumpOrder: при расхождении live-порядка джампов с конфигом
// переупорядочивает. Читает live один раз; без дрейфа - ничего не делает.
func (a *App) EnforceGroupJumpOrder() {
	a.nfMu.Lock()
	defer a.nfMu.Unlock()
	a.enforceGroupJumpOrderNF(nil, false)
}

// enforceGroupJumpOrderNF - вариант под уже взятым nfMu; live-снапшот
// можно передать снаружи (общий на тик reconcile), nil = читаем сами.
func (a *App) enforceGroupJumpOrderNF(live4 map[string]map[string][]iptables.Rule, live4ok bool) {
	if a.nfHelper == nil {
		return
	}
	if !live4ok {
		snap, ok := a.liveRulesSnapshot(a.nfHelper.IPTables4)
		live4, live4ok = snap, ok
	}
	if !live4ok || !a.groupJumpOrderDriftedLive(live4) {
		return
	}
	a.reorderGroupJumps()
}

// groupJumpOrderDrifted - самостоятельная проверка (читает live); тесты и
// разовые вызовы. Тик reconcile пользуется общим снапшотом тика.
func (a *App) groupJumpOrderDrifted() bool {
	if a.nfHelper == nil || a.nfHelper.IPTables4 == nil {
		return false
	}
	live, ok := a.liveRulesSnapshot(a.nfHelper.IPTables4)
	if !ok {
		return false
	}
	return a.groupJumpOrderDriftedLive(live)
}

// expectedJumpChains - цепочки включённых групп в порядке конфига;
// OUTPUT у localOnly-групп прыжка не имеет (rev23).
func (a *App) expectedJumpChains(parent string) []string {
	var chains []string
	for _, g := range a.ruleSetSnapshot() {
		if !g.Enabled() || !g.ConfiguredEnabled() {
			continue
		}
		if parent == "OUTPUT" && g.localOnly() {
			continue
		}
		chains = append(chains, a.nfHelper.ChainPrefix+g.RuntimeKey())
	}
	return chains
}

// snapshotJumpChains - цепочки ВСЕХ групп снапшота (включая выключенные:
// прыжок выключенной группы в live - мусор, снимем заодно).
func (a *App) snapshotJumpChains() []string {
	chains := make([]string, 0, len(a.userRuleSets)+len(a.subscriptionRuleSets))
	for _, g := range a.ruleSetSnapshot() {
		chains = append(chains, a.nfHelper.ChainPrefix+g.RuntimeKey())
	}
	return chains
}

// groupJumpOrderDriftedLive: live-последовательность наших джампов (чужие
// правила и цепочки несуществующих групп отброшены) отличается от порядка
// конфига хотя бы в одной родительской цепочке одного из семейств.
// v4 приходит общим снапшотом тика, v6 читается здесь (правил мало);
// разовый сбой чтения - не повод пересобирать (как в groupHooksPresent).
func (a *App) groupJumpOrderDriftedLive(live4 map[string]map[string][]iptables.Rule) bool {
	if a.nfHelper == nil || a.nfHelper.IPTables4 == nil {
		return false
	}
	ours := a.snapshotJumpChains()
	for _, parent := range jumpOrderParents {
		expected := a.expectedJumpChains(parent)
		if !jumpOrderMatches(live4["mangle"][parent], expected, ours) {
			return true
		}
	}
	if a.nfHelper.IPTables6 == nil {
		return false
	}
	live6, err := a.nfHelper.IPTables6.GetCurrentRules()
	if err != nil {
		return false
	}
	for _, parent := range jumpOrderParents {
		expected := a.expectedJumpChains(parent)
		if !jumpOrderMatches(live6["mangle"][parent], expected, ours) {
			return true
		}
	}
	return false
}

// jumpOrderMatches: наши джампы идут по live в порядке expected (чужие
// правила между ними не считаются дрейфом). Наш прыжок ВНЕ ожидания -
// тоже дрейф: хвост выключенной группы не должен жить в builtin-цепочке
// до случайного повода (тест «missing jump must be drift», rev26).
func jumpOrderMatches(live []iptables.Rule, expected, ours []string) bool {
	if len(expected) == 0 {
		return true
	}
	want := make(map[string]bool, len(expected))
	for _, ch := range expected {
		want[ch] = true
	}
	known := make(map[string]bool, len(ours))
	for _, ch := range ours {
		known[ch] = true
	}
	idx := 0
	for _, rule := range live {
		target, ok := jumpTarget(rule)
		if !ok || !known[target] {
			continue
		}
		if !want[target] {
			return false
		}
		if idx >= len(expected) || expected[idx] != target {
			return false
		}
		idx++
	}
	return idx == len(expected)
}

// jumpTarget - цель прыжка (-j/-g) правила, если есть.
func jumpTarget(rule iptables.Rule) (string, bool) {
	for i := 0; i+1 < len(rule); i++ {
		if string(rule[i]) == "-j" || string(rule[i]) == "-g" {
			return string(rule[i+1]), true
		}
	}
	return "", false
}

// reorderGroupJumps: снять все наши джампы, вернуть в порядке конфига.
// Модель желаний держит на правило одну операцию (last-write-wins),
// -D и -A одного джампа в одном стриме не выразить - поэтому два Commit.
// Окно без джампов - единицы миллисекунд, на порядки мягче bulk-PUT
// (тот гоняет disable/enable каждой группы своими коммитами).
func (a *App) reorderGroupJumps() {
	for _, ipt := range []*iptables.IPTables{a.nfHelper.IPTables4, a.nfHelper.IPTables6} {
		if ipt == nil {
			continue
		}
		for _, parent := range jumpOrderParents {
			var failed bool
			for _, ch := range a.snapshotJumpChains() {
				if err := ipt.Delete("mangle", parent, "-j", ch); err != nil {
					failed = true
					break
				}
			}
			if !failed {
				if err := ipt.Commit(); err != nil {
					log.Warn().Err(err).Str("parent", parent).Msg("jump order: remove commit failed")
					failed = true
				}
			}
			if failed {
				// модель в промежуточном состоянии (Delete-желания):
				// следующий Commit их довыкинет, порядок доберём тиком
				continue
			}
			for _, ch := range a.expectedJumpChains(parent) {
				if err := ipt.Append("mangle", parent, "-j", ch); err != nil {
					failed = true
					break
				}
			}
			if err := ipt.Commit(); err != nil {
				log.Warn().Err(err).Str("parent", parent).Msg("jump order: restore commit failed")
				continue
			}
			log.Info().Str("parent", parent).Msg("jump order: restored to config order")
		}
	}
}
