//go:build testing

package magitrickle

// Порядок джампов групп в mangle = приоритет (терминальный RETURN, rev25).
// Кейс 08.12: одиночный ре-Enable группы аппендит её джамп в конец
// live-цепочки - группа молча становится самой приоритетной. Здесь:
// детект дрейфа и возврат порядка конфига (fake-исполняемый iptables).

import (
	"reflect"
	"testing"

	groupruntime "magitrickle/groups"
	"magitrickle/models"
	"magitrickle/utils/intID"
	"magitrickle/utils/iptables"
	"magitrickle/utils/netfilterTools"
)

// newJumpOrderApp: App с тремя «включёнными» группами (C - localOnly) и
// fake-iptables; builtin-цепочки зарегистрированы как при старте.
func newJumpOrderApp(t *testing.T) (*App, *iptables.FakeIPTables, []string) {
	t.Helper()
	fake := iptables.NewFakeIPTables(iptables.ProtocolIPv4)
	ipt := iptables.NewIPTables(fake)
	for _, tc := range [][2]string{
		{"filter", "FORWARD"},
		{"mangle", "PREROUTING"},
		{"mangle", "OUTPUT"},
		{"nat", "POSTROUTING"},
	} {
		if err := ipt.RegisterChainPatch(tc[0], tc[1]); err != nil {
			t.Fatalf("RegisterChainPatch: %v", err)
		}
	}
	a := &App{nfHelper: &netfilterTools.Helper{ChainPrefix: "MT_", IPTables4: ipt}}
	keys := make([]string, 0, 3)
	for _, g := range []*models.Group{
		{ID: intID.RandomID(), Name: "geo", Interface: "nwg0", Enable: true},
		{ID: intID.RandomID(), Name: "warp", Interface: "nwg1", Enable: true},
		{ID: intID.RandomID(), Name: "local", Interface: "nwg2", Enable: true, LocalOnly: true},
	} {
		rs, err := newRuleSet(groupruntime.BuildRuntimeRuleSet(g), a)
		if err != nil {
			t.Fatalf("newRuleSet: %v", err)
		}
		// «включена», но без реального Enable (netlink в тесте недоступен):
		// порядок джампов интересует на уровне модели/live-правил
		rs.enabled.Store(true)
		a.userRuleSets = append(a.userRuleSets, rs)
		keys = append(keys, "MT_"+rs.RuntimeKey())
	}
	return a, fake, keys
}

// seedJumps: загоняет джампы в live в заданном порядке через модель
// желаний (как это делает Enable группы)
func seedJumps(t *testing.T, a *App, parent string, chains []string) {
	t.Helper()
	if parent == "OUTPUT" {
		parent = a.nfHelper.ChainPrefix + "OUTPUT"
		if err := a.nfHelper.IPTables4.RegisterChainPatch("mangle", parent); err != nil {
			t.Fatalf("seed shared OUTPUT chain: %v", err)
		}
		live, err := a.nfHelper.IPTables4.GetCurrentRules()
		if err != nil {
			t.Fatalf("seed OUTPUT snapshot: %v", err)
		}
		if !tableHasJump(live["mangle"], "OUTPUT", parent) {
			if err := a.nfHelper.IPTables4.Insert("mangle", "OUTPUT", 1, "-j", parent); err != nil {
				t.Fatalf("seed OUTPUT root jump: %v", err)
			}
		}
	}
	for _, ch := range chains {
		// реальный Enable регистрирует цепочку группы в том же коммите,
		// что и прыжок на неё - иначе билдер выкинет висячий прыжок
		if err := a.nfHelper.IPTables4.RegisterChainPatch("mangle", ch); err != nil {
			t.Fatalf("register group chain %s: %v", ch, err)
		}
		if err := a.nfHelper.IPTables4.Append("mangle", parent, "-j", ch); err != nil {
			t.Fatalf("seed append %s: %v", ch, err)
		}
	}
	if err := a.nfHelper.IPTables4.Commit(); err != nil {
		t.Fatalf("seed commit: %v", err)
	}
}

// jumpsOf - имена целей прыжков живой цепочки (для коротких проверок)
func jumpsOf(t *testing.T, a *App, parent string) []string {
	t.Helper()
	ipt := a.nfHelper.IPTables4
	if parent == "OUTPUT" {
		parent = a.nfHelper.ChainPrefix + "OUTPUT"
	}
	live, err := ipt.GetCurrentRules()
	if err != nil {
		t.Fatalf("GetCurrentRules: %v", err)
	}
	var out []string
	for _, rule := range live["mangle"][parent] {
		if target, ok := jumpTarget(rule); ok {
			out = append(out, target)
		}
	}
	return out
}

// дрейф детектируется: ре-инабл первой группы увёл её джамп в конец -
// ровно кейс 08.12 (warp внизу перебивал геоблок сверху)
func TestGroupJumpOrderDriftDetected(t *testing.T) {
	a, _, keys := newJumpOrderApp(t)
	// live-порядок после «ре-инабла» первой группы: [warp, local, geo]
	seedJumps(t, a, "PREROUTING", []string{keys[1], keys[2], keys[0]})
	seedJumps(t, a, "OUTPUT", []string{keys[1], keys[0]})

	if !a.groupJumpOrderDrifted() {
		t.Fatalf("drift not detected")
	}
}

// reorder: порядок возвращается к конфигу, localOnly не получает OUTPUT,
// stray OUTPUT-джамп localOnly-группы снимается
func TestReorderGroupJumps(t *testing.T) {
	a, _, keys := newJumpOrderApp(t)
	seedJumps(t, a, "PREROUTING", []string{keys[1], keys[2], keys[0]})
	seedJumps(t, a, "OUTPUT", []string{keys[1], keys[2], keys[0]})

	a.reorderGroupJumps()

	if got := jumpsOf(t, a, "PREROUTING"); !reflect.DeepEqual(got, keys) {
		t.Fatalf("PREROUTING order:\n got %v\nwant %v", got, keys)
	}
	wantOut := []string{keys[0], keys[1]}
	if got := jumpsOf(t, a, "OUTPUT"); !reflect.DeepEqual(got, wantOut) {
		t.Fatalf("OUTPUT order:\n got %v\nwant %v", got, wantOut)
	}
	if a.groupJumpOrderDrifted() {
		t.Fatalf("drift survived reorder")
	}
}

// без дрейфа enforce - no-op: порядок не меняется
func TestEnforceNoopOnCorrectOrder(t *testing.T) {
	a, _, keys := newJumpOrderApp(t)
	seedJumps(t, a, "PREROUTING", keys)
	seedJumps(t, a, "OUTPUT", []string{keys[0], keys[1]})

	a.EnforceGroupJumpOrder()

	if got := jumpsOf(t, a, "PREROUTING"); !reflect.DeepEqual(got, keys) {
		t.Fatalf("PREROUTING order changed:\n got %v\nwant %v", got, keys)
	}
}

// jumpOrderMatches: чужие правила между джампами - не дрейф, чужие
// цепочки с префиксом не учитываются, пропуск/лишний джамп - дрейф
func TestJumpOrderMatches(t *testing.T) {
	mk := func(args ...string) iptables.Rule {
		r := make(iptables.Rule, len(args))
		for i, part := range args {
			r[i] = []byte(part)
		}
		return r
	}
	live := []iptables.Rule{
		mk("-m", "set", "--match-set", "mt_x", "dst", "-j", "MARK"),
		mk("-j", "MT_a"),
		mk("-j", "MT_b"),
	}
	ours := []string{"MT_a", "MT_b"}
	if !jumpOrderMatches(live, []string{"MT_a", "MT_b"}, ours) {
		t.Fatalf("foreign rules must not count as drift")
	}
	if jumpOrderMatches(live, []string{"MT_b", "MT_a"}, ours) {
		t.Fatalf("wrong order must be drift")
	}
	if jumpOrderMatches(live, []string{"MT_a"}, ours) {
		t.Fatalf("missing jump must be drift")
	}
	if jumpOrderMatches(live, nil, ours) {
		t.Fatalf("stale owned jumps must drift when expectation is empty")
	}
}
