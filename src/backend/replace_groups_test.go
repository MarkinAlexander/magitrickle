//go:build testing

package magitrickle

// Инкрементальный bulk-PUT пользовательских групп (rev26). Шторм 09.12:
// PutGroups рвал цепочки ВСЕХ групп на каждую запись, а сбой посреди
// батча оставал рантайм полусобранным. Здесь: неизменившиеся группы
// переезжают как есть (те же RuleSet), изменившаяся пересобирается,
// список публикуется целиком.

import (
	"testing"

	groupruntime "magitrickle/groups"
	"magitrickle/models"
	"magitrickle/utils/intID"
	"magitrickle/utils/iptables"
	"magitrickle/utils/netfilterTools"
)

func newReplaceApp(t *testing.T) (*App, []intID.ID) {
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
	ids := make([]intID.ID, 0, 3)
	for _, g := range []*models.Group{
		{ID: intID.RandomID(), Name: "geo", Interface: "nwg0", Enable: true},
		{ID: intID.RandomID(), Name: "warp", Interface: "nwg1", Enable: true},
		{ID: intID.RandomID(), Name: "local", Interface: "nwg2", Enable: true, LocalOnly: true},
	} {
		rs, err := newRuleSet(groupruntime.BuildRuntimeRuleSet(g), a)
		if err != nil {
			t.Fatalf("newRuleSet: %v", err)
		}
		// «включена» без реального Enable: netlink в тесте недоступен,
		// интересует дифф и публикация списка, не iptables-работа
		rs.enabled.Store(true)
		a.userRuleSets = append(a.userRuleSets, rs)
		ids = append(ids, g.ID)
	}
	return a, ids
}

func modelsFor(a *App, ids []intID.ID) []*models.Group {
	out := make([]*models.Group, 0, len(ids))
	for i, g := range a.UserGroups() {
		m := *g.Model()
		_ = i
		out = append(out, &m)
	}
	return out
}

// тот же список (клоны моделей) - ни одна группа не пересобирается:
// RuleSet-указатели сохраняются, «запись» свободна от iptables-работы
func TestReplaceUserGroupsNoOpKeepsRuleSets(t *testing.T) {
	a, ids := newReplaceApp(t)
	before := a.UserGroups()
	if len(before) != 3 || len(ids) != 3 {
		t.Fatalf("setup: %d групп", len(before))
	}
	if failures := a.ReplaceUserGroups(modelsFor(a, ids)); len(failures) > 0 {
		t.Fatalf("no-op батч упал: %v", failures)
	}
	after := a.UserGroups()
	if len(after) != 3 {
		t.Fatalf("после no-op групп %d, want 3", len(after))
	}
	for i := range before {
		if before[i] != after[i] {
			t.Fatalf("группа %d пересобрана на no-op батче - цепочки рвутся зря", i)
		}
	}
}

// изменилась одна группа - пересобирается только она, соседние живут
func TestReplaceUserGroupsRebuildsOnlyChanged(t *testing.T) {
	a, ids := newReplaceApp(t)
	before := a.UserGroups()

	next := modelsFor(a, ids)
	next[1].Interface = "nwg9"
	if failures := a.ReplaceUserGroups(next); len(failures) > 0 {
		t.Fatalf("батч упал: %v", failures)
	}
	after := a.UserGroups()
	if len(after) != 3 {
		t.Fatalf("после батча групп %d, want 3", len(after))
	}
	if before[0] != after[0] || before[2] != after[2] {
		t.Fatalf("нетронутые группы пересобраны")
	}
	if before[1] == after[1] {
		t.Fatalf("изменившаяся группа не пересобрана (осталась на старом интерфейсе)")
	}
	if after[1].Model().Interface != "nwg9" {
		t.Fatalf("модель не обновилась: %s", after[1].Model().Interface)
	}
}

// удалённая группа уходит, порядок списка = порядок нового конфига
func TestReplaceUserGroupsDropsRemoved(t *testing.T) {
	a, ids := newReplaceApp(t)
	next := modelsFor(a, ids)
	next = append(next[:1:1], next[2:]...) // выкинуть середину
	if failures := a.ReplaceUserGroups(next); len(failures) > 0 {
		t.Fatalf("батч упал: %v", failures)
	}
	after := a.UserGroups()
	if len(after) != 2 {
		t.Fatalf("после удаления групп %d, want 2", len(after))
	}
	if after[0].Model().Name != "geo" || after[1].Model().Name != "local" {
		t.Fatalf("порядок списка не соответствует конфигу")
	}
}

// дубликат ID - отказ до любых изменений, список не тронут
func TestReplaceUserGroupsRejectsDuplicateID(t *testing.T) {
	a, ids := newReplaceApp(t)
	before := a.UserGroups()
	dup := modelsFor(a, ids)
	dup = append(dup, dup[0])
	if failures := a.ReplaceUserGroups(dup); len(failures) == 0 {
		t.Fatalf("дубль ID прошёл валидацию")
	}
	after := a.UserGroups()
	if len(after) != len(before) {
		t.Fatalf("список изменился при отказе валидации")
	}
	for i := range before {
		if before[i] != after[i] {
			t.Fatalf("группа %d пересобрана при отказе валидации", i)
		}
	}
}
