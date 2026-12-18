//go:build testing

package iptables

import (
	"testing"
)

// Висячий прыжок чужого владельца (цепочка удалена, желание осталось)
// не должен валить весь транзакт: правило выбрасывается, вернётся,
// когда владелец цепочки её создаст (прод-Кинетик 18.12.2026: прыжок
// 2ip на цепочку каскада после её удаления - каждая запись групп 500).
func TestCommitDropsForeignJumpTarget(t *testing.T) {
	fake := NewFakeIPTables(ProtocolIPv4)
	ipt := NewIPTables(fake)
	ipt.SetOwnChainPrefix("MT_")

	if err := ipt.RegisterChainPatch("mangle", "MT_2ip"); err != nil {
		t.Fatal(err)
	}
	if err := ipt.Append("mangle", "MT_2ip", "-m", "set", "--match-set", "mt_2ip_4", "dst", "-j", "MT_476c7935"); err != nil {
		t.Fatal(err)
	}
	if err := ipt.Append("mangle", "MT_2ip", "-j", "RETURN"); err != nil {
		t.Fatal(err)
	}
	if err := ipt.Commit(); err != nil {
		t.Fatalf("commit failed on foreign dangling jump: %v", err)
	}

	rules := fake.GetRules("mangle", "MT_2ip")
	if len(rules) != 1 || rules[0][len(rules[0])-1] != "RETURN" {
		t.Fatalf("foreign jump must be dropped, healthy rule kept: %v", rules)
	}
}

// Прыжок на существующую цепочку сохраняется.
func TestCommitKeepsJumpToLiveChain(t *testing.T) {
	fake := NewFakeIPTables(ProtocolIPv4)
	fake.SetInitialRules("mangle", "MT_hook", [][]string{
		{"-m", "mark", "--mark", "1", "-j", "RETURN"},
	})
	ipt := NewIPTables(fake)
	ipt.SetOwnChainPrefix("MT_")

	if err := ipt.RegisterChainPatch("mangle", "MT_2ip"); err != nil {
		t.Fatal(err)
	}
	if err := ipt.Append("mangle", "MT_2ip", "-j", "MT_hook"); err != nil {
		t.Fatal(err)
	}
	if err := ipt.Commit(); err != nil {
		t.Fatal(err)
	}

	rules := fake.GetRules("mangle", "MT_2ip")
	if len(rules) != 1 || rules[0][len(rules[0])-1] != "MT_hook" {
		t.Fatalf("jump to live chain must survive: %v", rules)
	}
}
