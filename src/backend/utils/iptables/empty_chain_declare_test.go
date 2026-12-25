//go:build testing

package iptables

import (
	"testing"
)

// TestEmptyChainDeclare - пустая цепочка-таргет (MT_OUTPUT без собственных
// правил) обязана объявляться в потоке рестора: после сноса ndm прыжки
// -j MT_OUTPUT валили весь рестор ("Couldn't load target MT_OUTPUT"),
// каждая запись групп отдавала 500, пока рестарт MT не пересоздавал
// цепочку (прод-Кинетик 5.2.2, 25.12.2026).
func TestEmptyChainDeclare(t *testing.T) {
	fake := NewFakeIPTables(ProtocolIPv4)
	// начальное состояние после сноса ndm: OUTPUT пуст, MT_OUTPUT нет
	ipt := NewIPTables(fake)

	if err := ipt.RegisterChainPatch("mangle", "MT_OUTPUT"); err != nil {
		t.Fatalf("RegisterChainPatch MT_OUTPUT: %v", err)
	}
	if err := ipt.RegisterChainPatch("mangle", "OUTPUT"); err != nil {
		t.Fatalf("RegisterChainPatch OUTPUT: %v", err)
	}
	if err := ipt.Insert("mangle", "OUTPUT", 1, "-j", "MT_OUTPUT"); err != nil {
		t.Fatalf("Insert OUTPUT jump: %v", err)
	}
	if err := ipt.RegisterChainPatch("mangle", "MT_grp1"); err != nil {
		t.Fatalf("RegisterChainPatch MT_grp1: %v", err)
	}
	if err := ipt.Append("mangle", "MT_grp1", "-m", "set", "--match-set", "mt_grp1_4", "dst", "-j", "MARK"); err != nil {
		t.Fatalf("Append group rule: %v", err)
	}

	if err := ipt.Commit(); err != nil {
		t.Fatalf("Commit failed: %v", err)
	}

	if !fake.ChainExists("mangle", "MT_OUTPUT") {
		t.Fatal("пустая цепочка MT_OUTPUT не объявлена в потоке рестора")
	}
	jumps := fake.GetRules("mangle", "OUTPUT")
	found := false
	for _, r := range jumps {
		if len(r) == 2 && r[0] == "-j" && r[1] == "MT_OUTPUT" {
			found = true
		}
	}
	if !found {
		t.Fatalf("прыжка -j MT_OUTPUT в OUTPUT нет: %v", jumps)
	}

	// повторный коммит: дубль объявления не должен ломать рестора
	if err := ipt.Commit(); err != nil {
		t.Fatalf("повторный Commit failed: %v", err)
	}
}
