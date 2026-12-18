//go:build testing

package iptables

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// TestChainPatch проверяет, что правила добавляются к существующим
func TestChainPatch(t *testing.T) {
	fake := NewFakeIPTables(ProtocolIPv4)

	// Начальное состояние: в chain уже есть правила
	fake.SetInitialRules("filter", "FORWARD", [][]string{
		{"-i", "eth0", "-j", "ACCEPT"},
		{"-i", "eth1", "-j", "DROP"},
	})

	ipt := NewIPTables(fake)

	// Регистрируем chain как overlay
	err := ipt.RegisterChainPatch("filter", "FORWARD")
	if err != nil {
		t.Fatalf("RegisterChainPatch failed: %v", err)
	}

	// Добавляем новое правило
	err = ipt.Append("filter", "FORWARD", "-i", "eth2", "-j", "ACCEPT")
	if err != nil {
		t.Fatalf("Append failed: %v", err)
	}

	// Коммитим
	err = ipt.Commit()
	if err != nil {
		t.Fatalf("Commit failed: %v", err)
	}

	// Проверяем результат: старые правила должны остаться, новое добавиться в конец
	rules := fake.GetRules("filter", "FORWARD")
	expected := [][]string{
		{"-i", "eth0", "-j", "ACCEPT"},
		{"-i", "eth1", "-j", "DROP"},
		{"-i", "eth2", "-j", "ACCEPT"},
	}

	if !reflect.DeepEqual(rules, expected) {
		t.Errorf("Patch failed.\nExpected: %v\nGot: %v", expected, rules)
	}
}

// TestChainPatchDelete проверяет удаление правил в overlay режиме
func TestChainPatchDelete(t *testing.T) {
	fake := NewFakeIPTables(ProtocolIPv4)

	fake.SetInitialRules("filter", "INPUT", [][]string{
		{"-p", "tcp", "--dport", "22", "-j", "ACCEPT"},
		{"-p", "tcp", "--dport", "80", "-j", "ACCEPT"},
		{"-p", "tcp", "--dport", "443", "-j", "ACCEPT"},
	})

	ipt := NewIPTables(fake)

	err := ipt.RegisterChainPatch("filter", "INPUT")
	if err != nil {
		t.Fatalf("RegisterChainPatch failed: %v", err)
	}

	// Удаляем правило для порта 80
	err = ipt.Delete("filter", "INPUT", "-p", "tcp", "--dport", "80", "-j", "ACCEPT")
	if err != nil {
		t.Fatalf("Delete failed: %v", err)
	}

	err = ipt.Commit()
	if err != nil {
		t.Fatalf("Commit failed: %v", err)
	}

	rules := fake.GetRules("filter", "INPUT")
	expected := [][]string{
		{"-p", "tcp", "--dport", "22", "-j", "ACCEPT"},
		{"-p", "tcp", "--dport", "443", "-j", "ACCEPT"},
	}

	if !reflect.DeepEqual(rules, expected) {
		t.Errorf("Patch delete failed.\nExpected: %v\nGot: %v", expected, rules)
	}
}

// TestChainPatchInsert проверяет вставку правил в начало
func TestChainPatchInsert(t *testing.T) {
	fake := NewFakeIPTables(ProtocolIPv4)

	fake.SetInitialRules("filter", "OUTPUT", [][]string{
		{"-d", "10.0.0.0/8", "-j", "ACCEPT"},
	})

	ipt := NewIPTables(fake)

	err := ipt.RegisterChainPatch("filter", "OUTPUT")
	if err != nil {
		t.Fatalf("RegisterChainPatch failed: %v", err)
	}

	// Вставляем правило в начало (позиция 1)
	err = ipt.Insert("filter", "OUTPUT", 1, "-d", "192.168.0.0/16", "-j", "ACCEPT")
	if err != nil {
		t.Fatalf("Insert failed: %v", err)
	}

	err = ipt.Commit()
	if err != nil {
		t.Fatalf("Commit failed: %v", err)
	}

	rules := fake.GetRules("filter", "OUTPUT")
	expected := [][]string{
		{"-d", "192.168.0.0/16", "-j", "ACCEPT"},
		{"-d", "10.0.0.0/8", "-j", "ACCEPT"},
	}

	if !reflect.DeepEqual(rules, expected) {
		t.Errorf("Patch insert failed.\nExpected: %v\nGot: %v", expected, rules)
	}
}

// TestChainPatchNoDuplicates проверяет, что дубликаты не добавляются
func TestChainPatchNoDuplicates(t *testing.T) {
	fake := NewFakeIPTables(ProtocolIPv4)

	fake.SetInitialRules("filter", "FORWARD", [][]string{
		{"-i", "eth0", "-j", "ACCEPT"},
	})

	ipt := NewIPTables(fake)

	err := ipt.RegisterChainPatch("filter", "FORWARD")
	if err != nil {
		t.Fatalf("RegisterChainPatch failed: %v", err)
	}

	// Пытаемся добавить уже существующее правило
	err = ipt.Append("filter", "FORWARD", "-i", "eth0", "-j", "ACCEPT")
	if err != nil {
		t.Fatalf("Append failed: %v", err)
	}

	err = ipt.Commit()
	if err != nil {
		t.Fatalf("Commit failed: %v", err)
	}

	rules := fake.GetRules("filter", "FORWARD")
	expected := [][]string{
		{"-i", "eth0", "-j", "ACCEPT"},
	}

	if !reflect.DeepEqual(rules, expected) {
		t.Errorf("Patch should not duplicate rules.\nExpected: %v\nGot: %v", expected, rules)
	}
}

// TestChainOverride проверяет полную замену chain
func TestChainOverride(t *testing.T) {
	fake := NewFakeIPTables(ProtocolIPv4)

	// Начальное состояние: chain с правилами
	fake.SetInitialRules("nat", "PREROUTING", [][]string{
		{"-p", "tcp", "--dport", "80", "-j", "REDIRECT", "--to-port", "8080"},
		{"-p", "tcp", "--dport", "443", "-j", "REDIRECT", "--to-port", "8443"},
	})

	ipt := NewIPTables(fake)

	// Регистрируем как override - полная замена
	err := ipt.RegisterChainOverride("nat", "PREROUTING")
	if err != nil {
		t.Fatalf("RegisterChainOverride failed: %v", err)
	}

	// Добавляем новые правила (они заменят старые)
	err = ipt.Append("nat", "PREROUTING", "-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-port", "5353")
	if err != nil {
		t.Fatalf("Append failed: %v", err)
	}

	err = ipt.Commit()
	if err != nil {
		t.Fatalf("Commit failed: %v", err)
	}

	// Проверяем: старые правила должны исчезнуть, остаться только новое
	rules := fake.GetRules("nat", "PREROUTING")
	expected := [][]string{
		{"-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-port", "5353"},
	}

	if !reflect.DeepEqual(rules, expected) {
		t.Errorf("Override failed.\nExpected: %v\nGot: %v", expected, rules)
	}
}

// TestChainOverrideMultipleRules проверяет замену несколькими правилами
func TestChainOverrideMultipleRules(t *testing.T) {
	fake := NewFakeIPTables(ProtocolIPv4)

	fake.SetInitialRules("mangle", "PREROUTING", [][]string{
		{"-j", "OLD_CHAIN"},
	})

	ipt := NewIPTables(fake)

	err := ipt.RegisterChainOverride("mangle", "PREROUTING")
	if err != nil {
		t.Fatalf("RegisterChainOverride failed: %v", err)
	}

	// Добавляем несколько правил
	err = ipt.Append("mangle", "PREROUTING", "-j", "MARK", "--set-mark", "1")
	if err != nil {
		t.Fatalf("Append 1 failed: %v", err)
	}

	err = ipt.Append("mangle", "PREROUTING", "-j", "MARK", "--set-mark", "2")
	if err != nil {
		t.Fatalf("Append 2 failed: %v", err)
	}

	err = ipt.Append("mangle", "PREROUTING", "-j", "CONNMARK", "--save-mark")
	if err != nil {
		t.Fatalf("Append 3 failed: %v", err)
	}

	err = ipt.Commit()
	if err != nil {
		t.Fatalf("Commit failed: %v", err)
	}

	rules := fake.GetRules("mangle", "PREROUTING")
	expected := [][]string{
		{"-j", "MARK", "--set-mark", "1"},
		{"-j", "MARK", "--set-mark", "2"},
		{"-j", "CONNMARK", "--save-mark"},
	}

	if !reflect.DeepEqual(rules, expected) {
		t.Errorf("Override with multiple rules failed.\nExpected: %v\nGot: %v", expected, rules)
	}
}

// TestChainOverrideNoChangeIfSame проверяет, что если правила не изменились, ничего не происходит
func TestChainOverrideNoChangeIfSame(t *testing.T) {
	fake := NewFakeIPTables(ProtocolIPv4)

	fake.SetInitialRules("filter", "TEST", [][]string{
		{"-j", "ACCEPT"},
	})

	ipt := NewIPTables(fake)

	err := ipt.RegisterChainOverride("filter", "TEST")
	if err != nil {
		t.Fatalf("RegisterChainOverride failed: %v", err)
	}

	// Добавляем то же самое правило
	err = ipt.Append("filter", "TEST", "-j", "ACCEPT")
	if err != nil {
		t.Fatalf("Append failed: %v", err)
	}

	err = ipt.Commit()
	if err != nil {
		t.Fatalf("Commit failed: %v", err)
	}

	rules := fake.GetRules("filter", "TEST")
	expected := [][]string{
		{"-j", "ACCEPT"},
	}

	if !reflect.DeepEqual(rules, expected) {
		t.Errorf("Override same rules failed.\nExpected: %v\nGot: %v", expected, rules)
	}
}

// TestChainDelete проверяет удаление chain
func TestChainDelete(t *testing.T) {
	fake := NewFakeIPTables(ProtocolIPv4)

	// Создаём chain с правилами
	fake.SetInitialRules("filter", "MY_CHAIN", [][]string{
		{"-j", "ACCEPT"},
		{"-j", "DROP"},
	})

	ipt := NewIPTables(fake)

	// Регистрируем для удаления
	err := ipt.RegisterChainDelete("filter", "MY_CHAIN")
	if err != nil {
		t.Fatalf("RegisterChainDelete failed: %v", err)
	}

	err = ipt.Commit()
	if err != nil {
		t.Fatalf("Commit failed: %v", err)
	}

	// Проверяем, что chain удалён
	if fake.ChainExists("filter", "MY_CHAIN") {
		t.Error("Chain should be deleted but still exists")
	}
}

// TestChainDeleteEmpty проверяет удаление пустого chain
func TestChainDeleteEmpty(t *testing.T) {
	fake := NewFakeIPTables(ProtocolIPv4)

	// Создаём пустой chain
	fake.SetInitialRules("filter", "EMPTY_CHAIN", [][]string{})

	ipt := NewIPTables(fake)

	err := ipt.RegisterChainDelete("filter", "EMPTY_CHAIN")
	if err != nil {
		t.Fatalf("RegisterChainDelete failed: %v", err)
	}

	err = ipt.Commit()
	if err != nil {
		t.Fatalf("Commit failed: %v", err)
	}

	if fake.ChainExists("filter", "EMPTY_CHAIN") {
		t.Error("Empty chain should be deleted but still exists")
	}
}

// TestChainDeleteNonExistent проверяет, что удаление несуществующего chain не вызывает ошибок
func TestChainDeleteNonExistent(t *testing.T) {
	fake := NewFakeIPTables(ProtocolIPv4)

	// НЕ создаём chain - он не существует

	ipt := NewIPTables(fake)

	err := ipt.RegisterChainDelete("filter", "NON_EXISTENT")
	if err != nil {
		t.Fatalf("RegisterChainDelete failed: %v", err)
	}

	// Commit не должен падать
	err = ipt.Commit()
	if err != nil {
		t.Fatalf("Commit failed: %v", err)
	}

	// Chain по-прежнему не существует
	if fake.ChainExists("filter", "NON_EXISTENT") {
		t.Error("Non-existent chain should not be created")
	}
}

// TestChainDeleteIgnoresAppend проверяет, что Append/Insert/Delete игнорируются для удаляемого chain
func TestChainDeleteIgnoresAppend(t *testing.T) {
	fake := NewFakeIPTables(ProtocolIPv4)

	fake.SetInitialRules("filter", "TO_DELETE", [][]string{
		{"-j", "ACCEPT"},
	})

	ipt := NewIPTables(fake)

	err := ipt.RegisterChainDelete("filter", "TO_DELETE")
	if err != nil {
		t.Fatalf("RegisterChainDelete failed: %v", err)
	}

	// Эти операции должны быть проигнорированы
	_ = ipt.Append("filter", "TO_DELETE", "-j", "DROP")
	_ = ipt.Insert("filter", "TO_DELETE", 1, "-j", "LOG")
	_ = ipt.Delete("filter", "TO_DELETE", "-j", "ACCEPT")

	err = ipt.Commit()
	if err != nil {
		t.Fatalf("Commit failed: %v", err)
	}

	if fake.ChainExists("filter", "TO_DELETE") {
		t.Error("Chain should be deleted")
	}
}

// TestMixedChainTypes проверяет работу разных типов chain в одной таблице
func TestMixedChainTypes(t *testing.T) {
	fake := NewFakeIPTables(ProtocolIPv4)

	// Начальное состояние
	fake.SetInitialRules("filter", "INPUT", [][]string{
		{"-j", "ACCEPT"},
	})
	fake.SetInitialRules("filter", "FORWARD", [][]string{
		{"-j", "OLD_RULE"},
	})
	fake.SetInitialRules("filter", "TO_DELETE", [][]string{
		{"-j", "SOMETHING"},
	})

	ipt := NewIPTables(fake)

	// INPUT - overlay (добавляем к существующим)
	_ = ipt.RegisterChainPatch("filter", "INPUT")
	_ = ipt.Append("filter", "INPUT", "-j", "DROP")

	// FORWARD - override (заменяем полностью)
	_ = ipt.RegisterChainOverride("filter", "FORWARD")
	_ = ipt.Append("filter", "FORWARD", "-j", "NEW_RULE")

	// TO_DELETE - удаляем
	_ = ipt.RegisterChainDelete("filter", "TO_DELETE")

	err := ipt.Commit()
	if err != nil {
		t.Fatalf("Commit failed: %v", err)
	}

	// Проверяем INPUT (overlay)
	inputRules := fake.GetRules("filter", "INPUT")
	expectedInput := [][]string{
		{"-j", "ACCEPT"},
		{"-j", "DROP"},
	}
	if !reflect.DeepEqual(inputRules, expectedInput) {
		t.Errorf("INPUT overlay failed.\nExpected: %v\nGot: %v", expectedInput, inputRules)
	}

	// Проверяем FORWARD (override)
	forwardRules := fake.GetRules("filter", "FORWARD")
	expectedForward := [][]string{
		{"-j", "NEW_RULE"},
	}
	if !reflect.DeepEqual(forwardRules, expectedForward) {
		t.Errorf("FORWARD override failed.\nExpected: %v\nGot: %v", expectedForward, forwardRules)
	}

	// Проверяем TO_DELETE (должен быть удалён)
	if fake.ChainExists("filter", "TO_DELETE") {
		t.Error("TO_DELETE chain should not exist")
	}
}

// TestMultipleCommits проверяет несколько последовательных коммитов
func TestMultipleCommits(t *testing.T) {
	fake := NewFakeIPTables(ProtocolIPv4)

	ipt := NewIPTables(fake)

	// Первый коммит: создаём chain
	_ = ipt.RegisterChainOverride("filter", "MY_CHAIN")
	_ = ipt.Append("filter", "MY_CHAIN", "-j", "ACCEPT")

	err := ipt.Commit()
	if err != nil {
		t.Fatalf("First commit failed: %v", err)
	}

	rules := fake.GetRules("filter", "MY_CHAIN")
	if len(rules) != 1 || rules[0][1] != "ACCEPT" {
		t.Errorf("After first commit: %v", rules)
	}

	// Второй коммит: добавляем ещё правило
	_ = ipt.Append("filter", "MY_CHAIN", "-j", "DROP")

	err = ipt.Commit()
	if err != nil {
		t.Fatalf("Second commit failed: %v", err)
	}

	rules = fake.GetRules("filter", "MY_CHAIN")
	expected := [][]string{
		{"-j", "ACCEPT"},
		{"-j", "DROP"},
	}
	if !reflect.DeepEqual(rules, expected) {
		t.Errorf("After second commit.\nExpected: %v\nGot: %v", expected, rules)
	}
}

// TestIPv6 проверяет работу с IPv6
func TestIPv6(t *testing.T) {
	fake := NewFakeIPTables(ProtocolIPv6)

	ipt := NewIPTables(fake)

	if ipt.Proto() != ProtocolIPv6 {
		t.Error("Protocol should be IPv6")
	}

	_ = ipt.RegisterChainOverride("filter", "INPUT")
	_ = ipt.Append("filter", "INPUT", "-s", "::1", "-j", "ACCEPT")

	err := ipt.Commit()
	if err != nil {
		t.Fatalf("Commit failed: %v", err)
	}

	rules := fake.GetRules("filter", "INPUT")
	expected := [][]string{
		{"-s", "::1", "-j", "ACCEPT"},
	}

	if !reflect.DeepEqual(rules, expected) {
		t.Errorf("IPv6 rules failed.\nExpected: %v\nGot: %v", expected, rules)
	}
}

// TestErrorOnUninitializedChain проверяет ошибку при работе с незарегистрированным chain
func TestErrorOnUninitializedChain(t *testing.T) {
	fake := NewFakeIPTables(ProtocolIPv4)
	ipt := NewIPTables(fake)

	err := ipt.Append("filter", "NONEXISTENT", "-j", "ACCEPT")
	if err != ErrChainNotInitialized {
		t.Errorf("Expected ErrChainNotInitialized, got: %v", err)
	}

	err = ipt.Insert("filter", "NONEXISTENT", 1, "-j", "ACCEPT")
	if err != ErrChainNotInitialized {
		t.Errorf("Expected ErrChainNotInitialized, got: %v", err)
	}

	err = ipt.Delete("filter", "NONEXISTENT", "-j", "ACCEPT")
	if err != ErrChainNotInitialized {
		t.Errorf("Expected ErrChainNotInitialized, got: %v", err)
	}
}

// TestPatchRemovesDuplicates проверяет удаление дубликатов в overlay
func TestPatchRemovesDuplicates(t *testing.T) {
	fake := NewFakeIPTables(ProtocolIPv4)

	// Начальное состояние с дубликатами
	fake.SetInitialRules("filter", "FORWARD", [][]string{
		{"-j", "ACCEPT"},
		{"-j", "ACCEPT"}, // дубликат
		{"-j", "DROP"},
	})

	ipt := NewIPTables(fake)

	err := ipt.RegisterChainPatch("filter", "FORWARD")
	if err != nil {
		t.Fatalf("RegisterChainPatch failed: %v", err)
	}

	// Append того же правила должен удалить дубликаты, но не добавить новое
	err = ipt.Append("filter", "FORWARD", "-j", "ACCEPT")
	if err != nil {
		t.Fatalf("Append failed: %v", err)
	}

	err = ipt.Commit()
	if err != nil {
		t.Fatalf("Commit failed: %v", err)
	}

	rules := fake.GetRules("filter", "FORWARD")
	// Должен остаться только один -j ACCEPT и один -j DROP
	expected := [][]string{
		{"-j", "ACCEPT"},
		{"-j", "DROP"},
	}

	if !reflect.DeepEqual(rules, expected) {
		t.Errorf("Patch duplicate removal failed.\nExpected: %v\nGot: %v", expected, rules)
	}
}

// TestRestoreErrorContext: ошибка iptables-restore должна называть
// конкретную строку потока, а не безликое "line N failed"
func TestRestoreErrorContext(t *testing.T) {
	stream := "*mangle\n:MT_a - -\n-A MT_a -j MARK\n-A MT_b -j FOO\nCOMMIT\n"
	stderr := "iptables-restore: line 4 failed\n"
	got := restoreErrorContext(stderr, []byte(stream))
	want := ` (stream line 4: "-A MT_b -j FOO")`
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if got := restoreErrorContext("no line info", []byte(stream)); got != "" {
		t.Fatalf("want empty, got %q", got)
	}
	// nf_tables-формат (живой кейс owrt 17.12.2026): "line N: OP failed",
	// прежний регэксп без ": OP" его не матчил и контекст терялся
	nft := "iptables-restore v1.8.10 (nf_tables): \nline 4: RULE_DELETE failed (No such file or directory): rule in chain MT_OUTPUT\n"
	if got := restoreErrorContext(nft, []byte(stream)); got != want {
		t.Fatalf("nf_tables формат: got %q, want %q", got, want)
	}
	if got := restoreErrorContext("line 99 failed", []byte(stream)); got != "" {
		t.Fatalf("line beyond stream: want empty, got %q", got)
	}
}

// recordingFake пишет вызовы Restore - для проверки потабличного фолбэка
type recordingFake struct {
	*FakeIPTables
	calls [][]byte
	// failMultiTable: отказ на общем потоке из 2+ таблиц, успех потаблично
	failMultiTable bool
	// failAll: отказ всегда (тест честной ошибки)
	failAll bool
}

func (r *recordingFake) Restore(data []byte) error {
	r.calls = append(r.calls, append([]byte(nil), data...))
	if r.failAll {
		return errRestoreBoom
	}
	if r.failMultiTable && countCommits(data) > 1 {
		return errRestoreBoom
	}
	return r.FakeIPTables.Restore(data)
}

func countCommits(data []byte) int {
	return bytes.Count(data, []byte("COMMIT"))
}

var errRestoreBoom = errors.New("restore boom: line 70 failed (COMMIT)")

// Потабличный фолбэк (инцидент геоблока 03.11): отказ общего потока двух
// таблиц раньше валил всё - теперь таблицы досылаются по одной, хвост
// failed-стрима уходит в ошибку с именем таблицы.
func TestCommitPerTableFallback(t *testing.T) {
	rec := &recordingFake{FakeIPTables: NewFakeIPTables(ProtocolIPv4), failMultiTable: true}
	ipt := NewIPTables(rec)

	if err := ipt.RegisterChainOverride("filter", "MT_a2069f35"); err != nil {
		t.Fatal(err)
	}
	if err := ipt.Append("filter", "MT_a2069f35", "-m", "set", "--match-set", "mt_a2069f35_4", "dst", "-j", "ACCEPT"); err != nil {
		t.Fatal(err)
	}
	if err := ipt.RegisterChainOverride("nat", "MT_d0bb14fb"); err != nil {
		t.Fatal(err)
	}
	if err := ipt.Append("nat", "MT_d0bb14fb", "-m", "set", "--match-set", "mt_d0bb14fb_4", "dst", "-j", "MASQUERADE"); err != nil {
		t.Fatal(err)
	}

	if err := ipt.Commit(); err != nil {
		t.Fatalf("фолбэк должен спасать таблицы по одной: %v", err)
	}
	// вызов 1 - общий поток (отказ), 2 - пересборка на свежем снимке
	// (отказ), 3 и 4 - filter и nat по отдельности
	if len(rec.calls) != 4 {
		t.Fatalf("restore вызовов: %d, ждём 4 (общий + пересборка + 2 таблицы)", len(rec.calls))
	}
	if countCommits(rec.calls[0]) != 2 {
		t.Fatalf("первый вызов должен нести обе таблицы: %q", rec.calls[0])
	}
	if !rec.ChainExists("filter", "MT_a2069f35") {
		t.Fatal("filter не доехал в фолбэке")
	}
	if !rec.ChainExists("nat", "MT_d0bb14fb") {
		t.Fatal("nat не доехал в фолбэке")
	}
	// следующая Commit чистая (дифф пустой) - ошибок не рождает
	if err := ipt.Commit(); err != nil {
		t.Fatalf("повторный коммит должен проходить: %v", err)
	}
}

// Честная ошибка: если таблица не проходит даже потаблично - Commit
// возвращает ошибку с именем таблицы (а не молча теряет).
func TestCommitFallbackReportsFailedTable(t *testing.T) {
	rec := &recordingFake{FakeIPTables: NewFakeIPTables(ProtocolIPv4), failAll: true}
	ipt := NewIPTables(rec)
	if err := ipt.RegisterChainOverride("filter", "MT_x"); err != nil {
		t.Fatal(err)
	}
	if err := ipt.Append("filter", "MT_x", "-j", "ACCEPT"); err != nil {
		t.Fatal(err)
	}
	err := ipt.Commit()
	if err == nil {
		t.Fatal("упорный отказ должен возвращать ошибку")
	}
	if !strings.Contains(err.Error(), "table filter") {
		t.Fatalf("ошибка должна называть таблицу: %v", err)
	}
}

// Кламп -I: живой restore (1.4.21) отвергает номер за пределами цепочки -
// в потоке должен оказаться зажатый номер, а не исходный.
func TestChainPatchInsertClampedInStream(t *testing.T) {
	rec := &recordingFake{FakeIPTables: NewFakeIPTables(ProtocolIPv4)}
	rec.SetInitialRules("nat", "PREROUTING", [][]string{
		{"-j", "NDM_A"}, {"-j", "NDM_B"},
	})
	// цепочка-таргет существует: реальный MT_DNSOR живёт в nat с момента
	// старта, прыжок на неё легитимен
	rec.SetInitialRules("nat", "MT_DNSOR", [][]string{
		{"-j", "RETURN"},
	})
	ipt := NewIPTables(rec)
	if err := ipt.RegisterChainPatch("nat", "PREROUTING"); err != nil {
		t.Fatal(err)
	}
	// номер 100 при живых двух правилах: реальный restore ответил бы
	// "line number out of range" и унёс COMMIT
	if err := ipt.Insert("nat", "PREROUTING", 100, "-j", "MT_DNSOR"); err != nil {
		t.Fatal(err)
	}
	if err := ipt.Commit(); err != nil {
		t.Fatalf("клёмпнутый -I должен проходить: %v", err)
	}
	var insertLine []byte
	for _, call := range rec.calls {
		for _, line := range bytes.Split(call, []byte("\n")) {
			if bytes.HasPrefix(line, []byte("-I PREROUTING")) {
				insertLine = line
			}
		}
	}
	if insertLine == nil {
		t.Fatal("-I не ушёл в поток")
	}
	if !bytes.Contains(insertLine, []byte("-I PREROUTING 3 ")) {
		t.Fatalf("-I должен быть зажат к 3 (живых правил 2): %q", insertLine)
	}
}

// invalidOption - обе формулировки сборок без -w: iptables legacy
// ("invalid option") и busybox/другие ("unrecognized option") - живые
// случаи: Кинетик и OpenWrt 24.10 (инцидент rev18 на 0.62).
func TestInvalidOptionPhrases(t *testing.T) {
	cases := map[string]bool{
		"iptables-save: invalid option -- 'w'":  true,
		"iptables-save: unrecognized option: w": true,
		"Look at manual page `iptables-save.8'": false,
		"iptables-restore: line 70 failed":      false,
		"":                                      false,
	}
	for stderr, want := range cases {
		if got := invalidOption(stderr); got != want {
			t.Fatalf("invalidOption(%q) = %v, ждём %v", stderr, got, want)
		}
	}
}

// racingFake подражает параллельному писателю в окне Save->Restore: у
// правила есть снапшок на Save, но к моменту Restore его уже снял чужой
// процесс (каскадные OUTPUT-хуки mawg, ndm Кинетика) - restore
// отказывает RULE_DELETE no such rule.
type racingFake struct {
	*FakeIPTables
	raced bool
}

func (r *racingFake) Restore(data []byte) error {
	if !r.raced && bytes.Contains(data, []byte("\n-D ")) {
		r.raced = true
		// чужой писатель снял все правила между Save и Restore
		r.FakeIPTables.rules = map[string]map[string][]Rule{}
		return fmt.Errorf("iptables-restore failed: exit status 4: iptables-restore v1.8.10 (nf_tables): \nline 24: RULE_DELETE failed (No such file or directory): rule in chain OUTPUT\n")
	}
	return r.FakeIPTables.Restore(data)
}

// TestCommitRetriesOnVanishedRule: желание delete правила, исчезнувшего в
// окне Save->Restore, не должно валить коммит - поток пересобирается на
// свежем снимке (delete отсутствующего скипается) и повторяется раз
// (живой кейс owrt 16.12.2026: 500 на bulk-PUT групп).
func TestCommitRetriesOnVanishedRule(t *testing.T) {
	fake := &racingFake{FakeIPTables: NewFakeIPTables(ProtocolIPv4)}
	fake.SetInitialRules("mangle", "OUTPUT", [][]string{{"-j", "MT_g1"}})
	ipt := NewIPTables(fake)
	if err := ipt.RegisterChainPatch("mangle", "OUTPUT"); err != nil {
		t.Fatal(err)
	}
	if err := ipt.Delete("mangle", "OUTPUT", "-j", "MT_g1"); err != nil {
		t.Fatal(err)
	}
	if err := ipt.Commit(); err != nil {
		t.Fatalf("Commit должен пережить исчезнувшее правило: %v", err)
	}
	if got := fake.GetRules("mangle", "OUTPUT"); len(got) != 0 {
		t.Fatalf("правило должно быть снято повтором: %v", got)
	}
	if !fake.raced {
		t.Fatal("тест не воспроизвёл гонку")
	}
}

// Живой кейс owrt 17.12.2026 (500 на PUT override, вечный откат
// транзакта reconcile): объявление пользовательской цепочки в потоке
// restore прячет её kernel-правила от -D (iptables-nft) - RULE_DELETE
// ENOENT по существующему правилу. build() объявляет только
// отсутствующие в kernel цепочки: по существующей операции идут по имени.
func TestCommitSkipsDeclarationForExistingChain(t *testing.T) {
	rec := &recordingFake{FakeIPTables: NewFakeIPTables(ProtocolIPv4)}
	rec.SetInitialRules("mangle", "MT_OUTPUT", [][]string{{"-j", "MT_g1"}})
	ipt := NewIPTables(rec)
	if err := ipt.RegisterChainPatch("mangle", "MT_OUTPUT"); err != nil {
		t.Fatal(err)
	}
	if err := ipt.Delete("mangle", "MT_OUTPUT", "-j", "MT_g1"); err != nil {
		t.Fatal(err)
	}
	if err := ipt.Commit(); err != nil {
		t.Fatal(err)
	}
	stream := string(rec.calls[0])
	if strings.Contains(stream, ":MT_OUTPUT -") {
		t.Fatalf("существующая цепочка не должна объявляться: %q", stream)
	}
	if !strings.Contains(stream, "-D MT_OUTPUT -j MT_g1") {
		t.Fatalf("в потоке должен быть -D по существующему правилу: %q", stream)
	}
	if got := rec.GetRules("mangle", "MT_OUTPUT"); len(got) != 0 {
		t.Fatalf("правило должно быть снято: %v", got)
	}
}

// Новая цепочка обязана объявляться - иначе restore не примет -A.
func TestCommitDeclaresNewChain(t *testing.T) {
	rec := &recordingFake{FakeIPTables: NewFakeIPTables(ProtocolIPv4)}
	ipt := NewIPTables(rec)
	if err := ipt.RegisterChainOverride("mangle", "MT_new"); err != nil {
		t.Fatal(err)
	}
	if err := ipt.Append("mangle", "MT_new", "-j", "ACCEPT"); err != nil {
		t.Fatal(err)
	}
	if err := ipt.Commit(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rec.calls[0]), ":MT_new - [0:0]") {
		t.Fatalf("новая цепочка должна объявляться в потоке: %q", rec.calls[0])
	}
}

// Канонизация mark-чисел: save отдаёт 0x-hex, желания - десятичные; без
// приведения сравнение всегда расходится (churn -F/-A и вечные "hooks
// missing" на reconcile, живой кейс owrt 17.12.2026).
func TestSnapshotMarkCanonicalization(t *testing.T) {
	rec := &recordingFake{FakeIPTables: NewFakeIPTables(ProtocolIPv4)}
	rec.SetInitialRules("mangle", "MT_OUTPUT", [][]string{
		{"-m", "mark", "--mark", "0x4d616796", "-j", "RETURN"},
	})
	ipt := NewIPTables(rec)
	if err := ipt.RegisterChainPatch("mangle", "MT_OUTPUT"); err != nil {
		t.Fatal(err)
	}
	if err := ipt.Delete("mangle", "MT_OUTPUT", "-m", "mark", "--mark", "1298229142", "-j", "RETURN"); err != nil {
		t.Fatal(err)
	}
	if err := ipt.Commit(); err != nil {
		t.Fatal(err)
	}
	if got := rec.GetRules("mangle", "MT_OUTPUT"); len(got) != 0 {
		t.Fatalf("hex-правило должно сниматься десятичным желанием: %v", got)
	}
}

// Переопределение существующей цепочки с hex-марками: после канонизации
// снапшот равен желаниям - коммит без работы (не вечный -F/-A).
func TestOverrideStableAcrossMarkNotation(t *testing.T) {
	rec := &recordingFake{FakeIPTables: NewFakeIPTables(ProtocolIPv4)}
	rec.SetInitialRules("mangle", "MT_g", [][]string{
		{"-m", "set", "--match-set", "mt_g_4", "dst", "-j", "MARK", "--set-mark", "0x4d616793"},
	})
	ipt := NewIPTables(rec)
	if err := ipt.RegisterChainOverride("mangle", "MT_g"); err != nil {
		t.Fatal(err)
	}
	if err := ipt.Append("mangle", "MT_g", "-m", "set", "--match-set", "mt_g_4", "dst", "-j", "MARK", "--set-mark", "1298229139"); err != nil {
		t.Fatal(err)
	}
	if err := ipt.Commit(); err != nil {
		t.Fatal(err)
	}
	if len(rec.calls) != 0 {
		t.Fatalf("идентичная запись не должна порождать поток: %q", rec.calls[0])
	}
}

// Снос цепочки снимает прыжки на неё со всех цепочек стола - включая
// осиротевший legacy-прыжок на базовой цепочке, который не держит ни
// одно желание (иначе -X Resource busy валил весь транзакт, живой кейс
// owrt 17.12.2026: -A OUTPUT -j MT_x от старого бинаря).
func TestChainDeleteSweepsOrphanJumps(t *testing.T) {
	rec := &recordingFake{FakeIPTables: NewFakeIPTables(ProtocolIPv4)}
	rec.SetInitialRules("mangle", "OUTPUT", [][]string{{"-j", "MT_dead"}})
	rec.SetInitialRules("mangle", "PREROUTING", [][]string{{"-j", "MT_dead"}})
	rec.SetInitialRules("mangle", "MT_dead", [][]string{{"-j", "ACCEPT"}})
	ipt := NewIPTables(rec)
	if err := ipt.RegisterChainDelete("mangle", "MT_dead"); err != nil {
		t.Fatal(err)
	}
	if err := ipt.Commit(); err != nil {
		t.Fatal(err)
	}
	stream := string(rec.calls[0])
	if !strings.Contains(stream, "-D OUTPUT -j MT_dead") || !strings.Contains(stream, "-D PREROUTING -j MT_dead") {
		t.Fatalf("sweep должен снять прыжки с базовых цепочек: %q", stream)
	}
	if rec.ChainExists("mangle", "MT_dead") {
		t.Fatal("цепочка должна быть снесена")
	}
	if len(rec.GetRules("mangle", "OUTPUT")) != 0 || len(rec.GetRules("mangle", "PREROUTING")) != 0 {
		t.Fatal("осиротевшие прыжки должны быть сняты")
	}
}

// enoentAlwaysFake: -D никогда не находит правила (как реальный restore
// по объявленной цепочке) - пересборка на свежем снимке не помогает,
// спасти может только вырезание строки.
type enoentAlwaysFake struct {
	*FakeIPTables
}

func (e *enoentAlwaysFake) Restore(data []byte) error {
	lines := bytes.Split(data, []byte("\n"))
	for i, line := range lines {
		if bytes.HasPrefix(line, []byte("-D ")) {
			return fmt.Errorf("iptables-restore failed: exit status 4: iptables-restore v1.8.10 (nf_tables): \nline %d: RULE_DELETE failed (No such file or directory): rule in chain MT_OUTPUT\n", i+1)
		}
	}
	return e.FakeIPTables.Restore(data)
}

// Толерантный проход: ядовитый -D вырезается, остальной транзакт
// применяется (живой кейс owrt 17.12.2026 - вечный откат reconcile).
func TestCommitStripsBenignDeleteLine(t *testing.T) {
	fake := &enoentAlwaysFake{FakeIPTables: NewFakeIPTables(ProtocolIPv4)}
	fake.SetInitialRules("mangle", "MT_OUTPUT", [][]string{{"-j", "MT_g1"}})
	fake.SetInitialRules("mangle", "MT_g2", [][]string{{"-j", "DROP"}})
	ipt := NewIPTables(fake)
	if err := ipt.RegisterChainPatch("mangle", "MT_OUTPUT"); err != nil {
		t.Fatal(err)
	}
	if err := ipt.Delete("mangle", "MT_OUTPUT", "-j", "MT_g1"); err != nil {
		t.Fatal(err)
	}
	if err := ipt.RegisterChainOverride("mangle", "MT_g2"); err != nil {
		t.Fatal(err)
	}
	if err := ipt.Append("mangle", "MT_g2", "-j", "ACCEPT"); err != nil {
		t.Fatal(err)
	}
	if err := ipt.Commit(); err != nil {
		t.Fatalf("ядовитый -D не должен хоронить транзакт: %v", err)
	}
	if got := fake.GetRules("mangle", "MT_g2"); len(got) != 1 || got[0][1] != "ACCEPT" {
		t.Fatalf("соседняя цепочка должна примениться: %v", got)
	}
}

// busyAlwaysFake: -X MT_dead занят всегда (на цепочку прыгают) - не
// помогает ни пересборка на свежем снимке, ни повтор тех же строк,
// спасти может только вырезание -X.
type busyAlwaysFake struct {
	*FakeIPTables
}

func (b *busyAlwaysFake) Restore(data []byte) error {
	if idx := bytes.Index(data, []byte("\n-X MT_dead")); idx >= 0 {
		lineNo := bytes.Count(data[:idx+1], []byte("\n")) + 1
		return fmt.Errorf("iptables-restore failed: exit status 4: iptables-restore v1.8.10 (nf_tables): \nline %d: CHAIN_DEL failed (Resource busy): chain MT_dead\n", lineNo)
	}
	return b.FakeIPTables.Restore(data)
}

// Занятая цепочка откладывается на следующий тик (-X вырезается), но
// прыжки на неё снимаются этим же транзактом.
func TestCommitDefersBusyChainDelete(t *testing.T) {
	fake := &busyAlwaysFake{FakeIPTables: NewFakeIPTables(ProtocolIPv4)}
	fake.SetInitialRules("mangle", "OUTPUT", [][]string{{"-j", "MT_dead"}})
	fake.SetInitialRules("mangle", "MT_dead", [][]string{{"-j", "ACCEPT"}})
	ipt := NewIPTables(fake)
	if err := ipt.RegisterChainDelete("mangle", "MT_dead"); err != nil {
		t.Fatal(err)
	}
	if err := ipt.Commit(); err != nil {
		t.Fatalf("занятая цепочка должна откладываться, не валить транзакт: %v", err)
	}
	if !fake.ChainExists("mangle", "MT_dead") {
		t.Fatal("цепочка должна остаться на следующий тик")
	}
	if len(fake.GetRules("mangle", "OUTPUT")) != 0 {
		t.Fatalf("прыжок должен быть снят: %v", fake.GetRules("mangle", "OUTPUT"))
	}
}

// chainGoneFake: цепочка есть в снапшоте (желания её сносят), но restore
// отвечает "Chain does not exist" - как после частичного применения
// общего потока или гонки с параллельным писателем (живой кейс owrt
// 17.12.2026: teardown при рестарте демона валился об exit-2).
type chainGoneFake struct {
	*FakeIPTables
}

func (c *chainGoneFake) Restore(data []byte) error {
	for _, line := range bytes.Split(data, []byte("\n")) {
		if bytes.HasPrefix(line, []byte("-F MT_relay")) || bytes.HasPrefix(line, []byte("-X MT_relay")) {
			return fmt.Errorf("iptables-restore v1.8.10 (nf_tables): Chain 'MT_relay' does not exist\nError occurred at line: 4\nTry `iptables-restore -h'\n")
		}
	}
	return c.FakeIPTables.Restore(data)
}

// Строки по несуществующей цепочке вырезаются, транзакт не валится;
// соседние желания применяются.
func TestCommitStripsMissingChainLines(t *testing.T) {
	fake := &chainGoneFake{FakeIPTables: NewFakeIPTables(ProtocolIPv4)}
	fake.SetInitialRules("filter", "INPUT", [][]string{{"-j", "MT_relay"}})
	fake.SetInitialRules("filter", "MT_relay", [][]string{{"-p", "tcp", "--dport", "9050", "-j", "ACCEPT"}})
	fake.SetInitialRules("filter", "MT_keep", [][]string{{"-j", "DROP"}})
	ipt := NewIPTables(fake)
	if err := ipt.RegisterChainDelete("filter", "MT_relay"); err != nil {
		t.Fatal(err)
	}
	if err := ipt.RegisterChainOverride("filter", "MT_keep"); err != nil {
		t.Fatal(err)
	}
	if err := ipt.Append("filter", "MT_keep", "-j", "ACCEPT"); err != nil {
		t.Fatal(err)
	}
	if err := ipt.Commit(); err != nil {
		t.Fatalf("несуществующая цепочка не должна хоронить транзакт: %v", err)
	}
	if got := fake.GetRules("filter", "MT_keep"); len(got) != 1 || got[0][1] != "ACCEPT" {
		t.Fatalf("соседняя цепочка должна примениться: %v", got)
	}
}

// Вырезание -D/-F/-X по имени отсутствующей цепочки: номер строки в
// ошибке exit-2 указывает на COMMIT, чистим по токенам.
func TestDropDeleteLinesReferencing(t *testing.T) {
	data := []byte("*filter\n-D INPUT -j MT_relay\n-F MT_relay\n-X MT_relay\n-A MT_keep -j ACCEPT\nCOMMIT\n")
	out, dropped := dropDeleteLinesReferencing(data, map[string]bool{"MT_relay": true})
	if dropped != 3 {
		t.Fatalf("вырезано %d, ждём 3 (D/F/X по MT_relay)", dropped)
	}
	want := "*filter\n-A MT_keep -j ACCEPT\nCOMMIT\n"
	if string(out) != want {
		t.Fatalf("поток: %q, ждём %q", out, want)
	}
}
