//go:build testing

package netfilterTools

import (
	"net/netip"
	"reflect"
	"testing"

	"magitrickle/utils/iptables"

	"github.com/vishvananda/netlink"
)

// helper: новый fake с зарегистрированными builtin-цепочками (как при
// старте Helper) - insertIPTablesRules прыгает во все четыре
func newTestIPTables(proto iptables.Protocol) (*iptables.FakeIPTables, *iptables.IPTables) {
	fake := iptables.NewFakeIPTables(proto)
	ipt := iptables.NewIPTables(fake)
	for _, tc := range [][2]string{
		{"filter", "FORWARD"},
		{"filter", "INPUT"},
		{"mangle", "PREROUTING"},
		{"mangle", "OUTPUT"},
		{"nat", "PREROUTING"},
		{"nat", "POSTROUTING"},
	} {
		if err := ipt.RegisterChainPatch(tc[0], tc[1]); err != nil {
			panic(err)
		}
	}
	return fake, ipt
}

// guard-правило ограничения источников остаётся первым в цепочке группы;
// relay sockets are excluded once in OUTPUT, not in every group chain.
func TestSourceGuardRule(t *testing.T) {
	dst := &IPSet{ipsetName: "mt_0a1b2c3d"}
	src := &IPSet{ipsetName: "mt_0a1b2c3d_src"}
	nh := &Helper{ChainPrefix: "MT_"}

	link := nh.IPSetToLink("0a1b2c3d", "nwg0", dst, src, false)

	fake, ipt := newTestIPTables(iptables.ProtocolIPv4)
	if err := link.insertIPTablesRules(ipt); err != nil {
		t.Fatalf("insertIPTablesRules: %v", err)
	}

	rules := fake.GetRules("mangle", "MT_0a1b2c3d")
	if len(rules) != 5 {
		t.Fatalf("mangle chain too short: %v", rules)
	}
	want := []string{"-m", "set", "!", "--match-set", "mt_0a1b2c3d_src_4", "src", "-j", "RETURN"}
	if !reflect.DeepEqual(rules[0], want) {
		t.Fatalf("source guard not first:\n got %v\nwant %v", rules[0], want)
	}
	// MARK идёт после guard
	if !reflect.DeepEqual(rules[1], []string{"-m", "conntrack", "--ctdir", "REPLY", "-j", "RETURN"}) {
		t.Fatalf("ctdir RETURN not second: %v", rules[1])
	}

	// v6: суффикс _6 в имени src-сета
	link6 := nh.IPSetToLink("0a1b2c3d", "nwg0", dst, src, false)
	fake6, ipt6 := newTestIPTables(iptables.ProtocolIPv6)
	if err := link6.insertIPTablesRules(ipt6); err != nil {
		t.Fatalf("insertIPTablesRules v6: %v", err)
	}
	rules6 := fake6.GetRules("mangle", "MT_0a1b2c3d")
	want6 := []string{"-m", "set", "!", "--match-set", "mt_0a1b2c3d_src_6", "src", "-j", "RETURN"}
	if !reflect.DeepEqual(rules6[0], want6) {
		t.Fatalf("guard rule v6 not first:\n got %v\nwant %v", rules6[0], want6)
	}
}

// без списка источников guard не ставится
func TestNoSourceGuardWithoutSrcSet(t *testing.T) {
	dst := &IPSet{ipsetName: "mt_0a1b2c3d"}
	nh := &Helper{ChainPrefix: "MT_"}

	link := nh.IPSetToLink("0a1b2c3d", "nwg0", dst, nil, false)
	fake, ipt := newTestIPTables(iptables.ProtocolIPv4)
	if err := link.insertIPTablesRules(ipt); err != nil {
		t.Fatalf("insertIPTablesRules: %v", err)
	}

	rules := fake.GetRules("mangle", "MT_0a1b2c3d")
	if len(rules) != 4 {
		t.Fatalf("mangle chain length %d, want 4: %v", len(rules), rules)
	}
	if !reflect.DeepEqual(rules[0], []string{"-m", "conntrack", "--ctdir", "REPLY", "-j", "RETURN"}) {
		t.Fatalf("first rule changed: %v", rules[0])
	}
}

// IP Override: REDIRECT-правила матчат марку победившей группы +
// исходный CIDR + TCP (UDP не перехватывается), джамп в nat PREROUTING
// ставится в начало (Keenetic: до завершающих verdict цепочек NDM)
func TestOverrideRedirectRules(t *testing.T) {
	dst := &IPSet{ipsetName: "mt_0a1b2c3d"}
	nh := &Helper{ChainPrefix: "MT_"}

	link := nh.IPSetToLink("0a1b2c3d", "nwg0", dst, nil, false)
	link.SetOverride([]netip.Prefix{
		netip.MustParsePrefix("149.154.175.100/32"),
		netip.MustParsePrefix("149.154.175.101/32"),
		netip.MustParsePrefix("149.154.175.100/32"),
		netip.MustParsePrefix("149.154.160.10/20"),
	}, 9050)
	link.relayMark = 5432

	fake, ipt := newTestIPTables(iptables.ProtocolIPv4)
	if err := link.insertIPTablesRules(ipt); err != nil {
		t.Fatalf("insertIPTablesRules: %v", err)
	}

	jump := fake.GetRules("nat", "PREROUTING")
	if len(jump) == 0 || !reflect.DeepEqual(jump[0], []string{"-j", "MT_0a1b2c3d_ovr"}) {
		t.Fatalf("override jump not first in nat PREROUTING: %v", jump)
	}
	wantOutput := [][]string{{"-m", "mark", "--mark", "5432", "-j", "ACCEPT"}, {"-j", "MT_0a1b2c3d"}}
	if got := fake.GetRules("mangle", "OUTPUT"); !reflect.DeepEqual(got, wantOutput) {
		t.Fatalf("relay exclusion should be one exact OUTPUT rule: got %v want %v", got, wantOutput)
	}

	rules := fake.GetRules("nat", "MT_0a1b2c3d_ovr")
	if len(rules) != 3 {
		t.Fatalf("override rules %d, want 3: %v", len(rules), rules)
	}
	want := []string{"-m", "mark", "--mark", "0", "-p", "tcp", "-d", "149.154.175.100/32", "-j", "REDIRECT", "--to-ports", "9050"}
	if !reflect.DeepEqual(rules[0], want) {
		t.Fatalf("redirect rule:\n got %v\nwant %v", rules[0], want)
	}
	want[7] = "149.154.175.101/32"
	if !reflect.DeepEqual(rules[1], want) {
		t.Fatalf("redirect rule order changed:\n got %v\nwant %v", rules[1], want)
	}
	want[7] = "149.154.160.0/20"
	if !reflect.DeepEqual(rules[2], want) {
		t.Fatalf("redirect rule was not masked canonically:\n got %v\nwant %v", rules[2], want)
	}

	// очистка: анлинк PREROUTING и удаление ovr-цепочки
	if err := link.deleteIPTablesRules(ipt); err != nil {
		t.Fatalf("deleteIPTablesRules: %v", err)
	}
	if j := fake.GetRules("nat", "PREROUTING"); len(j) != 0 {
		t.Fatalf("override jump not removed: %v", j)
	}
	if out := fake.GetRules("mangle", "OUTPUT"); len(out) != 0 {
		t.Fatalf("relay OUTPUT exclusion survived disable: %v", out)
	}
	if rules := fake.GetRules("filter", "INPUT"); len(rules) != 0 {
		t.Fatalf("relay INPUT guard survived disable: %v", rules)
	}
}

// IPv6-группа не получает ovr-цепочку: оригинальные адреса подмены первой
// версии - IPv4, REDIRECT по IPv6-целям не нужен (этап FakeIP/UDP)
func TestOverrideRedirectIPv4Only(t *testing.T) {
	dst := &IPSet{ipsetName: "mt_0a1b2c3d"}
	nh := &Helper{ChainPrefix: "MT_"}

	link := nh.IPSetToLink("0a1b2c3d", "nwg0", dst, nil, false)
	link.SetOverride([]netip.Prefix{netip.MustParsePrefix("149.154.175.100/32")}, 9050)

	fake, ipt := newTestIPTables(iptables.ProtocolIPv6)
	if err := link.insertIPTablesRules(ipt); err != nil {
		t.Fatalf("insertIPTablesRules v6: %v", err)
	}
	if r := fake.GetRules("nat", "MT_0a1b2c3d_ovr"); len(r) != 0 {
		t.Fatalf("v6 group got override chain: %v", r)
	}
}

// SetOverride валидирует правила до применения (ТЗ §13: не публиковать
// частично применённую конфигурацию)
func TestSetOverrideValidation(t *testing.T) {
	dst := &IPSet{ipsetName: "mt_0a1b2c3d"}
	nh := &Helper{ChainPrefix: "MT_"}
	link := nh.IPSetToLink("0a1b2c3d", "nwg0", dst, nil, false)

	if err := link.SetOverride([]netip.Prefix{netip.MustParsePrefix("149.154.175.100/32")}, 0); err == nil {
		t.Fatal("port 0 accepted")
	}
	if err := link.SetOverride([]netip.Prefix{netip.Prefix{}}, 9050); err == nil {
		t.Fatal("invalid prefix accepted")
	}
	if err := link.SetOverride([]netip.Prefix{netip.MustParsePrefix("149.154.175.100/32")}, 9050); err != nil {
		t.Fatalf("compiled bare IPv4 prefix should be accepted: %v", err)
	}
	if err := link.SetOverride(nil, 9050); err != nil {
		t.Fatalf("empty override should disable, got %v", err)
	}
}

func TestMarkAllocatorRespectsExactAndMaskedRules(t *testing.T) {
	mask := uint32(0xf0000000)
	rules := []netlink.Rule{{Mark: 0x10000000, Mask: &mask}, {Mark: 1234}}
	if !markMatchesExistingRule(0x1fffffff, rules) {
		t.Fatal("mark matched by existing high-nibble mask was considered free")
	}
	if markMatchesExistingRule(0x20000000, rules) {
		t.Fatal("unmatched mark was considered occupied")
	}
	if !markMatchesExistingRule(1234, rules) {
		t.Fatal("exact existing mark was considered free")
	}
}

func TestOverrideListenerInputGuard(t *testing.T) {
	dst := &IPSet{ipsetName: "mt_0a1b2c3d"}
	nh := &Helper{ChainPrefix: "MT_"}
	link := nh.IPSetToLink("0a1b2c3d", "nwg0", dst, nil, false)
	link.mark = 123
	link.SetOverride([]netip.Prefix{netip.MustParsePrefix("149.154.160.0/20"), netip.MustParsePrefix("149.154.175.100/32")}, 9050)
	fake, ipt := newTestIPTables(iptables.ProtocolIPv4)
	if err := link.insertIPTablesRules(ipt); err != nil { t.Fatal(err) }
	want := [][]string{
		{"-p", "tcp", "--dport", "9050", "-m", "mark", "--mark", "123", "-m", "conntrack", "--ctorigdst", "149.154.160.0/20", "-j", "ACCEPT"},
		{"-p", "tcp", "--dport", "9050", "-m", "mark", "--mark", "123", "-m", "conntrack", "--ctorigdst", "149.154.175.100/32", "-j", "ACCEPT"},
		{"-p", "tcp", "--dport", "9050", "-j", "DROP"},
	}
	if got := fake.GetRules("filter", "INPUT"); !reflect.DeepEqual(got, [][]string{{"-j", "MT_0a1b2c3d_relay"}}) {
		t.Fatalf("INPUT listener guard jump: %v", got)
	}
	if got := fake.GetRules("filter", "MT_0a1b2c3d_relay"); !reflect.DeepEqual(got, want) {
		t.Fatalf("listener guard chain:\n got %v\nwant %v", got, want)
	}
	fake6, ipt6 := newTestIPTables(iptables.ProtocolIPv6)
	link6 := nh.IPSetToLink("0a1b2c3d", "nwg0", dst, nil, false)
	link6.SetOverride([]netip.Prefix{netip.MustParsePrefix("149.154.160.0/20")}, 9050)
	if err := link6.insertIPTablesRules(ipt6); err != nil {
		t.Fatal(err)
	}
	if got := fake6.GetRules("filter", "MT_0a1b2c3d_relay"); !reflect.DeepEqual(got, [][]string{{"-p", "tcp", "--dport", "9050", "-j", "DROP"}}) {
		t.Fatalf("direct IPv6 relay input not blocked: %v", got)
	}
}

// терминальный ACCEPT после save-mark (кейс 08.12): MARK нетерминален, и
// без терминатора при пересечении адресов групп марку перезаписывала
// последняя совпавшая цепочка - порядок списка работал задом наперёд.
// Матч группы завершает обход mangle-таблицы: первый совпавший джамп
// (верхняя группа в конфиге) забирает пакет. Цель - ACCEPT: RETURN лишь
// вышел бы из цепочки группы, и пакет дошел бы до следующих джампов
// (живая проверка 08.12 поймала именно это)
func TestTerminalAcceptAfterSaveMark(t *testing.T) {
	dst := &IPSet{ipsetName: "mt_0a1b2c3d"}
	src := &IPSet{ipsetName: "mt_0a1b2c3d_src"}
	nh := &Helper{ChainPrefix: "MT_"}

	link := nh.IPSetToLink("0a1b2c3d", "nwg0", dst, src, false)
	fake, ipt := newTestIPTables(iptables.ProtocolIPv4)
	if err := link.insertIPTablesRules(ipt); err != nil {
		t.Fatalf("insertIPTablesRules: %v", err)
	}

	rules := fake.GetRules("mangle", "MT_0a1b2c3d")
	want := []string{"-m", "set", "--match-set", "mt_0a1b2c3d_4", "dst", "-j", "ACCEPT"}
	if !reflect.DeepEqual(rules[len(rules)-1], want) {
		t.Fatalf("terminal ACCEPT not last:\n got %v\nwant %v", rules[len(rules)-1], want)
	}
	saveIdx, acceptIdx := -1, -1
	for i, r := range rules {
		for _, tok := range r {
			if tok == "--save-mark" {
				saveIdx = i
			}
		}
		if reflect.DeepEqual(r, want) {
			acceptIdx = i
		}
	}
	if saveIdx < 0 || acceptIdx != saveIdx+1 {
		t.Fatalf("ACCEPT must directly follow save-mark: save=%d accept=%d rules=%v", saveIdx, acceptIdx, rules)
	}

	// v6: тот же ACCEPT с суффиксом _6
	link6 := nh.IPSetToLink("0a1b2c3d", "nwg0", dst, nil, false)
	fake6, ipt6 := newTestIPTables(iptables.ProtocolIPv6)
	if err := link6.insertIPTablesRules(ipt6); err != nil {
		t.Fatalf("insertIPTablesRules v6: %v", err)
	}
	want6 := []string{"-m", "set", "--match-set", "mt_0a1b2c3d_6", "dst", "-j", "ACCEPT"}
	rules6 := fake6.GetRules("mangle", "MT_0a1b2c3d")
	if !reflect.DeepEqual(rules6[len(rules6)-1], want6) {
		t.Fatalf("terminal ACCEPT v6 not last:\n got %v\nwant %v", rules6[len(rules6)-1], want6)
	}
}

// OUTPUT-jump роутерного трафика (64-док §5): джамп в общую mangle-цепочку
// группы ставится и снимается вместе с группой - маркировка DNS-запросов
// самого роутера больше не зависит от ручных правил
func TestMangleOutputJump(t *testing.T) {
	dst := &IPSet{ipsetName: "mt_0a1b2c3d"}
	nh := &Helper{ChainPrefix: "MT_"}

	link := nh.IPSetToLink("0a1b2c3d", "nwg0", dst, nil, false)
	fake, ipt := newTestIPTables(iptables.ProtocolIPv4)
	if err := link.insertIPTablesRules(ipt); err != nil {
		t.Fatalf("insertIPTablesRules: %v", err)
	}
	want := []string{"-j", "MT_0a1b2c3d"}
	var found bool
	for _, r := range fake.GetRules("mangle", "OUTPUT") {
		if reflect.DeepEqual(r, want) {
			found = true
		}
	}
	if !found {
		t.Fatalf("OUTPUT jump missing: %v", fake.GetRules("mangle", "OUTPUT"))
	}

	if err := link.deleteIPTablesRules(ipt); err != nil {
		t.Fatalf("deleteIPTablesRules: %v", err)
	}
	for _, r := range fake.GetRules("mangle", "OUTPUT") {
		if reflect.DeepEqual(r, want) {
			t.Fatalf("OUTPUT jump survived delete")
		}
	}
}

// localOnly-группа: OUTPUT-прыжка нет вовсе (роутер вне группы, инцидент
// затора 21.11), остальные точки подключения и тело цепочки - как обычно
func TestLocalOnlyNoOutputJump(t *testing.T) {
	dst := &IPSet{ipsetName: "mt_0a1b2c3d"}
	nh := &Helper{ChainPrefix: "MT_"}

	link := nh.IPSetToLink("0a1b2c3d", "nwg0", dst, nil, true)
	fake, ipt := newTestIPTables(iptables.ProtocolIPv4)
	if err := link.insertIPTablesRules(ipt); err != nil {
		t.Fatalf("insertIPTablesRules: %v", err)
	}

	want := []string{"-j", "MT_0a1b2c3d"}
	for _, r := range fake.GetRules("mangle", "OUTPUT") {
		if reflect.DeepEqual(r, want) {
			t.Fatalf("localOnly group got OUTPUT jump: %v", fake.GetRules("mangle", "OUTPUT"))
		}
	}
	var found bool
	for _, r := range fake.GetRules("mangle", "PREROUTING") {
		if reflect.DeepEqual(r, want) {
			found = true
		}
	}
	if !found {
		t.Fatalf("PREROUTING jump missing for localOnly group")
	}

	// снятие группы чисто: несуществующий OUTPUT-джамп не ломает delete
	if err := link.deleteIPTablesRules(ipt); err != nil {
		t.Fatalf("deleteIPTablesRules: %v", err)
	}
}

// флип флага на пересборке: localOnly=false возвращает OUTPUT-прыжок
func TestLocalOnlyFlipRestoresOutputJump(t *testing.T) {
	dst := &IPSet{ipsetName: "mt_0a1b2c3d"}
	nh := &Helper{ChainPrefix: "MT_"}

	fake, ipt := newTestIPTables(iptables.ProtocolIPv4)
	link := nh.IPSetToLink("0a1b2c3d", "nwg0", dst, nil, true)
	if err := link.insertIPTablesRules(ipt); err != nil {
		t.Fatalf("insert localOnly: %v", err)
	}
	if err := link.deleteIPTablesRules(ipt); err != nil {
		t.Fatalf("delete localOnly: %v", err)
	}

	link2 := nh.IPSetToLink("0a1b2c3d", "nwg0", dst, nil, false)
	if err := link2.insertIPTablesRules(ipt); err != nil {
		t.Fatalf("insert after flip: %v", err)
	}
	want := []string{"-j", "MT_0a1b2c3d"}
	var found bool
	for _, r := range fake.GetRules("mangle", "OUTPUT") {
		if reflect.DeepEqual(r, want) {
			found = true
		}
	}
	if !found {
		t.Fatalf("OUTPUT jump missing after flip: %v", fake.GetRules("mangle", "OUTPUT"))
	}
}
