//go:build testing

package netfilterTools

import (
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"magitrickle/utils/iptables"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
)

type failingRestoreIPTables struct {
	*iptables.FakeIPTables
	fail bool
}

func (f *failingRestoreIPTables) Restore(data []byte) error {
	if f.fail {
		return errors.New("injected restore failure")
	}
	return f.FakeIPTables.Restore(data)
}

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
	nh := &Helper{ChainPrefix: "MT_", TrustedInputInterfaces: []string{"br-lan"}}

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
	nh := &Helper{ChainPrefix: "MT_", TrustedInputInterfaces: []string{"br-lan"}}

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
	nh := &Helper{ChainPrefix: "MT_", TrustedInputInterfaces: []string{"br-lan"}}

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
	wantOutput := [][]string{{"-j", "MT_OUTPUT"}}
	if got := fake.GetRules("mangle", "OUTPUT"); !reflect.DeepEqual(got, wantOutput) {
		t.Fatalf("OUTPUT should enter the owned classifier chain once: got %v want %v", got, wantOutput)
	}
	wantRelayOutput := [][]string{{"-m", "mark", "--mark", "5432", "-j", "RETURN"}, {"-j", "MT_0a1b2c3d"}}
	if got := fake.GetRules("mangle", "MT_OUTPUT"); !reflect.DeepEqual(got, wantRelayOutput) {
		t.Fatalf("owned OUTPUT chain must bypass only MT classification for relay sockets: got %v want %v", got, wantRelayOutput)
	}

	rules := fake.GetRules("nat", "MT_0a1b2c3d_ovr")
	if len(rules) != 6 {
		t.Fatalf("override rules %d, want marker+REDIRECT for each of 3 prefixes: %v", len(rules), rules)
	}
	for i, prefix := range []string{"149.154.175.100/32", "149.154.175.101/32", "149.154.160.0/20"} {
		wantMarker := []string{"-i", "br-lan", "-m", "mark", "--mark", "0", "-p", "tcp", "-d", prefix, "-j", "CONNMARK", "--set-xmark", "2147483648/2147483648"}
		if !reflect.DeepEqual(rules[i*2], wantMarker) {
			t.Fatalf("redirect provenance marker for %s:\n got %v\nwant %v", prefix, rules[i*2], wantMarker)
		}
		wantRedirect := []string{"-i", "br-lan", "-m", "mark", "--mark", "0", "-p", "tcp", "-d", prefix, "-j", "REDIRECT", "--to-ports", "9050"}
		if !reflect.DeepEqual(rules[i*2+1], wantRedirect) {
			t.Fatalf("redirect rule order or prefix changed:\n got %v\nwant %v", rules[i*2+1], wantRedirect)
		}
	}
	saveMark := []string{"-m", "set", "--match-set", "mt_0a1b2c3d_4", "dst", "-j", "CONNMARK", "--save-mark", "--nfmask", "2147483647", "--ctmask", "2147483647"}
	foundSaveMark := false
	for _, rule := range fake.GetRules("mangle", "MT_0a1b2c3d") {
		if reflect.DeepEqual(rule, saveMark) {
			foundSaveMark = true
			break
		}
	}
	if !foundSaveMark {
		t.Fatal("override group save-mark must preserve the relay provenance bit")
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
	if out := fake.GetRules("mangle", "MT_OUTPUT"); len(out) != 0 {
		t.Fatalf("shared OUTPUT chain survived disable: %v", out)
	}
	if rules := fake.GetRules("filter", "INPUT"); len(rules) != 0 {
		t.Fatalf("relay INPUT guard survived disable: %v", rules)
	}
}

// IPv6-группа не получает ovr-цепочку: оригинальные адреса подмены первой
// версии - IPv4, REDIRECT по IPv6-целям не нужен (этап FakeIP/UDP)
func TestOverrideRedirectIPv4Only(t *testing.T) {
	dst := &IPSet{ipsetName: "mt_0a1b2c3d"}
	nh := &Helper{ChainPrefix: "MT_", TrustedInputInterfaces: []string{"br-lan"}}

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
	nh := &Helper{ChainPrefix: "MT_", TrustedInputInterfaces: []string{"br-lan"}}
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
	rules := []netlink.Rule{{Family: nl.FAMILY_V4, Priority: 0, Mark: 0x10000000, Mask: &mask}}
	if !markMatchesExistingRule(0x1fffffff, rules) {
		t.Fatal("mark matched by existing high-nibble mask was considered free")
	}
	if markMatchesExistingRule(0x20000000, rules) {
		t.Fatal("unmatched mark was considered occupied")
	}
	exactMask := ^uint32(0)
	if !markMatchesExistingRule(1234, []netlink.Rule{{Family: nl.FAMILY_V4, Priority: 0, Mark: 1234, Mask: &exactMask}}) {
		t.Fatal("exact existing mark was considered free")
	}
	if !markMatchesExistingRule(1234, []netlink.Rule{{Family: nl.FAMILY_V4, Priority: 0, Mark: 1234}}) {
		t.Fatal("nonzero fwmark without an explicit mask was considered free")
	}
}

func TestMarkAllocatorIgnoresRulesWithoutFwmark(t *testing.T) {
	rules := []netlink.Rule{{Family: nl.FAMILY_V4, Priority: 0, Table: 255}}
	if markMatchesExistingRule(0, rules) {
		t.Fatal("ordinary rule without fwmark reserved mark zero")
	}
}

func TestMarkAllocatorHonorsInvertedRules(t *testing.T) {
	mask := ^uint32(0)
	rules := []netlink.Rule{{Family: nl.FAMILY_V4, Priority: 0, Mark: 0x1000, Mask: &mask, Invert: true}}
	if markMatchesExistingRule(0x1000, rules) {
		t.Fatal("mark excluded by an inverted fwmark rule was considered occupied")
	}
	if !markMatchesExistingRule(0x1001, rules) {
		t.Fatal("mark matched by an inverted fwmark rule was considered free")
	}
	masked := uint32(0xf0000000)
	maskedRules := []netlink.Rule{{Family: nl.FAMILY_V4, Priority: 0, Mark: 0x10000000, Mask: &masked, Invert: true}}
	mark, err := findFreeMark(0x0fffffff, maskedRules, markRulePriorities(maskedRules), nil)
	if err != nil || mark != 0x10000000 {
		t.Fatalf("masked inverted rule should skip to its allowed mark: got %#x, err=%v", mark, err)
	}
	if _, err := findFreeMark(0x20000000, maskedRules, markRulePriorities(maskedRules), nil); err == nil {
		t.Fatal("allocator crossed an inverted rule whose matching set is below the search start")
	}
}

func TestMarkAllocatorIgnoresLowerPriorityRules(t *testing.T) {
	rules := []netlink.Rule{
		{Family: nl.FAMILY_V4, Priority: 0, Table: 255},
		{Family: nl.FAMILY_V4, Priority: 32766, Table: 254},
		{Family: nl.FAMILY_V4, Priority: 32767, Mark: 1234},
	}
	if markMatchesExistingRule(1234, rules) {
		t.Fatal("rule after the allocator's default priority blocked a free mark")
	}
}

func TestMarkAllocatorReservesFwmarkBeforeMainTable(t *testing.T) {
	rules := []netlink.Rule{
		{Family: nl.FAMILY_V4, Priority: 0, Table: 255},
		{Family: nl.FAMILY_V4, Priority: 76, Mark: 0x7538, Table: 30008},
		{Family: nl.FAMILY_V4, Priority: 32766, Table: 254},
		{Family: nl.FAMILY_V4, Priority: 32767, Table: 253},
	}
	mark, err := findFreeMark(0x7538, rules, markRulePriorities(rules), nil)
	if err != nil || mark != 0x7539 {
		t.Fatalf("active rule before main must reserve 0x7538: got %#x, err=%v", mark, err)
	}
}

func TestMarkRulePrioritiesUseMainTableBoundary(t *testing.T) {
	if got := netlink.NewRule().Priority; got != -1 {
		t.Fatalf("NewRule priority = %d, want unset (-1)", got)
	}
	single := []netlink.Rule{{Family: nl.FAMILY_V4, Priority: 0, Table: 255}}
	if got := markRulePriorities(single)[nl.FAMILY_V4]; got != 0 {
		t.Fatalf("single-rule family default priority = %d, want 0", got)
	}
	standard := []netlink.Rule{
		{Family: nl.FAMILY_V4, Priority: 0, Table: 255},
		{Family: nl.FAMILY_V4, Priority: 32766, Table: 254},
		{Family: nl.FAMILY_V4, Priority: 32767, Table: 253},
	}
	if got := markRulePriorities(standard)[nl.FAMILY_V4]; got != 32765 {
		t.Fatalf("three-rule family default priority = %d, want 32765", got)
	}
}

func TestMarkRulePrioritiesKeepFamiliesAndDuplicatePreferencesSeparate(t *testing.T) {
	rules := []netlink.Rule{
		{Family: nl.FAMILY_V4, Priority: 0, Table: 255},
		{Family: nl.FAMILY_V6, Priority: 0, Table: 255},
		{Family: nl.FAMILY_V4, Priority: 100, Mark: 1000},
		{Family: nl.FAMILY_V6, Priority: 200, Mark: 2000},
		{Family: nl.FAMILY_V6, Priority: 200, Mark: 2001},
	}
	priorities := markRulePriorities(rules)
	if got := priorities[nl.FAMILY_V4]; got != 100 {
		t.Fatalf("IPv4 active priority limit = %d, want 100", got)
	}
	if got := priorities[nl.FAMILY_V6]; got != 200 {
		t.Fatalf("IPv6 active priority limit = %d, want 200", got)
	}
}

func TestConfiguredMarkRulePrioritiesRespectEnabledFamilies(t *testing.T) {
	rules := []netlink.Rule{
		{Family: nl.FAMILY_V4, Priority: 0, Table: 255},
		{Family: nl.FAMILY_V4, Priority: 32766, Table: 254},
		{Family: nl.FAMILY_V6, Priority: 0, Table: 255},
		{Family: nl.FAMILY_V6, Priority: 32766, Table: 254},
	}
	link := &IPSetToLink{nh: &Helper{IPTables4: &iptables.IPTables{}}}
	priorities := link.configuredMarkRulePriorities(rules)
	if got := priorities[nl.FAMILY_V4]; got != 32765 {
		t.Fatalf("enabled IPv4 priority = %d, want 32765", got)
	}
	if _, ok := priorities[nl.FAMILY_V6]; ok {
		t.Fatal("disabled IPv6 family retained a mark-rule priority")
	}
}

func TestMarkAllocatorWithNoEnabledFamiliesDoesNotReserveMarks(t *testing.T) {
	rules := []netlink.Rule{{Family: nl.FAMILY_V4, Priority: 0, Mark: 1234}}
	link := &IPSetToLink{nh: &Helper{}}
	mark, err := findFreeMark(1234, rules, link.configuredMarkRulePriorities(rules), nil)
	if err != nil || mark != 1234 {
		t.Fatalf("no enabled families should not reserve a mark: got %d, err=%v", mark, err)
	}
}

func TestFindFreeMarkBoundsWideMaskedRuleSearch(t *testing.T) {
	mask := uint32(0xf0000000)
	rules := []netlink.Rule{
		{Family: nl.FAMILY_V4, Priority: 0, Table: 255},
		{Family: nl.FAMILY_V4, Priority: 0, Mark: 0x10000000, Mask: &mask},
		{Family: nl.FAMILY_V4, Priority: 32766, Table: 254},
	}
	if _, err := findFreeMark(0x10000000, rules, markRulePriorities(rules), nil); err == nil || !strings.Contains(err.Error(), "candidate checks") {
		t.Fatalf("wide masked rule must stop at the bounded search budget, got err=%v", err)
	}
}

func TestFindFreeMarkNeverUsesZero(t *testing.T) {
	mark, err := findFreeMark(0, nil, nil, nil)
	if err != nil {
		t.Fatalf("find free mark: %v", err)
	}
	if mark == 0 {
		t.Fatal("zero mark is not encoded as an fwmark selector by netlink")
	}
}

func TestFindFreeMarkSkipsSharedMark(t *testing.T) {
	mark, err := findFreeMark(1234, nil, nil, map[uint32]struct{}{1234: {}})
	if err != nil || mark != 1235 {
		t.Fatalf("relay mark must differ from the group's shared mark: got %d, err=%v", mark, err)
	}
}

func TestOverrideListenerInputGuard(t *testing.T) {
	dst := &IPSet{ipsetName: "mt_0a1b2c3d"}
	nh := &Helper{ChainPrefix: "MT_", TrustedInputInterfaces: []string{"br-lan"}}
	link := nh.IPSetToLink("0a1b2c3d", "nwg0", dst, nil, false)
	link.mark = 123
	link.SetOverride([]netip.Prefix{netip.MustParsePrefix("149.154.160.0/20"), netip.MustParsePrefix("149.154.175.100/32")}, 9050)
	fake, ipt := newTestIPTables(iptables.ProtocolIPv4)
	if err := link.insertIPTablesRules(ipt); err != nil {
		t.Fatal(err)
	}
	want := [][]string{
		{"-i", "br-lan", "-p", "tcp", "--dport", "9050", "-m", "mark", "--mark", "123", "-m", "connmark", "--mark", "2147483648/2147483648", "-m", "conntrack", "--ctorigdst", "149.154.160.0/20", "-j", "ACCEPT"},
		{"-i", "br-lan", "-p", "tcp", "--dport", "9050", "-m", "mark", "--mark", "123", "-m", "connmark", "--mark", "2147483648/2147483648", "-m", "conntrack", "--ctorigdst", "149.154.175.100/32", "-j", "ACCEPT"},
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
	nh := &Helper{ChainPrefix: "MT_", TrustedInputInterfaces: []string{"br-lan"}}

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
	nh := &Helper{ChainPrefix: "MT_", TrustedInputInterfaces: []string{"br-lan"}}

	link := nh.IPSetToLink("0a1b2c3d", "nwg0", dst, nil, false)
	fake, ipt := newTestIPTables(iptables.ProtocolIPv4)
	if err := link.insertIPTablesRules(ipt); err != nil {
		t.Fatalf("insertIPTablesRules: %v", err)
	}

	rootJump := []string{"-j", "MT_OUTPUT"}
	if !reflect.DeepEqual(fake.GetRules("mangle", "OUTPUT"), [][]string{rootJump}) {
		t.Fatalf("shared OUTPUT jump missing: %v", fake.GetRules("mangle", "OUTPUT"))
	}
	if got := fake.GetRules("mangle", "MT_OUTPUT"); !reflect.DeepEqual(got, [][]string{{"-j", "MT_0a1b2c3d"}}) {
		t.Fatalf("group jump missing from shared OUTPUT chain: %v", got)
	}

	if err := link.deleteIPTablesRules(ipt); err != nil {
		t.Fatalf("deleteIPTablesRules: %v", err)
	}
	if got := fake.GetRules("mangle", "OUTPUT"); len(got) != 0 {
		t.Fatalf("shared OUTPUT jump survived delete: %v", got)
	}
	if got := fake.GetRules("mangle", "MT_OUTPUT"); len(got) != 0 {
		t.Fatalf("shared OUTPUT chain survived delete: %v", got)
	}
}

// localOnly-группа: OUTPUT-прыжка нет вовсе (роутер вне группы, инцидент
// затора 21.11), остальные точки подключения и тело цепочки - как обычно
func TestLocalOnlyNoOutputJump(t *testing.T) {
	dst := &IPSet{ipsetName: "mt_0a1b2c3d"}
	nh := &Helper{ChainPrefix: "MT_", TrustedInputInterfaces: []string{"br-lan"}}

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
	nh := &Helper{ChainPrefix: "MT_", TrustedInputInterfaces: []string{"br-lan"}}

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
	if got := fake.GetRules("mangle", "OUTPUT"); !reflect.DeepEqual(got, [][]string{{"-j", "MT_OUTPUT"}}) {
		t.Fatalf("shared OUTPUT jump missing after flip: %v", got)
	}
	if got := fake.GetRules("mangle", "MT_OUTPUT"); !reflect.DeepEqual(got, [][]string{{"-j", "MT_0a1b2c3d"}}) {
		t.Fatalf("group jump missing after flip: %v", got)
	}
}

func TestDisableOverrideRedirectKeepsLiveRedirectOnCommitFailure(t *testing.T) {
	base := iptables.NewFakeIPTables(iptables.ProtocolIPv4)
	failing := &failingRestoreIPTables{FakeIPTables: base}
	ipt := iptables.NewIPTables(failing)
	for _, tc := range [][2]string{{"filter", "FORWARD"}, {"filter", "INPUT"}, {"mangle", "PREROUTING"}, {"mangle", "OUTPUT"}, {"nat", "PREROUTING"}, {"nat", "POSTROUTING"}} {
		if err := ipt.RegisterChainPatch(tc[0], tc[1]); err != nil {
			t.Fatal(err)
		}
	}
	nh := &Helper{ChainPrefix: "MT_", IPTables4: ipt, TrustedInputInterfaces: []string{"br-lan"}}
	link := nh.IPSetToLink("0a1b2c3d", "nwg0", &IPSet{ipsetName: "mt_0a1b2c3d"}, nil, false)
	if err := link.SetOverride([]netip.Prefix{netip.MustParsePrefix("149.154.175.100/32")}, 9050); err != nil {
		t.Fatal(err)
	}
	link.relayMark = 5432
	if err := link.insertIPTablesRules(ipt); err != nil {
		t.Fatalf("initial rules: %v", err)
	}
	failing.fail = true
	if err := link.DisableOverrideRedirect(); err == nil {
		t.Fatal("expected injected netfilter commit error")
	}
	if got := base.GetRules("nat", "PREROUTING"); !reflect.DeepEqual(got, [][]string{{"-j", "MT_0a1b2c3d_ovr"}}) {
		t.Fatalf("live REDIRECT jump was lost despite failed commit: %v", got)
	}
	failing.fail = false
	if err := link.DisableOverrideRedirect(); err != nil {
		t.Fatalf("retry redirect removal: %v", err)
	}
	if got := base.GetRules("nat", "PREROUTING"); len(got) != 0 {
		t.Fatalf("REDIRECT jump survived successful retry: %v", got)
	}
}

// Сбой netfilter-чистки не должен оставлять группу полуживой: disable
// best-effort, группа выключается даже при ошибке iptables (ранний выход
// оставлял kernel-состояние навсегда - аллокатор меток не переиспользовал
// таблицу, утечка; группа с enabled=true давала вечные «cleanup before
// retry failed» в reconcile).
func TestDisableReleasesRouteWhenNetfilterRemovalFails(t *testing.T) {
	base := iptables.NewFakeIPTables(iptables.ProtocolIPv4)
	failing := &failingRestoreIPTables{FakeIPTables: base}
	ipt := iptables.NewIPTables(failing)
	for _, tc := range [][2]string{{"filter", "FORWARD"}, {"filter", "INPUT"}, {"mangle", "PREROUTING"}, {"mangle", "OUTPUT"}, {"nat", "PREROUTING"}, {"nat", "POSTROUTING"}} {
		if err := ipt.RegisterChainPatch(tc[0], tc[1]); err != nil {
			t.Fatal(err)
		}
	}
	nh := &Helper{ChainPrefix: "MT_", IPTables4: ipt, TrustedInputInterfaces: []string{"br-lan"}}
	link := nh.IPSetToLink("0a1b2c3d", "nwg0", &IPSet{ipsetName: "mt_0a1b2c3d"}, nil, false)
	if err := link.SetOverride([]netip.Prefix{netip.MustParsePrefix("149.154.175.100/32")}, 9050); err != nil {
		t.Fatal(err)
	}
	link.relayMark = 5432
	link.enabled.Store(true)
	if err := link.insertIPTablesRules(ipt); err != nil {
		t.Fatalf("initial rules: %v", err)
	}
	failing.fail = true
	if err := link.Disable(); err == nil {
		t.Fatal("expected injected netfilter commit error")
	}
	if link.enabled.Load() {
		t.Fatal("disable best-effort must clear enabled even on netfilter failure")
	}
	if _, _, ok := link.RelayRoute(); ok {
		t.Fatal("relay route must be released after best-effort disable")
	}
}
