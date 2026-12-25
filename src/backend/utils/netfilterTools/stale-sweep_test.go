//go:build testing

package netfilterTools

import (
	"reflect"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

const sweepTestStartIdx = uint32(0x4D616769) // "Magi"

func TestPlanStaleMTRules(t *testing.T) {
	keepMarks := map[uint32]struct{}{
		0x4D61676C: {}, // живая группа
		0x4D616770: {}, // relay-марка живой группы
	}
	keepTables := map[int]struct{}{
		int(0x4D61676C): {}, // таблица живой группы
	}
	cases := []struct {
		name  string
		rule  netlink.Rule
		stale bool
	}{
		{"живая группа: identity не трогаем",
			netlink.Rule{Family: nl.FAMILY_V4, Mark: 0x4D61676C, Table: int(0x4D61676C)}, false},
		{"мертвая группа: identity сносим",
			netlink.Rule{Family: nl.FAMILY_V4, Mark: 0x4D61676D, Table: int(0x4D61676D)}, true},
		{"старая версия: чужой приоритет не мешает identity",
			netlink.Rule{Family: nl.FAMILY_V4, Priority: 5, Mark: 0x4D61676E, Table: int(0x4D61676E)}, true},
		{"живое relay-правило: table живой группы",
			netlink.Rule{Family: nl.FAMILY_V4, Mark: 0x4D616771, Table: int(0x4D61676C)}, false},
		{"живое relay-правило v6",
			netlink.Rule{Family: nl.FAMILY_V6, Mark: 0x4D616771, Table: int(0x4D61676C)}, false},
		{"мертвое relay-правило: таблица чужая",
			netlink.Rule{Family: nl.FAMILY_V4, Mark: 0x4D616772, Table: int(0x4D616773)}, true},
		{"живая марка вне keep-таблиц все равно сохраняется",
			netlink.Rule{Family: nl.FAMILY_V4, Mark: 0x4D616770, Table: 60000}, false},
		{"ndm: марка ниже диапазона",
			netlink.Rule{Family: nl.FAMILY_V4, Priority: 10, Mark: 0xFFFFA00, Table: 254}, false},
		{"ndm: vpn-таблица",
			netlink.Rule{Family: nl.FAMILY_V4, Priority: 100, Mark: 0xFFFFAAA, Table: 4096}, false},
		{"zapret: fwmark вне диапазона",
			netlink.Rule{Family: nl.FAMILY_V4, Mark: 0x40000000, Table: int(0x4D61676C)}, false},
		{"правило без марки не трогаем",
			netlink.Rule{Family: nl.FAMILY_V4, Table: 254}, false},
		{"верхняя граница диапазона исключена",
			netlink.Rule{Family: nl.FAMILY_V4, Mark: maxMarkExclusive, Table: int(maxMarkExclusive)}, false},
		{"нижняя граница диапазона - уже чужое",
			netlink.Rule{Family: nl.FAMILY_V4, Mark: sweepTestStartIdx, Table: int(sweepTestStartIdx)}, true},
	}
	for _, tc := range cases {
		got := planStaleMTRules([]netlink.Rule{tc.rule}, sweepTestStartIdx, keepMarks, keepTables)
		if tc.stale && len(got) != 1 {
			t.Fatalf("%s: правило должно сноситься", tc.name)
		}
		if !tc.stale && len(got) != 0 {
			t.Fatalf("%s: правило должно сохраняться", tc.name)
		}
	}
}

func TestPlanStaleMTTables(t *testing.T) {
	keepTables := map[int]struct{}{
		int(0x4D61676C): {},
	}
	routes := []netlink.Route{
		{LinkIndex: 5, Table: int(0x4D61676C), Family: nl.FAMILY_V4, Protocol: unix.RTPROT_BOOT},
		{LinkIndex: 5, Table: int(0x4D61676D), Family: nl.FAMILY_V4, Protocol: unix.RTPROT_BOOT},
		{Table: int(0x4D61676D), Dst: nil, Type: unix.RTN_BLACKHOLE, Family: nl.FAMILY_V6, Priority: 20},
		{Table: int(0x4D616774), Family: nl.FAMILY_V4},
		{Table: 4096, Family: nl.FAMILY_V4},
		{Table: 16386, Family: nl.FAMILY_V4},
		{Table: 254, Family: nl.FAMILY_V4},
		{Table: 255, Family: nl.FAMILY_V6},
	}
	got := planStaleMTTables(routes, sweepTestStartIdx, keepTables)
	wantTables := []int{int(0x4D61676D), int(0x4D616774)}
	if len(got) != len(wantTables) {
		t.Fatalf("чужих таблиц %d, ожидалось %d: %v", len(got), len(wantTables), got)
	}
	for _, table := range wantTables {
		if _, ok := got[table]; !ok {
			t.Fatalf("таблица %d не попала в свип", table)
		}
	}
	if len(got[int(0x4D61676D)]) != 2 {
		t.Fatalf("в таблице %d ожидалось 2 маршрута (v4+v6), получено %d", int(0x4D61676D), len(got[int(0x4D61676D)]))
	}
	if _, ok := got[int(0x4D61676C)]; ok {
		t.Fatal("живая таблица попала в свип")
	}
}

func TestRouteSpec(t *testing.T) {
	nh := &Helper{ChainPrefix: "MT_"}
	link := nh.IPSetToLink("0a1b2c3d", "nwg0", &IPSet{ipsetName: "mt_0a1b2c3d"}, nil, false)
	if _, _, _, ok := link.RouteSpec(); ok {
		t.Fatal("выключенная группа не должна отдавать RouteSpec")
	}
	link.enabled.Store(true)
	link.mark = 0x4D61676C
	link.table = int(0x4D61676C)
	link.relayMark = 0x4D616771
	mark, table, relayMark, ok := link.RouteSpec()
	if !ok || mark != 0x4D61676C || table != int(0x4D61676C) || relayMark != 0x4D616771 {
		t.Fatalf("RouteSpec: ok=%v mark=%#x table=%d relay=%#x", ok, mark, table, relayMark)
	}
}

func TestPlanStaleMTRulesNilKeep(t *testing.T) {
	// nil-наборы = живых групп нет: весь диапазон чужое
	rules := []netlink.Rule{
		{Family: nl.FAMILY_V4, Mark: 0x4D61676C, Table: int(0x4D61676C)},
		{Family: nl.FAMILY_V4, Mark: 0x4D61676D, Table: int(0x4D61676D)},
		{Family: nl.FAMILY_V4, Priority: 3, Mark: 0x4D616769, Table: int(0x4D616769)},
		{Family: nl.FAMILY_V4, Mark: 0xFFFFA00, Table: 254},
	}
	got := planStaleMTRules(rules, sweepTestStartIdx, nil, nil)
	if len(got) != 3 {
		t.Fatalf("при пустых keep-наборах ожидалось 3 чужих правила, получено %d: %v", len(got), got)
	}
	if !reflect.DeepEqual(got[2], rules[2]) {
		t.Fatal("правило старой версии должно попадать в свип без изменений полей")
	}
}
