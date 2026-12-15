//go:build testing

package netfilterTools

import (
	"net/netip"
	"testing"

	"magitrickle/utils/iptables"
)

func TestOverrideRedirectAndListenerGuardUseTrustedInputInterfaces(t *testing.T) {
	nh := &Helper{ChainPrefix: "MT_", TrustedInputInterfaces: []string{"br-lan"}}
	link := nh.IPSetToLink("0a1b2c3d", "wg0", &IPSet{ipsetName: "mt_0a1b2c3d"}, nil, false)
	link.mark, link.relayMark = 123, 5432
	if err := link.SetOverride([]netip.Prefix{netip.MustParsePrefix("149.154.175.100/32")}, 9050); err != nil {
		t.Fatal(err)
	}
	fake, ipt := newTestIPTables(iptables.ProtocolIPv4)
	if err := link.insertIPTablesRules(ipt); err != nil {
		t.Fatal(err)
	}
	redirects := fake.GetRules("nat", "MT_0a1b2c3d_ovr")
	if len(redirects) != 2 || string(redirects[0][0]) != "-i" || string(redirects[0][1]) != "br-lan" || string(redirects[0][len(redirects[0])-3]) != "CONNMARK" || string(redirects[1][len(redirects[1])-3]) != "REDIRECT" {
		t.Fatalf("trusted LAN REDIRECT does not carry an immediately preceding provenance mark: %v", redirects)
	}
	guard := fake.GetRules("filter", "MT_0a1b2c3d_relay")
	if len(guard) != 2 || len(guard[0]) != 20 || string(guard[0][0]) != "-i" || string(guard[0][1]) != "br-lan" || string(guard[0][11]) != "connmark" || string(guard[0][13]) != "2147483648/2147483648" {
		t.Fatalf("listener guard does not require the relay redirect provenance marker: %v", guard)
	}
}

func TestSharedOutputChainPersistsUntilLastGroupIsRemoved(t *testing.T) {
	nh := &Helper{ChainPrefix: "MT_", TrustedInputInterfaces: []string{"br-lan"}}
	fake, ipt := newTestIPTables(iptables.ProtocolIPv4)
	makeLink := func(id string, withOverride bool, relayMark uint32) *IPSetToLink {
		link := nh.IPSetToLink(id, "wg0", &IPSet{ipsetName: "mt_" + id}, nil, false)
		if withOverride {
			link.relayMark = relayMark
			if err := link.SetOverride([]netip.Prefix{netip.MustParsePrefix("149.154.175.100/32")}, 9050+int(relayMark-5432)); err != nil {
				t.Fatal(err)
			}
		}
		return link
	}
	first := makeLink("00000001", true, 5432)
	second := makeLink("00000002", false, 0)
	if err := first.insertIPTablesRules(ipt); err != nil {
		t.Fatal(err)
	}
	if err := second.insertIPTablesRules(ipt); err != nil {
		t.Fatal(err)
	}
	if got := fake.GetRules("mangle", "OUTPUT"); len(got) != 1 {
		t.Fatalf("expected one OUTPUT jump, got %v", got)
	}
	if got := fake.GetRules("mangle", "MT_OUTPUT"); len(got) != 3 {
		t.Fatalf("shared chain lost per-group rules: %v", got)
	}
	if err := first.deleteIPTablesRules(ipt); err != nil {
		t.Fatal(err)
	}
	if got := fake.GetRules("mangle", "OUTPUT"); len(got) != 1 {
		t.Fatalf("shared OUTPUT jump removed while another group remains: %v", got)
	}
	if got := fake.GetRules("mangle", "MT_OUTPUT"); len(got) != 1 || string(got[0][1]) != "MT_00000002" {
		t.Fatalf("remaining group classifier was lost: %v", got)
	}
	if err := second.deleteIPTablesRules(ipt); err != nil {
		t.Fatal(err)
	}
	if len(fake.GetRules("mangle", "OUTPUT")) != 0 || len(fake.GetRules("mangle", "MT_OUTPUT")) != 0 {
		t.Fatalf("shared OUTPUT chain survived removal of last group: root=%v chain=%v", fake.GetRules("mangle", "OUTPUT"), fake.GetRules("mangle", "MT_OUTPUT"))
	}
}

func TestCleanIPTablesRemovesSharedOutputChain(t *testing.T) {
	nh := &Helper{ChainPrefix: "MT_", TrustedInputInterfaces: []string{"br-lan"}}
	fake, ipt := newTestIPTables(iptables.ProtocolIPv4)
	nh.IPTables4 = ipt
	link := nh.IPSetToLink("00000001", "wg0", &IPSet{ipsetName: "mt_00000001"}, nil, false)
	if err := link.insertIPTablesRules(ipt); err != nil {
		t.Fatal(err)
	}
	if err := nh.CleanIPTables(); err != nil {
		t.Fatal(err)
	}
	if len(fake.GetRules("mangle", "OUTPUT")) != 0 || len(fake.GetRules("mangle", "MT_OUTPUT")) != 0 {
		t.Fatalf("owned OUTPUT rules survived crash cleanup: root=%v chain=%v", fake.GetRules("mangle", "OUTPUT"), fake.GetRules("mangle", "MT_OUTPUT"))
	}
}
