//go:build testing && linux

package netfilterTools

import (
	"net"
	"net/netip"
	"testing"

	"github.com/vishvananda/netlink"
)

func TestRelayConntrackFilterMatchesOnlyGroupOverrideTCPFlows(t *testing.T) {
	filter := relayConntrackFilter{mark: 123, prefixes: []netip.Prefix{netip.MustParsePrefix("149.154.160.0/20")}}
	flow := &netlink.ConntrackFlow{Mark: 123, Forward: netlink.IPTuple{Protocol: 6, DstIP: net.ParseIP("149.154.175.100")}}
	if filter.MatchConntrackFlow(flow) {
		t.Fatal("ordinary group flow without relay provenance was selected")
	}
	flow.Mark |= 0x80000000
	if !filter.MatchConntrackFlow(flow) {
		t.Fatal("matching proven relay override flow was not selected")
	}
	flow.Mark = 456 | relayConntrackProofFlag
	if filter.MatchConntrackFlow(flow) {
		t.Fatal("flow from another group was selected")
	}
	flow.Mark = 123 | relayConntrackProofFlag
	flow.Forward.DstIP = net.ParseIP("198.51.100.10")
	if filter.MatchConntrackFlow(flow) {
		t.Fatal("flow outside the override prefixes was selected")
	}
	flow.Forward.DstIP = net.ParseIP("149.154.175.100")
	flow.Forward.Protocol = 17
	if filter.MatchConntrackFlow(flow) {
		t.Fatal("non-TCP flow was selected")
	}
}

func TestRelayStartupConntrackFilterSelectsOnlyProvenTCPFlows(t *testing.T) {
	filter := relayStartupConntrackFilter{minimumGroupMark: 100}
	flow := &netlink.ConntrackFlow{Mark: 123 | relayConntrackProofFlag, Forward: netlink.IPTuple{Protocol: 6}}
	if !filter.MatchConntrackFlow(flow) {
		t.Fatal("owned relay flow was not selected for startup cleanup")
	}
	flow.Mark = 123
	if filter.MatchConntrackFlow(flow) {
		t.Fatal("ordinary group conntrack flow was selected for relay cleanup")
	}
	flow.Mark |= relayConntrackProofFlag
	flow.Forward.Protocol = 17
	if filter.MatchConntrackFlow(flow) {
		t.Fatal("non-TCP conntrack flow was selected for relay cleanup")
	}
	flow.Forward.Protocol = 6
	flow.Mark = 99 | relayConntrackProofFlag
	if filter.MatchConntrackFlow(flow) {
		t.Fatal("flagged connection outside the MT mark range was selected")
	}
}
