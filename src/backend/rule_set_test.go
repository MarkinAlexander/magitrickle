package magitrickle

import (
	"net"
	"net/netip"
	"testing"

	"magitrickle/models"
	"magitrickle/relay"
	"magitrickle/rulesets"
)

func TestOverrideActiveRequiresEnabledGroup(t *testing.T) {
	group := &models.Group{
		Enable: true,
		IpOverride: &models.OverrideSettings{
			Enabled: true,
			Rules:   []models.OverrideRule{{Sources: []string{"149.154.175.100"}, Target: "1.1.1.1"}},
		},
	}
	rs := &RuleSet{spec: rulesets.Spec{Model: group}}
	if rs.OverrideActive() {
		t.Fatal("runtime-disabled group must not activate IP Override")
	}
	rs.enabled.Store(true)
	group.Enable = false
	if rs.OverrideActive() {
		t.Fatal("configured-disabled group must not activate IP Override")
	}
	group.Enable = true
	if !rs.OverrideActive() {
		t.Fatal("enabled group with active IP Override rules should be active")
	}
}

func TestPrepareRelayGroupReadiesListenerAndResolver(t *testing.T) {
	probe, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()
	resolver := relay.NewResolver(nil)
	server := relay.NewServer(resolver, nil, nil)
	defer server.Stop()
	a := &App{relayServer: server, relayResolver: resolver, relayPorts: map[string]int{"g": port}}
	rules, err := relay.CompileRules("g", []models.OverrideRule{{Sources: []string{"149.154.175.100"}, Target: "1.1.1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	gotPort, err := a.prepareRelayGroup("g", rules)
	if err != nil {
		t.Fatal(err)
	}
	status := server.Snapshot()
	if gotPort != port || len(status.Groups) != 1 || status.Groups[0].Port != port {
		t.Fatalf("listener not ready on reserved port %d: %+v", port, status)
	}
	got, err := resolver.Resolve(relay.FlowContext{GroupID: "g", Original: netip.MustParseAddrPort("149.154.175.100:443")})
	if err != nil || got.Address.String() != "1.1.1.1:443" {
		t.Fatalf("resolver state not published: %v, %v", got.Address, err)
	}
}

func TestPrepareRelayGroupRejectsOccupiedPortBeforePublishingRules(t *testing.T) {
	occupied, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	port := occupied.Addr().(*net.TCPAddr).Port
	resolver := relay.NewResolver(nil)
	server := relay.NewServer(resolver, nil, nil)
	defer server.Stop()
	a := &App{relayServer: server, relayResolver: resolver, relayPorts: map[string]int{"g": port}}
	rules, err := relay.CompileRules("g", []models.OverrideRule{{Sources: []string{"149.154.175.100"}, Target: "1.1.1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.prepareRelayGroup("g", rules); err == nil {
		t.Fatal("occupied listener port was accepted")
	}
	if _, err := resolver.Resolve(relay.FlowContext{GroupID: "g", Original: netip.MustParseAddrPort("149.154.175.100:443")}); err == nil {
		t.Fatal("resolver published before listener readiness")
	}
}
