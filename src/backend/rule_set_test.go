package magitrickle

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"magitrickle/models"
	"magitrickle/relay"
	"magitrickle/rulesets"
	"magitrickle/utils/intID"
	"magitrickle/utils/netfilterTools"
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

func TestRuleSetRelayRouteDoesNotWaitForLifecycleLock(t *testing.T) {
	rs := &RuleSet{}
	rs.locker.Lock()
	done := make(chan struct{})
	go func() {
		rs.RelayRoute()
		close(done)
	}()
	select {
	case <-done:
		rs.locker.Unlock()
	case <-time.After(100 * time.Millisecond):
		rs.locker.Unlock()
		<-done
		t.Fatal("RouteProvider is blocked by the group lifecycle lock")
	}
}

func TestAppRelayRouteDoesNotWaitForGroupMutationLock(t *testing.T) {
	a := &App{}
	a.stateMu.Lock()
	done := make(chan struct{})
	go func() {
		a.relayRoute("00000001")
		close(done)
	}()
	select {
	case <-done:
		a.stateMu.Unlock()
	case <-time.After(100 * time.Millisecond):
		a.stateMu.Unlock()
		<-done
		t.Fatal("RouteProvider is blocked by the group mutation lock")
	}
}

func TestClearGroupsWaitsForNetfilterSerializer(t *testing.T) {
	a := &App{}
	a.nfMu.Lock()
	done := make(chan struct{})
	go func() {
		a.ClearGroups()
		close(done)
	}()
	select {
	case <-done:
		a.nfMu.Unlock()
		t.Fatal("ClearGroups bypassed the netfilter serializer")
	case <-time.After(100 * time.Millisecond):
		a.nfMu.Unlock()
		<-done
	}
}

func TestAddGroupWaitsForNetfilterSerializer(t *testing.T) {
	a := &App{}
	a.nfMu.Lock()
	done := make(chan error, 1)
	go func() {
		done <- a.AddGroup(&models.Group{Name: "serialized"})
	}()
	select {
	case err := <-done:
		a.nfMu.Unlock()
		t.Fatalf("AddGroup bypassed the netfilter serializer: %v", err)
	case <-time.After(100 * time.Millisecond):
		a.nfMu.Unlock()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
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

func TestFailedConfiguredEnableIsReconcileCandidate(t *testing.T) {
	model := &models.Group{
		Enable: true,
		IpOverride: &models.OverrideSettings{
			Enabled: true,
			Rules:   []models.OverrideRule{{Sources: []string{"149.154.175.100/32"}, Target: "2001:db8::1"}},
		},
	}
	rs, err := NewRuleSet(rulesets.Spec{Model: model}, &App{nfHelper: &netfilterTools.Helper{ChainPrefix: "MT_"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := rs.Enable(); err == nil {
		t.Fatal("override enable succeeded without a trusted LAN input interface")
	}
	if rs.Enabled() || !rs.NeedsReconcile() || rs.LastApplyError() == "" {
		t.Fatalf("failed configured group was not retained for reconcile: enabled=%v retry=%v error=%q", rs.Enabled(), rs.NeedsReconcile(), rs.LastApplyError())
	}
	model.Enable = false
	if rs.NeedsReconcile() {
		t.Fatal("user-disabled group remained eligible for reconcile")
	}
}

func TestRelayListenerFailureIsRetriedByReconcile(t *testing.T) {
	occupied, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	port := occupied.Addr().(*net.TCPAddr).Port
	groupID := intID.ID{1, 2, 3, 4}
	model := &models.Group{
		ID:     groupID,
		Name:   "override",
		Enable: true,
		IpOverride: &models.OverrideSettings{
			Enabled: true,
			Rules:   []models.OverrideRule{{Sources: []string{"149.154.175.100/32"}, Target: "2001:db8::1"}},
		},
	}
	resolver := relay.NewResolver(nil)
	server := relay.NewServer(resolver, nil, nil)
	defer server.Stop()
	app := &App{relayServer: server, relayResolver: resolver, relayPorts: map[string]int{groupID.String(): port}}
	group, err := NewRuleSet(rulesets.Spec{Model: model}, app)
	if err != nil {
		t.Fatal(err)
	}
	app.userRuleSets = []*RuleSet{group}
	group.enabled.Store(true)
	group.compiledOverride, err = relay.CompileRules(groupID.String(), model.IpOverride.Rules)
	if err != nil {
		t.Fatal(err)
	}

	app.syncRelay()
	if group.Enabled() || !group.NeedsReconcile() || group.LastApplyError() == "" {
		t.Fatalf("listener failure was not retained for reconcile: enabled=%v retry=%v error=%q", group.Enabled(), group.NeedsReconcile(), group.LastApplyError())
	}
}

func TestRelayStatusIncludesFailedGroupReason(t *testing.T) {
	groupID := intID.ID{1, 2, 3, 4}
	model := &models.Group{
		ID: groupID, Name: "failed", Enable: true,
		IpOverride: &models.OverrideSettings{Enabled: true},
	}
	group, err := NewRuleSet(rulesets.Spec{Model: model}, nil)
	if err != nil {
		t.Fatal(err)
	}
	group.recordApplyError(errors.New("listener bind failed"))
	server := relay.NewServer(relay.NewResolver(nil), nil, nil)
	defer server.Stop()
	app := &App{relayServer: server, userRuleSets: []*RuleSet{group}}

	status := app.RelayStatus()
	if len(status.Groups) != 1 || status.Groups[0].GroupID != groupID.String() || status.Groups[0].ApplyError != "listener bind failed" {
		t.Fatalf("failed group status did not include its apply reason: %+v", status)
	}
}
