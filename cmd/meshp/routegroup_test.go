package main

import (
	"strings"
	"testing"
	"time"
)

// The API replaces an advertiser outright, and priority's default is zero — the most
// preferred there is. A drain sent as the API takes it would have promoted the router being
// drained to first choice in the same request.
func TestADrainChangesTheStateAndNothingElse(t *testing.T) {
	current := &advertiser{Priority: 2, Weight: 50, AdminState: "enabled", Region: "eu", City: "London"}
	got := mergeOffer(current, offer{State: "draining"}, map[string]bool{"state": true})
	want := offer{Priority: 2, Weight: 50, State: "draining", Region: "eu", City: "London"}
	if got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestAnOfferChangesOnlyWhatTheCommandNamed(t *testing.T) {
	current := &advertiser{Priority: 2, Weight: 50, AdminState: "draining", Region: "eu", City: "London"}
	given := offer{Priority: 1, Weight: 999, State: "disabled", Region: "x", City: "y"}

	got := mergeOffer(current, given, map[string]bool{"priority": true})
	if got.Priority != 1 {
		t.Errorf("priority = %d, want the one given", got.Priority)
	}
	if got.Weight != 50 || got.State != "draining" || got.Region != "eu" || got.City != "London" {
		t.Errorf("fields nobody named changed: %+v", got)
	}

	// Each flag reaches its own field.
	all := mergeOffer(current, given, map[string]bool{
		"priority": true, "weight": true, "state": true, "region": true, "city": true,
	})
	if all != given {
		t.Errorf("every field named: got %+v, want %+v", all, given)
	}
}

// A device that is not an advertiser yet starts from the API's own defaults, which zero
// values ask for: weight 100 and enabled are filled in by the control plane.
func TestANewOfferStartsFromNothing(t *testing.T) {
	got := mergeOffer(nil, offer{Priority: 3, Weight: 7}, map[string]bool{"priority": true})
	if got != (offer{Priority: 3}) {
		t.Errorf("got %+v", got)
	}
}

func TestOthersEnabledIgnoresTheOneBeingDrained(t *testing.T) {
	all := []advertiser{
		{MembershipID: "a", AdminState: "enabled"},
		{MembershipID: "b", AdminState: "draining"},
		{MembershipID: "c", AdminState: "disabled"},
	}
	if othersEnabled(all, "a") {
		t.Error("draining the only enabled advertiser was not noticed")
	}
	if !othersEnabled(all, "b") {
		t.Error("an enabled advertiser was not counted")
	}
}

// Only what the command named. The API puts anything absent back to its default, so a field
// sent from memory is a field the person did not decide this time.
func TestAFailoverPolicyCarriesOnlyWhatWasNamed(t *testing.T) {
	f := failoverFlags{
		Enabled: false, FailThreshold: 2, RecoverThreshold: 10, MinHold: 2 * time.Minute,
		Probes: "192.168.10.1:22, 192.168.10.20:445,", Quorum: 1, ProbeInterval: time.Minute,
	}

	body := failoverBody(f, map[string]bool{"fail-threshold": true})
	if len(body) != 1 || body["fail_threshold"] != uint(2) {
		t.Errorf("one flag: %v", body)
	}

	body = failoverBody(f, map[string]bool{
		"enabled": true, "fail-threshold": true, "recover-threshold": true, "min-hold": true,
		"probe": true, "quorum": true, "probe-interval": true,
	})
	if body["enabled"] != false || body["recover_threshold"] != uint(10) || body["probe_quorum"] != uint(1) {
		t.Errorf("every flag: %v", body)
	}
	// Units the API takes, not the ones somebody typed.
	if body["min_hold_seconds"] != uint(120) || body["probe_interval_ms"] != uint(60000) {
		t.Errorf("durations: %v, %v", body["min_hold_seconds"], body["probe_interval_ms"])
	}
	if got := body["probe_targets"].([]string); strings.Join(got, " ") != "192.168.10.1:22 192.168.10.20:445" {
		t.Errorf("probe targets: %q", got)
	}

	// Nothing named is the empty policy, which is how --reset asks for the defaults.
	if body := failoverBody(f, map[string]bool{}); len(body) != 0 {
		t.Errorf("no flags: %v", body)
	}
}

// A whole-policy PUT puts every field not named back to its default. Changing a threshold
// must not quietly drop the probe targets somebody configured last month.
func TestGoingBackNamesEveryDecisionACommandWouldUndo(t *testing.T) {
	before := failover{
		Enabled: false, FailThreshold: 2, RecoverThreshold: 10, MinHoldSeconds: 120,
		ProbeTargets: []string{"192.168.10.1:22"}, ProbeQuorum: 1, ProbeIntervalMS: 60000,
	}
	back := strings.Join(goingBack(before, map[string]bool{"fail-threshold": true}), " ")
	for _, want := range []string{
		"--enabled=false", "--recover-threshold 10", "--min-hold 120s",
		"--probe 192.168.10.1:22", "--quorum 1", "--probe-interval 60000ms",
	} {
		if !strings.Contains(back, want) {
			t.Errorf("%q is not named among %q", want, back)
		}
	}
	if strings.Contains(back, "--fail-threshold") {
		t.Errorf("the field being set is named as going back: %q", back)
	}

	// A command naming every field undoes nothing, whatever was there.
	every := map[string]bool{
		"enabled": true, "fail-threshold": true, "recover-threshold": true, "min-hold": true,
		"probe": true, "quorum": true, "probe-interval": true,
	}
	if back := goingBack(before, every); len(back) != 0 {
		t.Errorf("fields being set were named as going back: %q", back)
	}

	// Defaults lose nothing by going back to the defaults.
	if back := goingBack(failover{Enabled: true}, map[string]bool{"quorum": true}); len(back) != 0 {
		t.Errorf("a default policy reported %q", back)
	}
}

func TestDescribeFailoverSaysDefaultRatherThanZero(t *testing.T) {
	text := strings.Join(describeFailover(failover{Enabled: true}), "\n")
	if strings.Contains(text, " 0 ") || !strings.Contains(text, "the agent's default") {
		t.Errorf("a zero was rendered as a number:\n%s", text)
	}
	if !strings.Contains(text, "alive if its tunnel is") {
		t.Errorf("having no probes is not said:\n%s", text)
	}

	text = strings.Join(describeFailover(failover{
		Enabled: true, FailThreshold: 2, ProbeTargets: []string{"10.0.0.1:22"}, ProbeIntervalMS: 60000,
	}), "\n")
	for _, want := range []string{"after 2 failed probes", "10.0.0.1:22", "a majority", "1m0s"} {
		if !strings.Contains(text, want) {
			t.Errorf("%q missing from:\n%s", want, text)
		}
	}

	text = strings.Join(describeFailover(failover{Enabled: false}), "\n")
	if !strings.Contains(text, "control plane decides") {
		t.Errorf("a policy that may not move does not say who decides:\n%s", text)
	}
}

// An exit names no prefixes of its own, so "carries nothing" would be exactly backwards.
func TestAnExitCarriesEverything(t *testing.T) {
	if got := (routeGroup{Kind: "egress"}).carries(); !strings.Contains(got, "everything") {
		t.Errorf("an egress group carries %q", got)
	}
	if got := (routeGroup{Kind: "subnet", Prefixes: []string{"192.168.10.0/24"}}).carries(); got != "192.168.10.0/24" {
		t.Errorf("a subnet group carries %q", got)
	}
}

func TestFindGroupTakesASlugOrAnIdAndNamesTheOthers(t *testing.T) {
	groups := []routeGroup{{ID: "g-1", Slug: "branch-lan"}, {ID: "g-2", Slug: "exit-lon"}}
	for _, want := range []string{"exit-lon", "EXIT-LON", "g-2"} {
		got, err := findGroup(groups, want)
		if err != nil || got.ID != "g-2" {
			t.Errorf("findGroup(%q) = %s, %v", want, got.ID, err)
		}
	}
	_, err := findGroup(groups, "office")
	if err == nil || !strings.Contains(err.Error(), "branch-lan, exit-lon") {
		t.Errorf("want the groups there are named, got %v", err)
	}
}
