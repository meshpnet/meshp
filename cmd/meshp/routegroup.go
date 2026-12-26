package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/meshpnet/meshp/internal/cliapi"
)

// Route groups (ADR-0001): a set of prefixes, and an ordered set of devices willing to carry
// them. An office LAN gateway, a service gateway and an exit node are the same thing here,
// differing only in what they carry.
//
// **There is no `meshp exit`, and that is a decision rather than a gap.** #213's help
// advertised `exit <list|use|clear|status>`. An exit is a route group of kind egress, so
// listing exits is `route-group list` and making one is `route-group create --kind egress`;
// ADR-0001 keeps "exit" only as a label for that kind, and the output here uses it the same
// way. What `exit use` would have added is a device choosing which exit it sends its traffic
// through, and nothing in the API can express that: every device in a network is offered
// every group, and the agent chooses among a group's advertisers by health (ADR-0003). A
// noun whose only distinct verb has no capability behind it would be the kind of offer
// ADR-0032 §4 took out of the help.

// routeGroup is one row of GET /networks/{id}/route-groups.
type routeGroup struct {
	ID                   string   `json:"id"`
	Slug                 string   `json:"slug"`
	Name                 string   `json:"name"`
	Kind                 string   `json:"kind"`
	Prefixes             []string `json:"prefixes"`
	SelectionMode        string   `json:"selection_mode"`
	AutoFailback         bool     `json:"auto_failback"`
	FailbackDelaySeconds int      `json:"failback_delay_seconds"`
	StableEgressIP       string   `json:"stable_egress_ip"`
	Failover             failover `json:"local_failover"`
}

// failover is a group's local failover policy, as the API stores it: zeros included, and a
// zero meaning "the agent's default" rather than zero.
type failover struct {
	Enabled          bool     `json:"enabled"`
	FailThreshold    uint32   `json:"fail_threshold"`
	RecoverThreshold uint32   `json:"recover_threshold"`
	MinHoldSeconds   uint32   `json:"min_hold_seconds"`
	ProbeTargets     []string `json:"probe_targets"`
	ProbeQuorum      uint32   `json:"probe_quorum"`
	ProbeIntervalMS  uint32   `json:"probe_interval_ms"`
}

// overviewGroup is a group as the overview sees it: who offers to carry it, and how they are.
type overviewGroup struct {
	Slug   string `json:"slug"`
	Faults []struct {
		Message string `json:"message"`
	} `json:"faults"`
	Advertisers []advertiser `json:"advertisers"`
}

type advertiser struct {
	MembershipID string `json:"membership_id"`
	DeviceName   string `json:"device_name"`
	Priority     int32  `json:"priority"`
	Weight       int32  `json:"weight"`
	AdminState   string `json:"admin_state"`
	Health       string `json:"health"`
	Connected    bool   `json:"connected"`
	Viable       bool   `json:"viable"`
	InUseBy      int    `json:"in_use_by"`
	Region       string `json:"region"`
	City         string `json:"city"`
}

// carries is what a group routes, in words: an egress group names no prefixes of its own.
func (g routeGroup) carries() string {
	if g.Kind == "egress" {
		return "everything, as an exit"
	}
	if len(g.Prefixes) == 0 {
		return "nothing yet"
	}
	return strings.Join(g.Prefixes, ", ")
}

func routeGroups(ctx context.Context, client *cliapi.Client, networkID string) ([]routeGroup, error) {
	var body struct {
		Groups []routeGroup `json:"route_groups"`
	}
	err := client.Do(ctx, http.MethodGet, "/api/v1/networks/"+networkID+"/route-groups", nil, &body)
	return body.Groups, err
}

// findGroup resolves a slug or an id. Slugs are unique within a network and lower case, so
// there is nothing to be ambiguous about.
func findGroup(groups []routeGroup, want string) (routeGroup, error) {
	for _, g := range groups {
		if g.ID == want || strings.EqualFold(g.Slug, want) {
			return g, nil
		}
	}
	names := make([]string, 0, len(groups))
	for _, g := range groups {
		names = append(names, g.Slug)
	}
	if len(names) == 0 {
		return routeGroup{}, fmt.Errorf("no route group called %q; this network has none", want)
	}
	return routeGroup{}, fmt.Errorf("no route group called %q; there are %s", want, strings.Join(names, ", "))
}

// groupAdvertisers is who offers to carry one group, from the overview, which is the only
// read that says.
func groupAdvertisers(ctx context.Context, client *cliapi.Client, networkID, slug string) (overviewGroup, error) {
	var body struct {
		Groups []overviewGroup `json:"route_groups"`
	}
	if err := client.Do(ctx, http.MethodGet, "/api/v1/networks/"+networkID+"/overview", nil, &body); err != nil {
		return overviewGroup{}, err
	}
	for _, g := range body.Groups {
		if g.Slug == slug {
			return g, nil
		}
	}
	return overviewGroup{}, fmt.Errorf("the overview does not list %s", slug)
}

// groupTarget is the common front of every verb about one group: who is signed in, which
// network, and which group.
func groupTarget(ctx context.Context, wantNetwork, want string) (*cliapi.Client, network, routeGroup, error) {
	client, cred, err := signedIn()
	if err != nil {
		return nil, network{}, routeGroup{}, err
	}
	net, err := chooseNetwork(ctx, client, wantNetwork, cred.Network)
	if err != nil {
		return nil, network{}, routeGroup{}, err
	}
	groups, err := routeGroups(ctx, client, net.ID)
	if err != nil {
		return nil, network{}, routeGroup{}, err
	}
	group, err := findGroup(groups, want)
	return client, net, group, err
}

func cmdRouteGroupList(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("meshp route-group list", flag.ContinueOnError)
	wantNetwork := fs.String("network", "", "Which network, by slug or id")
	if _, err := parseFlags(fs, args); err != nil {
		return err
	}
	client, cred, err := signedIn()
	if err != nil {
		return err
	}
	net, err := chooseNetwork(ctx, client, *wantNetwork, cred.Network)
	if err != nil {
		return err
	}
	groups, err := routeGroups(ctx, client, net.ID)
	if err != nil {
		return err
	}
	if len(groups) == 0 {
		fmt.Printf("%s has no route groups, so devices reach each other and nothing behind them.\n", net.qualified())
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "GROUP\tKIND\tCARRIES\tSELECTION")
	for _, g := range groups {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", g.Slug, g.Kind, g.carries(), g.SelectionMode)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	fmt.Println("\n'meshp route-group show <group>' says who carries each, and how they are.")
	return nil
}

func cmdRouteGroupShow(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("meshp route-group show", flag.ContinueOnError)
	wantNetwork := fs.String("network", "", "Which network, by slug or id")
	rest, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return usageError(fs)
	}
	client, net, g, err := groupTarget(ctx, *wantNetwork, rest[0])
	if err != nil {
		return err
	}
	live, err := groupAdvertisers(ctx, client, net.ID, g.Slug)
	if err != nil {
		return err
	}

	fmt.Printf("%s  %s\n", g.Slug, g.Name)
	fmt.Printf("  kind       %s\n", g.Kind)
	fmt.Printf("  carries    %s\n", g.carries())
	fmt.Printf("  selection  %s\n", selection(g))
	if g.StableEgressIP != "" {
		fmt.Printf("  egress ip  %s, kept across a failover\n", g.StableEgressIP)
	}
	for i, line := range describeFailover(g.Failover) {
		label := ""
		if i == 0 {
			label = "failover"
		}
		fmt.Printf("  %-9s  %s\n", label, line)
	}
	// Said even when there are none, for the reason `network show` gives: "none" is an answer,
	// and a line that appears only when something is wrong is ambiguous with not having looked.
	if len(live.Faults) == 0 {
		fmt.Println("  faults     none")
	}
	for _, f := range live.Faults {
		fmt.Printf("  fault      %s\n", f.Message)
	}

	if len(live.Advertisers) == 0 {
		fmt.Printf("\nNothing offers to carry it. 'meshp route-group advertise %s <device>' offers one.\n", g.Slug)
		return nil
	}
	fmt.Println()
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	// CARRYING is how many devices report routing through each, which is the nearest thing to
	// "which one is chosen" that exists: the agent decides (ADR-0003), so this counts what
	// agents have said rather than a decision anybody made.
	_, _ = fmt.Fprintln(w, "ADVERTISER\tPRIORITY\tWEIGHT\tSTATE\tHEALTH\tCARRYING\tCONTROL")
	for _, a := range live.Advertisers {
		control := "connected"
		if !a.Connected {
			control = "not connected"
		}
		_, _ = fmt.Fprintf(w, "%s\t%d\t%d\t%s\t%s\t%d\t%s\n",
			a.DeviceName, a.Priority, a.Weight, a.AdminState, a.Health, a.InUseBy, control)
	}
	return w.Flush()
}

// selection says how a device picks among advertisers, and what happens when the first
// choice comes back.
func selection(g routeGroup) string {
	if g.SelectionMode == "pinned" {
		return "pinned: a device stays where it is put, even on a broken path"
	}
	out := g.SelectionMode + ": lower priority first, equal priorities share devices"
	if !g.AutoFailback {
		return out + "; no failing back"
	}
	if g.FailbackDelaySeconds > 0 {
		return fmt.Sprintf("%s; fails back after %ds", out, g.FailbackDelaySeconds)
	}
	return out
}

// describeFailover renders a stored policy, one line per idea.
//
// Zeros are rendered as the agent's default rather than as zero, because that is what they
// mean — and as "default" rather than as the number the agent would use, because a number
// here would read as a decision somebody made (internal/api/failover.go says the same).
func describeFailover(f failover) []string {
	orDefault := func(n uint32, set, unset string) string {
		if n == 0 {
			return unset
		}
		return fmt.Sprintf(set, n)
	}
	var lines []string
	if !f.Enabled {
		lines = append(lines, "devices may not move themselves; the control plane decides, both ways")
	} else {
		lines = append(lines,
			"a device moves on after "+orDefault(f.FailThreshold,
				"%d failed probes", "the agent's default number of failed probes"),
			"and comes back after "+orDefault(f.RecoverThreshold,
				"%d good ones", "the agent's default number of good ones"),
			"waiting "+orDefault(f.MinHoldSeconds,
				"at least %ds", "the agent's default")+" between switches back")
	}
	if len(f.ProbeTargets) == 0 {
		// Said, because it is the gap that probes exist to close: a gateway whose own uplink
		// has failed handshakes perfectly.
		lines = append(lines, "no probe targets: an advertiser is alive if its tunnel is")
	} else {
		quorum := "a majority"
		if f.ProbeQuorum > 0 {
			quorum = fmt.Sprintf("%d", f.ProbeQuorum)
		}
		every := "the agent's interval"
		if f.ProbeIntervalMS > 0 {
			every = (time.Duration(f.ProbeIntervalMS) * time.Millisecond).String()
		}
		lines = append(lines, fmt.Sprintf("probes %s, %s must answer, at most every %s",
			strings.Join(f.ProbeTargets, ", "), quorum, every))
	}
	return lines
}

func cmdRouteGroupCreate(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("meshp route-group create", flag.ContinueOnError)
	wantNetwork := fs.String("network", "", "Which network, by slug or id")
	kind := fs.String("kind", "", "subnet, service or egress; subnet when prefixes are given")
	prefixes := fs.String("prefix", "", "What it carries, comma separated; an egress group takes none")
	name := fs.String("name", "", "What people read; defaults to the slug")
	mode := fs.String("mode", "", "failover (the default) or pinned")
	stableIP := fs.String("stable-egress-ip", "", "The outbound address to keep across a failover")
	autoFailback := fs.Bool("auto-failback", true, "Return to the preferred advertiser when it recovers")
	failbackDelay := fs.Duration("failback-delay", 0, "How long the preferred advertiser must be back first")
	rest, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return usageError(fs)
	}
	carried := splitList(*prefixes)
	if *kind == "" {
		if len(carried) == 0 {
			// Refused rather than defaulted, in the direction that matters: an egress group
			// takes the default route from every device in the network, and that is not
			// something to do because somebody forgot a flag.
			return errors.New("say what it carries: --prefix 192.168.10.0/24, or --kind egress for an exit")
		}
		*kind = "subnet"
	}

	client, cred, err := signedIn()
	if err != nil {
		return err
	}
	net, err := chooseNetwork(ctx, client, *wantNetwork, cred.Network)
	if err != nil {
		return err
	}
	// Checked here because the control plane answers a taken slug with a bare 500 — the
	// unique violation is not one of the failures it knows how to describe — and "the request
	// could not be completed" sends somebody to read a server log for a typo. A caller who
	// may create groups and not list them is left to the control plane.
	if existing, err := routeGroups(ctx, client, net.ID); err == nil {
		if taken, err := findGroup(existing, rest[0]); err == nil {
			return fmt.Errorf("%s already has a route group called %s, carrying %s",
				net.qualified(), taken.Slug, taken.carries())
		}
	}
	body := map[string]any{
		"slug":                   rest[0],
		"name":                   *name,
		"kind":                   *kind,
		"prefixes":               carried,
		"selection_mode":         *mode,
		"auto_failback":          *autoFailback,
		"failback_delay_seconds": int(failbackDelay.Seconds()),
	}
	if *stableIP != "" {
		body["stable_egress_ip"] = *stableIP
	}
	var out routeGroup
	if err := client.Do(ctx, http.MethodPost, "/api/v1/networks/"+net.ID+"/route-groups", body, &out); err != nil {
		return err
	}
	fmt.Printf("Created %s in %s, carrying %s.\n", out.Slug, net.qualified(), out.carries())
	fmt.Printf("Nothing carries it yet: 'meshp route-group advertise %s <device>' offers a device.\n", out.Slug)
	return nil
}

func cmdRouteGroupDelete(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("meshp route-group delete", flag.ContinueOnError)
	wantNetwork := fs.String("network", "", "Which network, by slug or id")
	yes := fs.Bool("yes", false, "Do not ask")
	rest, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return usageError(fs)
	}
	client, net, g, err := groupTarget(ctx, *wantNetwork, rest[0])
	if err != nil {
		return err
	}
	if err := confirm(*yes, fmt.Sprintf(
		"Delete %s from %s? Every device stops routing %s through the mesh, and every offer to carry it goes too.",
		g.Slug, net.qualified(), g.carries())); err != nil {
		return err
	}
	if err := client.Do(ctx, http.MethodDelete,
		"/api/v1/networks/"+net.ID+"/route-groups/"+g.Slug, nil, nil); err != nil {
		return err
	}
	fmt.Printf("Deleted %s. Every device in %s is being told.\n", g.Slug, net.qualified())
	return nil
}

// offer is how a device is offered to carry a group: what POST …/advertisers takes.
//
// The API's `provider` is not here, because nothing reads it: it is accepted, stored, and
// returned by no endpoint. A field this CLI could set and never show is one it would also
// silently blank on the next drain, which re-sends the whole offer.
type offer struct {
	Priority int32
	Weight   int32
	State    string
	Region   string
	City     string
}

// mergeOffer is the offer to send: what is there now, changed only where the command said.
//
// The API replaces an advertiser outright, so a field left out of a POST goes back to its
// default — and priority's default is zero, the most preferred there is. Sent as the API
// takes it, `advertise branch-lan router1 --state draining` would have drained the router
// and promoted it to first choice in the same breath. Starting from what is there is how a
// command that names one thing changes one thing.
func mergeOffer(current *advertiser, given offer, set map[string]bool) offer {
	var out offer
	if current != nil {
		out = offer{
			Priority: current.Priority, Weight: current.Weight, State: current.AdminState,
			Region: current.Region, City: current.City,
		}
	}
	if set["priority"] {
		out.Priority = given.Priority
	}
	if set["weight"] {
		out.Weight = given.Weight
	}
	if set["state"] {
		out.State = given.State
	}
	if set["region"] {
		out.Region = given.Region
	}
	if set["city"] {
		out.City = given.City
	}
	return out
}

// advertiserTarget resolves a group and a device in it, and how that device is offered now.
func advertiserTarget(ctx context.Context, wantNetwork, group, device string) (
	*cliapi.Client, network, routeGroup, membership, *advertiser, []advertiser, error,
) {
	client, net, g, err := groupTarget(ctx, wantNetwork, group)
	if err != nil {
		return nil, net, g, membership{}, nil, nil, err
	}
	devices, err := listDevices(ctx, client, net.ID)
	if err != nil {
		return nil, net, g, membership{}, nil, nil, err
	}
	d, err := findDevice(devices, device)
	if err != nil {
		return nil, net, g, membership{}, nil, nil, err
	}
	live, err := groupAdvertisers(ctx, client, net.ID, g.Slug)
	if err != nil {
		return nil, net, g, d, nil, nil, err
	}
	for i := range live.Advertisers {
		if live.Advertisers[i].MembershipID == d.MembershipID {
			return client, net, g, d, &live.Advertisers[i], live.Advertisers, nil
		}
	}
	return client, net, g, d, nil, live.Advertisers, nil
}

func sendOffer(ctx context.Context, client *cliapi.Client, net network, g routeGroup, d membership, o offer) error {
	body := map[string]any{
		"membership_id": d.MembershipID,
		"priority":      o.Priority,
		"weight":        o.Weight,
		"admin_state":   o.State,
		"region":        o.Region,
		"city":          o.City,
	}
	return client.Do(ctx, http.MethodPost,
		"/api/v1/networks/"+net.ID+"/route-groups/"+g.Slug+"/advertisers", body, nil)
}

func cmdRouteGroupAdvertise(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("meshp route-group advertise", flag.ContinueOnError)
	wantNetwork := fs.String("network", "", "Which network, by slug or id")
	priority := fs.Int("priority", 0, "Lower is preferred; equal priorities share devices")
	weight := fs.Int("weight", 0, "How devices are shared among equal priorities")
	state := fs.String("state", "", "enabled, draining or disabled")
	region := fs.String("region", "", "Where it is, for people reading the list")
	city := fs.String("city", "", "Where it is, for people reading the list")
	rest, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 2 {
		return usageError(fs)
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })

	client, net, g, d, current, _, err := advertiserTarget(ctx, *wantNetwork, rest[0], rest[1])
	if err != nil {
		return err
	}
	o := mergeOffer(current, offer{
		Priority: int32(*priority), Weight: int32(*weight), State: *state, Region: *region, City: *city,
	}, set)
	if err := sendOffer(ctx, client, net, g, d, o); err != nil {
		return err
	}
	how := "now offers"
	if current != nil {
		how = "still offers"
	}
	shown := o.State
	if shown == "" {
		shown = "enabled"
	}
	fmt.Printf("%s %s to carry %s, at priority %d, %s.\n", d.DeviceName, how, g.Slug, o.Priority, shown)
	fmt.Printf("Every device in %s is being told.\n", net.qualified())
	return nil
}

func cmdRouteGroupDrain(ctx context.Context, args []string) error {
	return setAdvertiserState(ctx, "drain", "draining", args)
}

func cmdRouteGroupUndrain(ctx context.Context, args []string) error {
	return setAdvertiserState(ctx, "undrain", "enabled", args)
}

// setAdvertiserState drains an advertiser or puts it back, changing nothing else about it.
func setAdvertiserState(ctx context.Context, name, state string, args []string) error {
	fs := flag.NewFlagSet("meshp route-group "+name, flag.ContinueOnError)
	wantNetwork := fs.String("network", "", "Which network, by slug or id")
	rest, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 2 {
		return usageError(fs)
	}
	client, net, g, d, current, all, err := advertiserTarget(ctx, *wantNetwork, rest[0], rest[1])
	if err != nil {
		return err
	}
	if current == nil {
		return fmt.Errorf("%s does not offer to carry %s; 'meshp route-group advertise' offers it",
			d.DeviceName, g.Slug)
	}
	if current.AdminState == state {
		fmt.Printf("%s is already %s for %s.\n", d.DeviceName, state, g.Slug)
		return nil
	}
	o := mergeOffer(current, offer{State: state}, map[string]bool{"state": true})
	if err := sendOffer(ctx, client, net, g, d, o); err != nil {
		return err
	}
	if state == "enabled" {
		fmt.Printf("%s is back in service for %s, at priority %d.\n", d.DeviceName, g.Slug, o.Priority)
		return nil
	}
	// What draining actually does, because it is not what somebody about to switch a machine
	// off might assume: nothing is moved, it is only not chosen again.
	fmt.Printf("Draining %s for %s: devices using it keep it, and no device newly picks it.\n",
		d.DeviceName, g.Slug)
	if !othersEnabled(all, d.MembershipID) {
		fmt.Printf("Nothing else offering %s is enabled, so a device that is not already using %s has nowhere to go.\n",
			g.Slug, d.DeviceName)
	}
	return nil
}

// othersEnabled reports whether any advertiser but this one is in service.
func othersEnabled(all []advertiser, membershipID string) bool {
	for _, a := range all {
		if a.MembershipID != membershipID && a.AdminState == "enabled" {
			return true
		}
	}
	return false
}

func cmdRouteGroupWithdraw(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("meshp route-group withdraw", flag.ContinueOnError)
	wantNetwork := fs.String("network", "", "Which network, by slug or id")
	yes := fs.Bool("yes", false, "Do not ask")
	rest, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 2 {
		return usageError(fs)
	}
	client, net, g, d, current, all, err := advertiserTarget(ctx, *wantNetwork, rest[0], rest[1])
	if err != nil {
		return err
	}
	if current == nil {
		fmt.Printf("%s does not offer to carry %s.\n", d.DeviceName, g.Slug)
		return nil
	}
	question := fmt.Sprintf("Withdraw %s from %s? Devices routing through it move to another advertiser.",
		d.DeviceName, g.Slug)
	if len(all) == 1 {
		// The last one. The group is then withdrawn from every device rather than sent with
		// an empty list, so nothing blackholes — and nothing carries it either.
		question = fmt.Sprintf("%s is the only device carrying %s. Withdrawing it means no device "+
			"routes %s through the mesh until another is offered. Continue?", d.DeviceName, g.Slug, g.carries())
	}
	if err := confirm(*yes, question); err != nil {
		return err
	}
	if err := client.Do(ctx, http.MethodDelete,
		"/api/v1/networks/"+net.ID+"/route-groups/"+g.Slug+"/advertisers/"+d.MembershipID, nil, nil); err != nil {
		return err
	}
	fmt.Printf("%s no longer carries %s.\n", d.DeviceName, g.Slug)
	return nil
}

// failoverFlags is what `route-group failover` was told, before it is known which were set.
type failoverFlags struct {
	Enabled          bool
	FailThreshold    uint
	RecoverThreshold uint
	MinHold          time.Duration
	Probes           string
	Quorum           uint
	ProbeInterval    time.Duration
}

// failoverBody is the PUT for a policy: only the fields the command named.
//
// The API replaces the whole policy and puts anything not named back to its default, which
// is deliberate — the numbers only mean anything together — so this sends exactly what was
// said and nothing it remembered. Leaving a field out is how the default is asked for.
func failoverBody(f failoverFlags, set map[string]bool) map[string]any {
	body := map[string]any{}
	if set["enabled"] {
		body["enabled"] = f.Enabled
	}
	if set["fail-threshold"] {
		body["fail_threshold"] = f.FailThreshold
	}
	if set["recover-threshold"] {
		body["recover_threshold"] = f.RecoverThreshold
	}
	if set["min-hold"] {
		body["min_hold_seconds"] = uint(f.MinHold / time.Second)
	}
	if set["probe"] {
		body["probe_targets"] = splitList(f.Probes)
	}
	if set["quorum"] {
		body["probe_quorum"] = f.Quorum
	}
	if set["probe-interval"] {
		body["probe_interval_ms"] = uint(f.ProbeInterval / time.Millisecond)
	}
	return body
}

// goingBack names what a PUT is about to return to its default without having been asked to.
//
// The API is right that a policy is replaced whole, and it is easy to forget: setting one
// threshold puts the probe targets somebody configured last month back to none. Said before
// it happens, so the person can name them on the same command.
func goingBack(before failover, set map[string]bool) []string {
	var out []string
	if !set["enabled"] && !before.Enabled {
		out = append(out, "--enabled=false")
	}
	if !set["fail-threshold"] && before.FailThreshold != 0 {
		out = append(out, fmt.Sprintf("--fail-threshold %d", before.FailThreshold))
	}
	if !set["recover-threshold"] && before.RecoverThreshold != 0 {
		out = append(out, fmt.Sprintf("--recover-threshold %d", before.RecoverThreshold))
	}
	if !set["min-hold"] && before.MinHoldSeconds != 0 {
		out = append(out, fmt.Sprintf("--min-hold %ds", before.MinHoldSeconds))
	}
	if !set["probe"] && len(before.ProbeTargets) > 0 {
		out = append(out, "--probe "+strings.Join(before.ProbeTargets, ","))
	}
	if !set["quorum"] && before.ProbeQuorum != 0 {
		out = append(out, fmt.Sprintf("--quorum %d", before.ProbeQuorum))
	}
	if !set["probe-interval"] && before.ProbeIntervalMS != 0 {
		out = append(out, fmt.Sprintf("--probe-interval %dms", before.ProbeIntervalMS))
	}
	return out
}

func cmdRouteGroupFailover(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("meshp route-group failover", flag.ContinueOnError)
	wantNetwork := fs.String("network", "", "Which network, by slug or id")
	var f failoverFlags
	fs.BoolVar(&f.Enabled, "enabled", true, "Whether a device may move itself; false leaves it to the control plane")
	fs.UintVar(&f.FailThreshold, "fail-threshold", 0, "Failed probes in a row before moving on")
	fs.UintVar(&f.RecoverThreshold, "recover-threshold", 0, "Good probes in a row before coming back")
	fs.DurationVar(&f.MinHold, "min-hold", 0, "Least time between switching back")
	fs.StringVar(&f.Probes, "probe", "", "Addresses and ports dialled through the advertiser, comma separated")
	fs.UintVar(&f.Quorum, "quorum", 0, "How many probe targets must answer; 0 is a majority")
	fs.DurationVar(&f.ProbeInterval, "probe-interval", 0, "Least time between probe rounds")
	fs.Bool("reset", false, "Let every field not named go back to its default")
	rest, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return usageError(fs)
	}
	set := map[string]bool{}
	fs.Visit(func(fl *flag.Flag) { set[fl.Name] = true })
	resetting := set["reset"]
	delete(set, "reset")
	delete(set, "network")

	client, net, g, err := groupTarget(ctx, *wantNetwork, rest[0])
	if err != nil {
		return err
	}
	if len(set) == 0 && !resetting {
		// Nothing to change, so this is a question rather than a PUT of nothing — which the
		// API would take as "every field back to its default".
		fmt.Printf("%s in %s:\n", g.Slug, net.qualified())
		for _, line := range describeFailover(g.Failover) {
			fmt.Printf("  %s\n", line)
		}
		fmt.Println("\nEach flag sets one field. A field not named goes back to its default, and")
		fmt.Println("a command that would do that to a field set now is refused unless it says --reset.")
		return nil
	}
	if back := goingBack(g.Failover, set); len(back) > 0 && !resetting {
		// Refused rather than done: these were somebody's decisions, and quietly undoing them
		// because a different field was being changed is the trap a whole-policy PUT sets.
		return fmt.Errorf("that would put %s's %s back to the default; "+
			"name them again to keep them, or add --reset to let them go",
			g.Slug, strings.Join(back, " "))
	}

	var out routeGroup
	if err := client.Do(ctx, http.MethodPut,
		"/api/v1/networks/"+net.ID+"/route-groups/"+g.Slug+"/failover",
		failoverBody(f, set), &out); err != nil {
		return err
	}
	fmt.Printf("%s in %s now:\n", out.Slug, net.qualified())
	for _, line := range describeFailover(out.Failover) {
		fmt.Printf("  %s\n", line)
	}
	return nil
}

// splitList reads a comma-separated flag, ignoring the empty entries a trailing comma leaves.
func splitList(raw string) []string {
	out := []string{}
	for _, part := range strings.Split(raw, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}
