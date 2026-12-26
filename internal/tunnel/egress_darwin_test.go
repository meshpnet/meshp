//go:build darwin

package tunnel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl"

	"github.com/meshpnet/meshp/internal/egress"
	"github.com/meshpnet/meshp/internal/egresslock"
	"github.com/meshpnet/meshp/internal/peerset"
	"github.com/meshpnet/meshp/internal/pf"
	"github.com/meshpnet/meshp/internal/wglink"
	meshpv1 "github.com/meshpnet/meshp/proto/gen/meshp/v1"
)

// The addresses this test claims with. Documentation ranges for everything the carve-out
// keeps direct, so the routes it pins can only ever point at something that is not there,
// and a mesh address of its own so it never collides with wglink's claim test.
const (
	// claimLabel is what the agent calls the interface. On macOS no interface has that name:
	// the kernel makes a utunN and wglink writes the mapping to a name file. Every bug in
	// #200 and #248 lived in the gap between the two names, so the label is the point.
	claimLabel = "meshp0"

	claimOwnV4 = "100.90.78.1"
	claimOwnV6 = "fd7c:6d65:7368:78::1"

	// The control plane and a relay: TEST-NET-2, so a host route to either reaches nothing.
	claimControlPlane = "198.51.100.10"
	claimRelay        = "198.51.100.20"

	// An operator's exclusion, as the control plane sends it in TunnelConfig. TEST-NET-3.
	claimKeptDirect      = "203.0.113.0/24"
	claimKeptDirectProbe = "203.0.113.9"

	// Somewhere on the internet in each half the claim takes, and one for IPv6. Looked up in
	// the routing table, and the first is sent a datagram that goes into the tunnel — whose
	// only peer has no endpoint, so it goes no further.
	claimInternetLow  = "1.1.1.1"
	claimInternetHigh = "149.112.112.112"
	claimInternetV6   = "2606:4700:4700::1111"

	// claimBypass is where the test points a route around the tunnel, through the LAN, to
	// prove the lock refuses what the routing would let out. TEST-NET-1: if the lock ever lets
	// it go, it reaches nobody.
	claimBypass = "192.0.2.53"
)

// claimRecord is where macOS's egress router writes down what it installed, so that a
// process that did not make a claim can still take it off (wglink's egressRecordPath, #160).
// Named here rather than exported from wglink because this test only needs to know that it
// exists while a claim does and is gone afterwards — and it checks the first half, so a path
// that moved would fail loudly rather than make the second half vacuous.
const claimRecord = "/var/run/meshp/egress-routes"

// A full tunnel claimed on macOS the way the agent claims one, failing closed, asserted on
// the routing table and on two packets.
//
// #200's three bugs and #248 were all found by reading or on a laptop, and all four lived
// where the agent hands what it knows to something that talks to the kernel — the label
// meshp0, the tunnel's addresses, the carve-out — on a platform where the label is not the
// name of anything:
//
//   - the tunnel's own address was collected as a local network to keep off the tunnel,
//     because applyEgress gave LocalNetworks the label and it skipped by a name the kernel
//     does not have
//   - route(8) refuses 255.255.255.255/32, which every carve-out contains
//   - halvesFor and `route -interface` were handed the label rather than the utun
//   - the lock was handed it too (#248): pf loads `pass out quick on meshp0` without a word,
//     nothing is called that, and every packet the claim sent into the utun met the lock's
//     catch-all — a laptop failing closed, the default, carried nothing at all
//
// wglink's claim test catches the router's half where it lands, and pf's tests load the lock
// on an interface they made, by its real name. Neither sees what applyEgress passes, which is
// where all four started. So this goes in through the reconciler with nothing pre-digested: a
// real wglink link and router, the pf lock egresslock gives cmd/meshpd, the membership named
// meshp0, and desired state carrying an egress group, a relay and an operator's exclusion,
// converged by Apply.
//
// The routing table is asked of route(8) rather than wglink's reader, so the code under test
// is not also the witness. Traffic is the rest of it, and a hosted runner has no advertiser to
// send any to — but it does not need one to prove the lock. A datagram for the internet must
// reach the utun, which the utun's own output counter says; and one sent along a route that
// goes around the tunnel must be refused, which the lock's catch-all counter says.
//
// This takes the runner's traffic for a few seconds, and fails closed while it does. Every
// cleanup is registered before anything is installed. The job runs packages one at a time, so
// no other test is relying on the network meanwhile. And the runner's own open connections are
// kept direct — see theRunnersOwnPeers — because the lock's catch-all answers with a reset, and
// a connection that sent anything between the lock going on and the route being claimed would
// otherwise be torn down rather than delayed.
func TestAFullTunnelIsClaimedTheWayTheAgentClaimsIt(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: a utun goes through PF_SYSTEM, a claim writes the routing table, " +
			"and the lock loads pf; the privileged CI run covers this")
	}
	refuseIfThisHostIsClaimingAlready(t)

	lan := lookUp(t, "default")
	if lan.gateway == "" || lan.iface == "" {
		t.Skipf("this machine has no IPv4 default route (%s), so there is no gateway for the "+
			"carve-out to be pinned to", lan)
	}

	// Where everything went before, to hold the release to. The tunnel's own address is not
	// here: before the claim it has no interface, and after the release it still has one
	// until the teardown, so it is asserted inside the claim instead.
	restored := []string{"default", claimInternetLow, claimInternetHigh, claimInternetV6,
		claimControlPlane, claimRelay, claimKeptDirectProbe, claimBypass}
	before := make(map[string]routeTo, len(restored))
	for _, destination := range restored {
		before[destination] = lookUp(t, destination)
	}

	// The lock cmd/meshpd would get. Nil means pf cannot be used here, which internal/pf's
	// own test says more about; a claim failing closed cannot be tested without it.
	lock := egresslock.New(t.Context())
	if lock == nil {
		t.Fatal("this runner cannot load the pf lock, so a claim failing closed cannot be made; " +
			"internal/pf's TestTheAnchorPointADR0026DependsOnIsStillThere says whether macOS changed")
	}
	keptDirect := theRunnersOwnPeers(t, append([]string{claimOwnV4, claimOwnV6}, restored[1:]...))

	// Built as cmd/meshpd builds one on this platform: wglink's link and router, the pf lock,
	// no filter (macOS has none), and a resolver that remembers. The resolver writes beside the
	// test rather than under /var/run — every address here is a literal, so nothing resolves,
	// and a root test should not leave a file behind if that ever changes.
	link, err := wglink.New()
	if err != nil {
		t.Fatalf("opening the host's interface manager: %v", err)
	}
	logger, said := recordingLogger()
	router := wglink.NewRouter()
	r := New(link, Membership{
		InterfaceName: claimLabel,
		PrivateKey:    ourKey,
		AddressV4:     claimOwnV4,
		AddressV6:     claimOwnV6,
		ControlURL:    "https://" + claimControlPlane + ":8443",
	}, nil, nil, logger).WithEgress(router).WithLock(lock)
	r.resolve = egress.Remembering(nil, filepath.Join(t.TempDir(), "resolved-addresses"))

	// Registered before anything is installed and run in reverse, in the order a release
	// takes: the routing, then the lock, then the interface, then the link. The router's
	// Release is the one reclaimEgressLock uses after a crash — what it remembers, what the
	// record names, and the halves when it knows nothing — and the lock comes off by the same
	// call meshp down makes, so the runner gets its network back however far this got.
	t.Cleanup(func() { _ = link.Close() })
	t.Cleanup(func() {
		if err := r.Teardown(); err != nil {
			t.Errorf("tearing down %s: %v", claimLabel, err)
		}
	})
	t.Cleanup(func() {
		if err := lock.ApplyLock(context.Background(), "", nil, nil, false); err != nil {
			t.Errorf("taking the lock off: %v", err)
		}
	})
	t.Cleanup(func() {
		if err := router.Release(); err != nil {
			t.Errorf("giving the routing back: %v", err)
		}
	})

	// Twice, because the agent claims on every pass and a claim that only works once is a
	// laptop that loses its tunnel a minute later. The second pass meets its own routes
	// already in the table, the interface planner meets the halves on its interface, and the
	// lock is reloaded over itself.
	for pass := 1; pass <= 2; pass++ {
		unapplied, err := r.Apply(t.Context(), fullTunnelState(uint64(pass), keptDirect))
		if err != nil || len(unapplied) != 0 {
			t.Fatalf("pass %d did not converge: unapplied %v, error %v.\n"+
				"Failing closed, a device that cannot claim refuses all egress with nothing "+
				"carrying it — the symptom #200 was filed for.\n\nthe agent said:\n%s",
				pass, unapplied, err, saidSoFar(said))
		}
	}

	// The premise. If macOS ever called the interface meshp0, the label and the kernel's
	// name would be the same thing and this would pass without testing the translation.
	if _, err := net.InterfaceByName(claimLabel); err == nil {
		t.Fatalf("an interface called %s exists, so the agent's name is also the kernel's and "+
			"this test cannot see the difference between them", claimLabel)
	}
	device := kernelNameOf(t, claimLabel)

	// Everything bound for the internet goes into the tunnel, in both halves of IPv4 and in
	// IPv6, because the tunnel carries an address of each family.
	for _, destination := range []string{claimInternetLow, claimInternetHigh, claimInternetV6} {
		if got := lookUp(t, destination); got.iface != device {
			t.Errorf("%s goes %s, not into the tunnel (%s behind %s): the claim did not take "+
				"the route a device in an egress group sends its traffic by",
				destination, got, device, claimLabel)
		}
	}

	// The device's own mesh address stays the tunnel's. The first of #200's bugs asked the
	// kernel to route it through the LAN gateway; the kernel refused, and the whole claim
	// with it. Had it accepted, this is where it would show.
	if got := lookUp(t, claimOwnV4); got.gateway == lan.gateway || got.iface == lan.iface {
		t.Errorf("the device's own mesh address %s goes %s — pinned to the LAN, as if the "+
			"tunnel's address were a local network to keep off the tunnel", claimOwnV4, got)
	}

	// What must not go into the tunnel goes where it went before: through the gateway the
	// machine was using when the claim was made. A relay or control plane routed into the
	// tunnel is a tunnel carrying its own packets and a device nobody can reach.
	for _, kept := range []struct{ destination, what string }{
		{claimControlPlane, "the control plane"},
		{claimRelay, "the relay"},
		{claimKeptDirectProbe, "a prefix the control plane asked to keep direct"},
	} {
		got := lookUp(t, kept.destination)
		if got.gateway != lan.gateway || got.iface != lan.iface {
			t.Errorf("%s (%s) goes %s, not via the original gateway %s on %s",
				kept.what, kept.destination, got, lan.gateway, lan.iface)
		}
	}

	// And it is written down, so a daemon that dies holding this claim can be followed by one
	// that takes it off. Checked here so the absence asserted after the release means
	// something.
	recorded := readClaimRecord(t)
	for _, want := range []string{"0.0.0.0/1", "128.0.0.0/1", claimControlPlane + "/32", claimRelay + "/32"} {
		if !slices.Contains(recorded, want) {
			t.Errorf("%s does not name %s, so a restarted daemon could not take it off: %v",
				claimRecord, want, recorded)
		}
	}
	if slices.Contains(recorded, claimOwnV4+"/32") {
		t.Errorf("the claim recorded the device's own address %s as a route it installed", claimOwnV4)
	}

	// The lock passes the tunnel's traffic on the interface the kernel has, not on meshp's
	// label for it. Read back from pf, which is the only place the name finally matters.
	rules := anchorRules(t)
	if !strings.Contains(rules, "on "+device+" ") {
		t.Errorf("the lock does not pass traffic on %s, the tunnel the claim routes into:\n%s", device, rules)
	}
	if strings.Contains(rules, "on "+claimLabel+" ") {
		t.Errorf("the lock passes traffic on %s, which no interface is called — pf matches "+
			"nothing with it, so it refuses everything the tunnel carries (#248):\n%s", claimLabel, rules)
	}

	// A datagram for the internet goes into the tunnel. Not only routed there: the utun's own
	// output counter has to move, because the lock sits between the route and the interface
	// and a packet it refuses never reaches the utun. That is #248's symptom, measured.
	sentBefore := outputPackets(t, device)
	if err := sendInto(claimInternetLow); err != nil {
		t.Errorf("a datagram for %s could not be sent into the tunnel: %v", claimInternetLow, err)
	}
	if !eventually(func() bool { return outputPackets(t, device) > sentBefore }) {
		t.Errorf("a datagram for %s was routed into %s and never reached it: the lock refused "+
			"what the tunnel carries.\n\nthe lock:\n%s", claimInternetLow, device, anchorRules(t))
	}

	// And one that would leave by the LAN does not. The routing will not send one that way by
	// itself any more, so a route is pointed around the tunnel for one documentation address —
	// standing in for a stale route, another VPN, anything that gets a packet to the LAN while
	// the tunnel is claimed. Failing closed means the lock refuses it whatever the routing says,
	// and the catch-all's counter is pf saying that it did.
	t.Cleanup(func() { _ = exec.Command("/sbin/route", "-n", "delete", "-inet", claimBypass+"/32").Run() })
	if out, err := exec.Command("/sbin/route", "-n", "add", "-inet", claimBypass+"/32",
		"-gateway", lan.gateway).CombinedOutput(); err != nil {
		t.Fatalf("pointing %s around the tunnel: %v: %s", claimBypass, err, out)
	}
	if got := lookUp(t, claimBypass); got.gateway != lan.gateway || got.iface != lan.iface {
		t.Fatalf("%s goes %s rather than via %s on %s, so it cannot show what leaves by the LAN",
			claimBypass, got, lan.gateway, lan.iface)
	}
	refusedBefore := refusedByTheLock(t)
	answered, sendErr, answerErr := sendAndListen(claimBypass)
	if answered {
		t.Errorf("a datagram sent to %s by the LAN was answered, so it left: failing closed did "+
			"not refuse it", claimBypass)
	}
	if refusedByTheLock(t) <= refusedBefore {
		t.Errorf("the lock's catch-all counted nothing for a datagram sent to %s by the LAN "+
			"(send: %v, answer: %v); failing closed is not what stopped it, if anything did",
			claimBypass, sendErr, answerErr)
	}
	if out, err := exec.Command("/sbin/route", "-n", "delete", "-inet", claimBypass+"/32").CombinedOutput(); err != nil {
		t.Errorf("taking the route around the tunnel off again: %v: %s", err, out)
	}

	// The group is withdrawn, the way a device learns it: the next state no longer carries
	// it, and the same Apply gives the default route back and then takes the lock off.
	if unapplied, err := r.Apply(t.Context(), withdrawnState(3, keptDirect)); err != nil || len(unapplied) != 0 {
		t.Fatalf("withdrawing the group did not converge: unapplied %v, error %v\n\nthe agent said:\n%s",
			unapplied, err, saidSoFar(said))
	}
	if strings.Contains(saidSoFar(said), "could not stop sending everything through the tunnel") {
		t.Errorf("the release reported a failure:\n%s", saidSoFar(said))
	}

	for _, destination := range restored {
		if got := lookUp(t, destination); got != before[destination] {
			t.Errorf("%s went %s before the claim and goes %s after the release; "+
				"the routing table was not given back as it was found",
				destination, before[destination], got)
		}
	}
	if egresslock.Held(t.Context()) {
		t.Errorf("the lock is still installed after the group was withdrawn; this machine "+
			"refuses everything with no tunnel to carry it:\n%s", anchorRules(t))
	}
	if _, err := os.Stat(claimRecord); !os.IsNotExist(err) {
		t.Errorf("%s outlived the release (stat: %v); the next start would try to take off "+
			"routes that may no longer be meshp's", claimRecord, err)
	}
	if held, err := wglink.EgressHeld(); err != nil || held {
		t.Errorf("after the release, EgressHeld = %v (error %v); meshp doctor would report "+
			"a machine stranded by a claim that is gone", held, err)
	}

	// Last, the interface: leaving a network takes it away, and with it the name file that
	// would otherwise translate meshp0 into a utun number the kernel hands to somebody else.
	if err := r.Teardown(); err != nil {
		t.Fatalf("tearing down %s: %v", claimLabel, err)
	}
	if _, err := os.Stat(filepath.Join("/var/run/wireguard", claimLabel+".name")); !os.IsNotExist(err) {
		t.Errorf("the name file for %s outlived its interface (stat: %v)", claimLabel, err)
	}
}

// fullTunnelState is desired state for a device in a network with an egress group.
//
// Built through a real delta, as a control plane would send it: the group, a relay to keep
// reachable, and the exclusions an operator asked for. Fail-closed is not mentioned, which
// means enforced — the default every network gets unless somebody turns it off.
func fullTunnelState(version uint64, keptDirect []string) *peerset.Set {
	s := peerset.New()
	s.Apply(&meshpv1.StateDelta{
		FromVersion: 0, ToVersion: version,
		UpsertPeers: []*meshpv1.Peer{peer(bobKey, "100.90.78.2/32")},
		Tunnel: &meshpv1.TunnelConfig{
			Mtu:              1420,
			ExcludedPrefixes: append([]string{claimKeptDirect}, keptDirect...),
		},
		Relays: &meshpv1.RelayConfig{Relays: []*meshpv1.RelayConfig_Relay{
			{Id: "relay-test", Endpoints: []string{claimRelay + ":3478"}},
		}},
		RouteGroups: []*meshpv1.RouteGroupAssignment{
			assignmentTo("exit", bobKey, "0.0.0.0/0", "::/0"),
		},
	})
	return s
}

// withdrawnState is the same network with the egress group taken away.
func withdrawnState(version uint64, keptDirect []string) *peerset.Set {
	s := fullTunnelState(version, keptDirect)
	s.Apply(&meshpv1.StateDelta{
		FromVersion: version, ToVersion: version + 1,
		RemovedRouteGroupIds: []string{"group-exit"},
	})
	return s
}

// theRunnersOwnPeers is every public address this machine has an open TCP connection to,
// written as an operator's exclusions.
//
// The containment for failing closed on a machine something else depends on. The lock goes
// on before the route is claimed and comes off after it is released — ADR-0011's order — and
// in between those moments traffic still leaves by the LAN and meets the lock's catch-all,
// which is `block return`. A TCP segment refused that way is answered with a reset, so a
// connection that sends anything then is torn down rather than delayed. On a runner those
// connections are the runner's own, reporting this job.
//
// Kept direct, they are routed around the tunnel and permitted by the lock for the whole
// claim, by the same mechanism an operator's exclusions use — so nothing in the claim is
// special-cased for the test, and the runner does not notice. A connection opened inside the
// window is not covered: it waits for the tunnel to be given back, or is refused and retried.
//
// Never anything private, carrier-grade, link-local or on a network this machine is attached
// to: those are already kept direct by the carve-out, and pinning one to the gateway — the
// gateway itself, say — is a route the kernel may refuse, which fails the claim.
func theRunnersOwnPeers(t *testing.T, avoid []string) []string {
	t.Helper()
	out, err := exec.Command("/usr/sbin/lsof", "-nP", "-iTCP", "-sTCP:ESTABLISHED", "-Fn").Output()
	if err != nil && len(out) == 0 {
		t.Logf("could not list this machine's connections, so none are kept direct: %v", err)
		return nil
	}

	skip := map[netip.Addr]bool{}
	for _, raw := range avoid {
		if addr, err := netip.ParseAddr(raw); err == nil {
			skip[addr] = true
		}
	}
	local := egress.LocalNetworks(nil)
	carrierGrade := netip.MustParsePrefix("100.64.0.0/10")

	var kept []string
	for _, line := range strings.Split(string(out), "\n") {
		_, remote, ok := strings.Cut(line, "->")
		if !strings.HasPrefix(line, "n") || !ok {
			continue
		}
		endpoint, err := netip.ParseAddrPort(remote)
		if err != nil {
			continue
		}
		addr := endpoint.Addr().Unmap()
		if !addr.IsGlobalUnicast() || addr.IsPrivate() || carrierGrade.Contains(addr) || skip[addr] ||
			slices.ContainsFunc(local, func(p netip.Prefix) bool { return p.Contains(addr) }) {
			continue
		}
		skip[addr] = true
		kept = append(kept, netip.PrefixFrom(addr, addr.BitLen()).String())
		// Bounded, because each one is a route installed while the lock is on and the claim
		// is not, which is the window this exists to make harmless.
		if len(kept) == 32 {
			break
		}
	}
	t.Logf("keeping %d of this runner's own connections direct for the length of the claim", len(kept))
	return kept
}

// refuseIfThisHostIsClaimingAlready skips on a machine where the answer would be about
// something else.
//
// A developer running this with meshpd up would have this test fight the agent over meshp0,
// the default route and the lock. On a runner none of it is true, and a skip there is a
// failure anyway: the job refuses a test that skipped in both of its runs.
func refuseIfThisHostIsClaimingAlready(t *testing.T) {
	t.Helper()
	if client, err := wgctrl.New(); err == nil {
		_, err := client.Device(claimLabel)
		_ = client.Close()
		if err == nil {
			t.Skipf("%s is already being served on this machine; stop meshpd and run this again", claimLabel)
		}
	}
	if held, err := wglink.EgressHeld(); err != nil {
		t.Fatalf("reading the routing table: %v", err)
	} else if held {
		t.Skip("something already claims a default route on this machine, so a claim here " +
			"could not be told apart from it")
	}
	if _, err := os.Stat(claimRecord); err == nil {
		t.Skipf("%s exists, so a previous claim has not been released", claimRecord)
	}
	if egresslock.Held(t.Context()) {
		t.Skip("a fail-closed lock is already installed on this machine, so this one could not " +
			"be told apart from it")
	}
}

// kernelNameOf is the interface the kernel gave the agent's label, read from the name file
// wglink writes — the same translation the reconciler asks the link to make.
func kernelNameOf(t *testing.T, label string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("/var/run/wireguard", label+".name"))
	if err != nil {
		t.Fatalf("reading the name file for %s: %v", label, err)
	}
	device := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(device, "utun") {
		t.Fatalf("%s is mapped to %q, which is not a utun", label, device)
	}
	return device
}

// readClaimRecord is the prefixes the claim record names, one per line.
func readClaimRecord(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile(claimRecord)
	if err != nil {
		t.Fatalf("a claim is in place and %s cannot be read: %v", claimRecord, err)
	}
	return strings.Fields(string(raw))
}

// anchorRules is the lock as pf holds it.
func anchorRules(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("/sbin/pfctl", "-a", pf.AnchorName, "-s", "rules").Output()
	if err != nil {
		t.Fatalf("reading %s: %v", pf.AnchorName, err)
	}
	return string(out)
}

// packetCount reads the counters pfctl prints beneath each rule.
var packetCount = regexp.MustCompile(`Packets:\s*(\d+)`)

// refusedByTheLock is how many packets the lock's catch-all has refused.
//
// The same reading internal/pf's test makes. Every other rule in the anchor passes something,
// and with DNS leak prevention off the catch-all is the only one that blocks.
func refusedByTheLock(t *testing.T) int {
	t.Helper()
	out, err := exec.Command("/sbin/pfctl", "-a", pf.AnchorName, "-s", "rules", "-v").Output()
	if err != nil {
		t.Fatalf("reading the lock's counters: %v", err)
	}
	rule := ""
	for _, line := range strings.Split(string(out), "\n") {
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
			rule = strings.TrimSpace(line)
			continue
		}
		if !strings.HasPrefix(rule, "block") {
			continue
		}
		if match := packetCount.FindStringSubmatch(line); match != nil {
			count, err := strconv.Atoi(match[1])
			if err != nil {
				t.Fatalf("unreadable packet count %q", match[1])
			}
			return count
		}
	}
	t.Fatalf("no counters against a block rule in the lock; if pfctl's output has changed "+
		"shape this has to learn the new one.\n\n%s", out)
	return 0
}

// outputPackets is how many packets the kernel has handed an interface to send.
//
// For a utun that is the packets that went into the tunnel: the count moves only once a
// packet has got past the routing and the lock and reached the interface itself.
func outputPackets(t *testing.T, device string) int {
	t.Helper()
	out, err := exec.Command("/usr/sbin/netstat", "-n", "-I", device).Output()
	if err != nil {
		t.Fatalf("netstat -n -I %s: %v", device, err)
	}
	// The link row: Name Mtu <Link#N> [Address] Ipkts Ierrs Opkts Oerrs Coll, where a utun has
	// no link address — so counted from the end.
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 8 || strings.TrimSuffix(fields[0], "*") != device || !strings.HasPrefix(fields[2], "<Link#") {
			continue
		}
		count, err := strconv.Atoi(fields[len(fields)-3])
		if err != nil {
			t.Fatalf("unreadable output count in %q", line)
		}
		return count
	}
	t.Fatalf("netstat printed no link row for %s:\n%s", device, out)
	return 0
}

// sendInto sends one datagram towards a destination the way an application would.
func sendInto(destination string) error {
	conn, err := net.Dial("udp4", net.JoinHostPort(destination, "53"))
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_, err = conn.Write([]byte("meshp: is the tunnel open?"))
	return err
}

// sendAndListen sends one datagram and waits briefly for anything to come back.
//
// The errors are for the failure message rather than the verdict. A refused datagram may
// surface as an error from the send, as an unreachable from the read once pf's answer
// arrives, or as nothing at all — which of those macOS reports is not what this is testing,
// and the lock's own counter is the evidence that counts.
func sendAndListen(destination string) (answered bool, sendErr, answerErr error) {
	conn, err := net.Dial("udp4", net.JoinHostPort(destination, "53"))
	if err != nil {
		return false, err, nil
	}
	defer func() { _ = conn.Close() }()
	_, sendErr = conn.Write([]byte("meshp: is the lock open?"))
	_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	n, answerErr := conn.Read(make([]byte, 64))
	var timeout net.Error
	if errors.As(answerErr, &timeout) && timeout.Timeout() {
		answerErr = nil
	}
	return n > 0, sendErr, answerErr
}

// eventually reports whether a condition becomes true within a couple of seconds — long
// enough for an interface's counters to catch up, short enough that the claim, and the
// runner's traffic with it, is not held for longer than it has to be.
func eventually(condition func() bool) bool {
	deadline := time.Now().Add(2 * time.Second)
	for {
		if condition() {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// routeTo is where the routing table sends one destination, as route(8) reports it. Zero
// means there is no route at all.
type routeTo struct {
	destination, gateway, iface string
}

func (r routeTo) String() string {
	if r == (routeTo{}) {
		return "nowhere (no route)"
	}
	if r.gateway == "" {
		return fmt.Sprintf("to %s on %s", r.destination, r.iface)
	}
	return fmt.Sprintf("to %s via %s on %s", r.destination, r.gateway, r.iface)
}

// lookUp asks the kernel where it would send a packet for one destination.
//
// route(8) rather than wglink's reader, so the witness is not the code under test. Its exit
// status is no use: it prints "not in table" and exits zero when there is no route.
func lookUp(t *testing.T, destination string) routeTo {
	t.Helper()
	family := "-inet"
	if addr, err := netip.ParseAddr(destination); err == nil && addr.Is6() {
		family = "-inet6"
	}
	out, err := exec.Command("/sbin/route", "-n", "get", family, destination).CombinedOutput()
	if bytes.Contains(out, []byte("not in table")) {
		return routeTo{}
	}
	if err != nil {
		t.Fatalf("route -n get %s %s: %v: %s", family, destination, err, out)
	}
	var got routeTo
	for _, line := range strings.Split(string(out), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		switch value = strings.TrimSpace(value); key {
		case "destination":
			got.destination = value
		case "gateway":
			got.gateway = value
		case "interface":
			got.iface = value
		}
	}
	return got
}

// saidSoFar is everything the reconciler has logged, which is where a failed claim's reason
// goes: Apply reports the component, and only the log says which route the kernel refused.
func saidSoFar(lines *loggedLines) string {
	lines.mu.Lock()
	defer lines.mu.Unlock()
	return lines.buf.String()
}
