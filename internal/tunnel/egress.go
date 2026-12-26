package tunnel

import (
	"context"
	"net/netip"
	"path/filepath"

	"github.com/meshpnet/meshp/internal/egress"
	"github.com/meshpnet/meshp/internal/logx"
	meshpv1 "github.com/meshpnet/meshp/proto/gen/meshp/v1"
)

// applyEgress claims or releases a full tunnel.
//
// The order is the safety property, and it reverses on the way out.
//
// Claiming: work out what must stay reachable, install the lock, and only then take the
// default route. ADR-0011 requires the lock before the route because the gap between them is
// a device sending the user's traffic in clear over whatever network it happens to be on, at
// the moment it believes it is protected.
//
// Releasing: routing first, then the lock. A lock still in place with the route gone refuses
// everything and the machine has no network; a route still in place with the lock gone leaks
// until the lock goes. Neither is good and the first is worse.
//
// Nothing here is best effort. If the carve-out cannot be computed the group is unhonoured
// and no lock is installed, because a device that locks itself away from its control plane
// is off the network for a reason nobody watching can see.
// resolvedAddressPath is where the names the carve-out depends on are remembered.
//
// Beside the claim record and under /var/run for the same reason: it has to survive a daemon
// restart, because a restart with a claim still installed is exactly when DNS is unavailable
// and the address is needed. It must not survive a reboot, because a reboot leaves no claim
// in place, so the name resolves normally and a remembered address could only be stale.
var resolvedAddressPath = filepath.Join("/var/run/meshp", "resolved-addresses")

// tunnelAddresses is every address on this host that belongs to a tunnel, not only this
// membership's.
//
// #207: a device in two networks has two interfaces (ADR-0004), and the carve-out was told
// about the one it was claiming for. The other looked like an ordinary local network, so the
// claim tried to pin its address to the LAN gateway — which the kernel refuses, because that
// address belongs to a point-to-point link. The claim aborted, and with fail-closed enforced
// the device was left refusing egress with nothing carrying it. So a device in two networks
// could not claim a full tunnel in either.
//
// The #200 fix made the rule "not this tunnel". It has to be "not any tunnel".
//
// Falls back to this membership's own addresses when the platform cannot answer. That is what
// this did before the list existed, so a failure here costs what was already being lost rather
// than the whole claim — and on a device with one membership the two are the same.
func (r *Reconciler) tunnelAddresses(own []netip.Prefix) []netip.Prefix {
	all, err := r.link.TunnelAddresses()
	if err != nil {
		r.log.Warn("could not list this host's tunnels; the carve-out will only know about this one",
			"error", logx.SafeError(err),
			"consequence", "a device in more than one network may not claim a default route")
		return own
	}
	// Its own as well, in case the platform's list misses it. A claim that carves out its own
	// tunnel is the failure #200 was about, and this must not reintroduce it.
	return append(append([]netip.Prefix{}, all...), own...)
}

func (r *Reconciler) applyEgress(ctx context.Context, iface string, own []netip.Prefix, want bool, failClosed, preventDNSLeaks bool, relays, excluded []string) []string {
	if !want {
		r.releaseEgress(ctx)
		return nil
	}
	if r.egress == nil {
		r.log.Error("this device is meant to send everything through the tunnel and cannot",
			"hint", "a full tunnel needs policy routing, which this host does not have")
		return []string{"egress"}
	}
	if failClosed && r.lock == nil {
		// Refused rather than downgraded. An administrator asking for fail-closed is asking
		// for the property that traffic never leaves outside the tunnel, and a device that
		// claimed the route while quietly declining to enforce it would report the property
		// and not have it — which is the dishonesty ADR-0011 is written against.
		r.log.Error("this network asks devices to fail closed and this host cannot",
			"hint", "fail-closed egress needs a way to refuse traffic, and this host has none")
		return []string{"egress"}
	}

	// The kernel's name for the tunnel, asked once and handed to both halves of the claim,
	// because both hand the interface to the kernel: the lock names it in a firewall rule and
	// the router points routes at it.
	//
	// iface is meshp's name. On Linux and Windows the kernel's is the same; on macOS it is
	// not — meshp0 is a label for a utunN (ADR-0015). Two of #200's three bugs were the label
	// reaching something that talks to the kernel: LocalNetworks, and the router's halves and
	// `route -interface`. #248 was the lock: pf loads `pass out quick on meshp0` without
	// complaint, nothing is called meshp0, so every packet the claim routed into the utun met
	// the lock's catch-all, and a laptop failing closed carried nothing at all.
	//
	// Here rather than in each consumer, because each consumer translating for itself is how
	// one mistake arrived four times. Not for every consumer of the name, though: the macOS
	// resolver keys its dynamic-store entry by meshp's name on purpose, and a utun number
	// that changes across restarts would orphan it.
	device, err := r.link.KernelName(iface)
	if err != nil {
		r.log.Error("not claiming a default route: cannot tell which interface is the tunnel",
			"interface", iface, "error", logx.SafeError(err))
		return []string{"egress"}
	}

	// Two sources, because neither knows enough alone. The control plane sends the
	// exclusions only it can work out — the exit's own endpoint, prefixes an administrator
	// named — and the device adds the ones only it can see: the network it is attached to,
	// and the link-local world underneath it.
	carve, err := egress.Compute(ctx, egress.Inputs{
		// Read now rather than at construction: a control plane that has moved must be what
		// stays reachable, not the address this reconciler was built with (ADR-0034).
		ControlURL:     r.membershipNow().ControlURL,
		RelayEndpoints: relays,
		LocalPrefixes:  egress.LocalNetworks(r.tunnelAddresses(own)),
		ExtraPrefixes:  excluded,
	}, r.resolve)
	if err != nil {
		// The branch that decides whether a mistake here costs a feature or a machine.
		r.log.Error("not claiming a default route",
			"error", logx.SafeError(err),
			"consequence", "this device would have had no way back to its control plane")
		return []string{"egress"}
	}

	if failClosed {
		if err := r.lock.ApplyLock(ctx, device, carve.Endpoints, carve.Prefixes, preventDNSLeaks); err != nil {
			r.log.Error("cannot refuse egress outside the tunnel; not claiming a default route",
				"error", logx.SafeError(err))
			return []string{"egress"}
		}
	}
	if err := r.egress.Claim(device, carve.Endpoints, carve.Prefixes); err != nil {
		// The lock is on and the route is not, which is the safe half of a half-done claim:
		// the device sends nothing rather than sending it the wrong way. Taking the lock off
		// again would restore the leak it was installed to prevent, so it stays, the group is
		// unhonoured, and the next pass tries the claim again.
		r.log.Error("cannot claim the default route; egress stays refused",
			"error", logx.SafeError(err))
		return []string{"egress"}
	}

	if !r.claimed {
		r.log.Info("this device now sends everything through the tunnel",
			"interface", iface, "device", device, "fail_closed", failClosed, "dns_leaks_prevented", preventDNSLeaks,
			"kept_direct", len(carve.Prefixes), "endpoints_kept", len(carve.Endpoints))
		if !failClosed {
			// Said plainly, because it is the difference between the product this claims to
			// be and a route that happens to point somewhere. Whoever turned it off should
			// be able to find out from the log that they did.
			r.log.Warn("egress is not failing closed; traffic will leave in the clear if the tunnel drops",
				"reason", "this network's policy says fail_closed is false")
		}
	}
	r.claimed = true
	return nil
}

// releaseEgress undoes a claim, if this reconciler made one.
func (r *Reconciler) releaseEgress(ctx context.Context) {
	if !r.claimed {
		return
	}

	var failed error
	if r.egress != nil {
		failed = r.egress.Release()
	}
	// The lock comes off even when the routing did not, and its error is kept only if
	// nothing else failed first. Leaving a lock behind because a route would not release is
	// how a device ends up refusing everything with no explanation.
	if r.lock != nil {
		if err := r.lock.ApplyLock(ctx, "", nil, nil, false); err != nil && failed == nil {
			failed = err
		}
	}
	if failed != nil {
		r.log.Error("could not stop sending everything through the tunnel",
			"error", logx.SafeError(failed),
			"consequence", "this device may have no egress until meshpd restarts and reclaims")
		return
	}

	r.claimed = false
	r.log.Info("no longer sending everything through the tunnel")
}

// failClosedFor reads the network's fail-closed policy.
//
// Unspecified means enforced. ADR-0011 makes closed the default for an egress group, and the
// policy is three-state precisely so this can tell "nobody has chosen" from "somebody chose
// to fail open" — a control plane that has never heard of the field would otherwise be
// asking every device to leak, which is the one direction that must never happen by
// omission.
func failClosedFor(tunnel *meshpv1.TunnelConfig) bool {
	return tunnel.GetFailClosedPolicy() != meshpv1.TunnelConfig_FAIL_CLOSED_DISABLED
}

// wantsEgress reports whether any assigned group asks for a default route, and what the
// control plane says must stay off it.
func wantsEgress(state routeGroupSource) (bool, []string) {
	want := false
	for _, group := range state.RouteGroups() {
		for _, raw := range group.GetPrefixes() {
			if prefix, err := netip.ParsePrefix(raw); err == nil && prefix.Bits() == 0 {
				want = true
			}
		}
	}
	return want, state.Tunnel().GetExcludedPrefixes()
}

// routeGroupSource is the part of desired state a claim reads.
type routeGroupSource interface {
	RouteGroups() []*meshpv1.RouteGroupAssignment
	Tunnel() *meshpv1.TunnelConfig
	DNS() *meshpv1.DnsConfig
}

// relayEndpointsOf lists the relay addresses a claim must keep reachable.
func relayEndpointsOf(relays *meshpv1.RelayConfig) []string {
	var out []string
	for _, relay := range relays.GetRelays() {
		out = append(out, relay.GetEndpoints()...)
	}
	return out
}
