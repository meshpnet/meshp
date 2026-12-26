# ADR-0034: A device moves only to a control-plane address it has held a session at

- **Status:** accepted
- **Date:** 2026-11-02

## Context

A device's control URL was set once, by `meshp join --control-url`, and nothing else wrote it.
A deployment that moves its control plane — a new hostname, a new port, TLS in front of what
was plaintext — orphans every enrolled device at once: each retries an address that no longer
answers, indefinitely. This project's own deployment did exactly that when it moved from
`http://127.0.0.1:8080` to `https://control.meshp.net`, and the only repair short of
re-enrolling was to stop the agent and edit `control_url` in `state.json` by hand (#196).

Two ways to change it, and they are not alternatives:

1. **A command on the device.** Works when nobody planned the move, or the old address is
   already gone. Needs touching every device, which is an outage for a fleet.
2. **The control plane says so.** Desired state already carries relay endpoints (ADR-0017);
   it can carry the control plane's own address the same way. Covers a planned move announced
   while the old address still answers, and nothing after it has stopped.

What makes this an ADR rather than a pull request is the second one. **An agent that accepts a
new control-plane address from the network is an agent that can be told where to get its
configuration.** The address is the root of everything else the device is told: peers,
routes, a default route, DNS, the packet filter, which relays to use. Whatever carries a new
one has to be authenticated at least as strongly as desired state itself, and it has to be
written down why before it is written in code.

There is a second constraint, from the failure that prompted this. Whatever the mechanism, a
mistake in the new address must never leave a device knowing only an address that cannot
configure it. That is the state hand-editing produces when the edit is wrong, and it is worse
than the original problem: the old address still answered.

## Decision

### 1. Both paths end in the same step, and it verifies before it writes

A new address is adopted for a membership only after the agent has held an **authenticated
session** there — the same handshake a real session uses, not a resemblance of it:

- the address passes `controlurl.Validate`, exactly as `join` checks one (https, or plaintext
  only to loopback; no credentials, path, query or fragment);
- TLS to it verifies against the system's roots;
- the control plane there issues a challenge, the agent signs it with the device's identity
  key (ADR-0006), and the control plane answers with a `ServerHello`;
- the `ServerHello` names this membership and the network the device already knows it belongs
  to.

Only then is the address written to the state file, and only once it is written does the
running session move there. If any step fails the device keeps the address it had — on disk
and in use — and says why. With several memberships moving together, all are verified before
any is written.

The move itself does not touch the data plane. The relay attachment and the interface stay up
(Invariant 15); the session reconnects at the new address and asks for a delta from the state
it already holds; a full tunnel's carve-out follows the address on its next pass, so the hole
in the fail-closed lock moves with the control plane rather than staying open to the old one
(ADR-0011).

### 2. On the device: `meshp set-control-url <url>`

A request to meshpd over its socket, as `join` is. A device-local verb beside `join`, `up` and
`down`, rather than an API noun, because it acts on the machine it runs on and there is no
control plane on the other side of it to be a noun of (ADR-0032 §2). Named after the flag
`join` takes, because that is the word whoever enrolled the device typed. `move` was the
obvious shorter name and was rejected: moving a device *between networks* is a different and
far more consequential operation, and a word that could mean either is the wrong one for
something that decides where configuration comes from.

Without `--network` it moves every membership, but only if they all share one control plane.
A device in two deployments (ADR-0004) moving both because one of them moved would point a
membership at a control plane that has never heard of it.

### 3. From the control plane: `MESHP_ANNOUNCE_CONTROL_URL`

Unset by default, and unset announces nothing. When set, the control plane validates it at
startup — a typo fails where it was written, not on every device — and sends it in
`StateDelta.control_plane` on **every** state it builds: snapshots, deltas, and the empty
delta a current device receives each time it connects. It is not versioned. It comes from
configuration rather than any network's contents, as a drained relay does, and an agent must
hear it on whatever state it is sent next.

The agent treats it as a request, not an instruction:

- **It may not take TLS away.** An announcement replacing an `https` address with a plaintext
  one is refused and not retried. It arrives over the network, and what it would remove is
  the server authentication on the channel that configures the device. A person on the device
  can still make that change with `set-control-url`, as they can with `join`.
- **It is verified as in §1**, and until verification succeeds the agent stays where it is and
  retries on its own timer — from a minute, doubling to thirty, jittered — so announcing before
  the new address is ready is a reasonable order to do a move in, and a fleet does not hammer
  a control plane that is still coming up.
- **It can be taken back.** Because the address is on every state while it stands, a state
  without it — an empty delta included — means it no longer does, and the agent stops trying.
  An operator who announced the wrong host unsets it, or corrects it, and restarts; a device
  that has not moved yet then never will. One that already has is not brought back by
  withdrawing: it is told where to go by announcing that address from where it went.
- **It is per membership.** An announcement arrives on one membership's session and can move
  only that membership.
- **It is visible.** The agent logs every move at warning level with the old address, the new
  one and why; `meshp status` shows an announcement it has not acted on and the reason.

### 4. What authenticates an announcement

The session it arrives on. That session exists only after the device signed this control
plane's challenge, and its transport is TLS to the address the device already trusts
(`controlurl` refuses plaintext anywhere but loopback). That is precisely the authentication
desired state has: **anyone able to forge an announcement can already forge every peer, route,
DNS record and filter rule this device is sent.** The announcement is not authenticated more
weakly than the rest of the configuration, which was the requirement.

The verification in §1 is not a second root of trust and should not be read as one. The
device's signature authenticates the device to the server, not the server to the device, and
the network id it checks is not a secret. What the handshake rules out is the failure that
actually happens: a typo that resolves, DNS not yet pointed, a host serving something else,
a different deployment, a certificate that does not verify. Each of those would have stranded
the device; each now leaves it where it was.

### 5. What an attacker holding the old control plane gains

"Holding the control plane" here means its process, its database and the private key of the
certificate at its address — or the address itself and a certificate for it.

**What they could already do**, with no part of this decision: tell every device what to route
and where, including a default route through an exit they run; add themselves as a peer;
rewrite the names devices resolve; open the packet filter; hand out relays they control (which
learn who talks to whom, never what — Invariant 3); and revoke and wipe any device. What they
could not do, and still cannot: obtain a WireGuard private key or a device's identity key
(Invariant 1), or read traffic between two honest peers that is not routed through them.

**What this adds is persistence.** Without it, an attacker's control over devices lasts as
long as they hold the old address: when the operator recovers the host, rotates the
certificate or re-points DNS, every device reconnects to the operator. With it, an attacker
can announce an address of their own — a domain they own, with a valid certificate, answering
from a copy of the database so the handshake succeeds — and every device moves there and
*stays* there after the old address is recovered. Undoing it means `set-control-url` on every
device, which is the outage this decision exists to avoid, inflicted on purpose.

That is a real cost and it is accepted, for three reasons:

- It is an extension in time of power the attacker already holds, not a new kind of power.
  Nothing becomes reachable that a held control plane could not already reach, and no key
  leaves a device.
- It is not silent. The device logs the move at warning level and `meshp status` shows the
  address it uses, so an operator recovering from a compromise has somewhere to look — and
  has to look, which belongs in their incident response.
- The alternative that would actually bound it (below) is a key-management project, and
  until it exists a fleet's only remedy for a moved control plane is an outage.

**What an attacker who does not hold the control plane gains: nothing.** Without the TLS key
they cannot inject an announcement. Another deployment a device also belongs to can announce
only for its own membership, and verification of that membership at somebody else's control
plane fails. A local user who can reach meshpd's socket could already `join` the device to a
network of their choosing; `set-control-url` moves it only to a control plane that already
holds this device's records.

## Consequences

**A moved control plane no longer orphans its devices**, provided it announces before the old
address goes. Devices that were offline for the whole window come back to the old address; if
it is gone, they need `set-control-url`. That is inherent to path 2 and is why path 1 exists.

**`state.json` is not an interface.** Nothing documented edits it, and the one operation that
used to need it has a command.

**Verification opens a real session.** Where the new address fronts the same control plane as
the old, that session replaces the one the device holds (the newcomer wins in the hub), and the
device's own client reconnects — a second or so without a control channel, nothing in the data
plane. The device was about to reconnect anyway.

**Operators acquire a duty in incident response.** After recovering a compromised control
plane, check what address devices report. This ADR's persistence cost is paid there.

**Every replica must announce the same thing.** An agent hears whichever replica it is
attached to, so replicas that disagree would move devices back and forth. The setting is
configuration like `MESHP_RELAYS` and belongs in the same place.

**Verification does not insist on the welcome coming first.** Control planes before this one
queued `ServerHello` and the first state together and could write either first. The session
client never cared, and verification must not either, since an agent may be newer than the
control plane it is asked to move to. Its first version did care, which was found by running it
against the real control plane rather than a fake.

## Alternatives considered

**Sign announcements with an offline deployment key pinned at enrolment.** The only design
that bounds an attacker who holds the control plane: the key that signs a move would not be
on the host that was compromised. Rejected for now because it is a root of trust this project
does not have — issuing it, pinning it at enrolment, keeping it offline and rotating it is the
same unsolved problem ADR-0017 flagged for the relay signing key, and release signing (#219)
will need one too. **This is the option to take once that key exists**, and the protocol leaves
room for it: `ControlPlane` is a message, not a string, so a signature can be added as a field.

**A switch on the device to refuse announcements.** Cheap, and it would let a deployment that
values bounding a compromise over fleet moves trade one for the other. Not built yet because
nobody has asked and every switch is a configuration somebody has to understand; it is the
first thing to add if a deployment does.

**Only accept an address under the same domain, or on the same host.** Would have refused the
move that prompted this (`127.0.0.1` to `control.meshp.net`), and protects against nothing an
attacker who can serve a subdomain cannot route around.

**Pin the current control plane's certificate key and require the new address to present it.**
Breaks on the first renewal that rotates the key, which automatic certificates do by default.

**Act on the announcement without verifying, as a client follows a redirect.** The simplest
version, and the one that turns a typo in one environment variable into every device in a
fleet stranded at once.

**A command alone.** Honest, and it does not scale: forty laptops is not a workaround, it is an
outage.
