# ADR-0033: Policy is enforced by nftables, WFP and a pf anchor, and a device with none of them is refused rather than placed

- **Status:** accepted
- **Date:** 2026-11-02

## Context

ADR-0007 decided that a network's policy is enforced inbound, at the destination, by the
agent, and named a mechanism per platform:

> Platform implementations: nftables on Linux, WFP on Windows, and the packet-filter path in
> the macOS network extension.

Two of those three are not what the product is (#212). meshp on macOS is a root daemon with no
app bundle: it opens a `utun` through `PF_SYSTEM`, holds its lock in a pf anchor (ADR-0026),
and runs under launchd (#195). There is no network extension anywhere in it, and a
`NEFilterPacketProvider` needs a signed app bundle, an Apple entitlement and a provisioning
profile — a different distribution shape for the whole agent, not a function nobody wrote. On
Windows the opposite is true: ADR-0030 built meshp's own WFP provider and sublayer, and what is
missing is compiling a `PacketFilter` into filters rather than anything to compile it into.

ADR-0007 also decided what happens to a device that cannot enforce:

> An agent that cannot enforce a filter reports `packet_filter: false` in its capabilities, and
> the control plane refuses to place it in a network whose policy requires port-level
> enforcement rather than silently degrading to host-level.

Nothing did (#211). `devices.capabilities` was written once at enrolment — as `{}`, because the
enrolment request had no field to carry it — and read by nothing. The `packet_filter` every
session hello carried was read by nothing either. An operator who put a macOS laptop in a
network with a policy got a device reporting `filter` unapplied forever, and learnt why from an
agent log they could not see.

### The fallback ADR-0007 describes does not exist

The sentence above assumes a coarser enforcement to degrade *to*: "host-level", meaning a device
is only sent the peers its policy lets it talk to, so WireGuard itself refuses the rest. ADR-0007
lists it among its alternatives as "the coarse fallback for agents that report no filter
capability". This record started from the position that it was real, and that a device with no
filter could therefore live in a network whose policy was host-level, refused only where the
policy needed ports.

It is not real. `ListPeersForMembership` scopes by network and nothing else, and says so:
ACL-aware scoping "arrives with the policy engine" (ADR-0008), and the policy engine arrived
without it. Every device is sent every other device in its network. So a device with no filter
admits every peer, on every protocol and port, whatever the policy says about it — not
host-level enforcement but none. The only thing standing between a peer and such a device is the
peer's own *outbound* rules, which ADR-0007 is explicit are never the boundary.

That changes the question. It is not "does this policy need ports at this device" but "does this
policy ask this device to refuse anything at all".

## Decision

### 1. The mechanisms are the ones the product has

| | Linux | Windows | macOS |
|---|---|---|---|
| Policy | an nftables table (as built) | a second sublayer under ADR-0030's WFP provider | a pf anchor under `com.apple`, beside ADR-0026's lock |

Not a network extension on macOS. That is ADR-0026's argument and it holds unchanged: becoming
a network extension is a decision about what meshp *is* on a Mac, with its own record to write,
and it should not arrive disguised as a packet filter. If it is ever taken, the anchor is
flushed and nothing else here changes.

Neither the Windows nor the macOS filter is built by this record. Each is a follow-up issue; the
table in [docs/platforms.md](../platforms.md) says `no` until one lands, and now says why.

### 2. Windows: a sublayer of its own, under the provider that exists

The policy lives under meshp's provider, in a **second sublayer** rather than among the lock's
filters, at the ALE authorisation layers — `ALE_AUTH_RECV_ACCEPT` for inbound, the
authoritative half, and `ALE_AUTH_CONNECT` for outbound — with every filter conditioned on the
WinTun interface. Per rule, a permit with the rule's remote prefixes, protocol and port ranges;
per layer, a block for the interface at the bottom of the sublayer.

A sublayer of its own because the two must compose without knowing about each other. The lock
permits the tunnel interface at a weight inside its sublayer; a policy block in the same sublayer
would have to be weighted against that permit, and every change to either would be a change to
both. Across sublayers WFP arbitrates the other way: every sublayer votes and a block in any of
them overrides a permit in another, which is "the lock lets tunnel traffic out, the policy
decides which" without either saying so. The lock's permits do not clear the action right, so
nothing in its sublayer can veto the policy's blocks.

The undo is ADR-0030's: everything under meshp's provider, found by key, removed by key. A
policy change deletes the sublayer's filters and adds the new ones in **one WFP transaction**,
so there is no moment with half a policy — the nftables property, in this platform's terms.

ALE is stateful, so replies to an admitted connection are admitted, as `ct state established`
admits them on Linux.

### 3. macOS: one anchor, loaded whole, and the undo at that size

The question #212 asks: pf is shared, global and reference-counted, the lock is a handful of
rules, and a policy is many, rewritten on every change. What is the undo at that size?

**The same as at any size, because the policy is never edited.** It lives in one anchor of its
own, loaded with `pfctl -a <anchor> -f -`, which pfctl commits as one transaction: the anchor
holds the old ruleset until the new one replaces it, and never half of either. Nothing is
patched rule by rule, so there is no partial state for an undo to chase — the flush-and-rebuild
nftables does, which is what made the Linux filter safe to rewrite on every change. Size moves
the cost of a load, not the shape of the undo.

**Prefixes go in tables owned by the anchor.** A rule naming two hundred devices is written as
one rule against an anchor-local table rather than as the two hundred rules pf expands a `{ }`
list into, so the ruleset grows with the policy rather than with the network. Tables are
flushed separately from rules, so the undo is exactly two commands against the anchor:
`-F rules` and `-F Tables`. Never `-F all`: pf's state table is the machine's, not the anchor's,
and flushing it would cut every connection on the Mac to remove meshp's rules.

**The reference count is honoured per holder.** The policy takes its own `pfctl -E` reference,
remembered in its own token file, separate from the lock's. Releasing the lock must not turn pf
off under a policy still in force, nor the reverse, and two references each given back by
whatever took it is the only arrangement where neither can.

**States are left alone on a change.** pf consults its state table before its rules, so a
connection the old policy admitted outlives a tighter one. That is already true on Linux, where
`ct state established` is accepted before any rule, so this is parity rather than a gap — and
the alternative, flushing states, is global and would take everybody else's connections with
meshp's.

**The anchor is reclaimed at start.** utun names are handed out at runtime, so a policy left by a
killed daemon names an interface that may later belong to another VPN. The daemon flushes the
policy anchor before it does anything else, as it already reclaims the lock (Invariant 20).

**It is evaluated before the lock, and that order is load-bearing.** The lock passes tunnel
traffic with `pass out quick on <utun> ... no state`. Evaluated first, it would end evaluation
before the policy's outbound rules ran, and — keeping no state — leave the replies to every
outbound mesh connection to meet the policy's inbound default deny. So the policy anchor is
`com.apple/300.meshp-filter`: after Apple's own `200.AirDrop` and `250.ApplicationFirewall`, so
the application firewall still decides first, and before `com.apple/meshp`.

That name only orders anything if pf walks a wildcard's children in name order. Apple numbering
its own children is strong evidence that it does, and it is what the BSD sources pf descends
from do — but that is inference, not observation, and ADR-0026's standard was observation. **It
is the first thing the implementation establishes on a real Mac**, and then checks at runtime
the way the anchor point is checked: `pfctl -a com.apple -s Anchors` lists the order. If it is
wrong the failure is closed — outbound mesh connections from a device holding the lock fail —
and never open, because the lock matches nothing inbound and the authoritative half is
unaffected.

### 4. What a device with no filter may hold

Only a policy that asks it to refuse nothing: one with a rule **from `"*"`, on every protocol and
every port, to that device**. That is the one policy such a device keeps, because a device that
admits everything is enforcing exactly that rule. Every other policy names a restriction at the
device that nothing on the device enforces.

`"*"` and nothing that happens to be equivalent today. A rule from `tag:admin` admits every
device in a network where every device is an admin, until the first one that is not joins — and
an answer that changes on somebody else's enrolment is the order this record exists to close. A
literal `0.0.0.0/0` would also admit every device; it is not accepted, so the refusal can tell
somebody exactly what to write rather than what is equivalent to it.

This is `acl.Document.AdmitsEveryDeviceTo`, and the compiler records its answer in the filter as
`PacketFilter.admits_every_device`. The agent needs it, because a device that cannot filter and
has been sent such a policy is not failing to apply anything — and without being told, it would
report `filter` unapplied forever, and the early return that report takes would skip its egress,
routes and names as well. It cannot work it out for itself: the filter names the devices that
existed when it was compiled, which is the tag problem again.

### 5. Refused at placement, refused at publishing, reported otherwise — by one rule

`store.UnenforcedIn` lists the devices in a network that have said they cannot filter and whose
policy limits what may reach them. Three callers, one rule:

- **Enrolment** refuses a device that would be in that list, with `409 packet_filter_required`
  naming the capability. Evaluated after the membership is written and inside the same
  transaction, so the question is asked about the device as it would be placed — tags,
  addresses and all — and a refusal leaves nothing behind: not the membership, not the token's
  use. Enrolment is the only way a device enters a network or changes what a policy selects it
  by: memberships are never reactivated and tags are set only from the token.
- **Publishing** refuses a policy that would put anything in it, with the same code, naming the
  devices. `meshp acl apply` and the page both quote the control plane, so neither needed a line.
- **The overview** reports whatever is in it as a fault on the device, with the same code
  (ADR-0023). This is what neither refusal can prevent: a device placed before this existed, one
  enrolled by an older agent that said nothing and later did, and one that could filter and has
  stopped — an agent downgraded, nftables removed.

Both refusals ask the question **after** bumping the network's state version, which takes the
network row's lock. A device enrolling while a policy is published therefore either committed
before the publisher got the lock, and is in the list the publisher reads, or is still waiting
for it, and reads the policy the publisher committed. Asked before the bump, each could commit
having seen the other's absence.

A device that has **never said** what it can do is not refused anywhere. Refusing it would
refuse every device enrolled by an agent older than this record, most of which filter perfectly
well; it says on its next session, and is reported then if it should be.

### 6. What a device says is kept, and kept current

The agent sends `AgentCapabilities` at enrolment — the same claims its hello sends, built by one
function so the two cannot disagree — and the control plane writes them to
`devices.capabilities` there and on **every session hello**. False is written as false: proto3
omits it, and a missing `packet_filter` is how "never said" reads, so the encoding emits every
field.

An agent from this release enrolling into an older control plane is refused by that control
plane for sending a field it does not know — by design, so a misspelling is never read as an
absence. The agent asks again without it, once, matching only that sentence. "Upgrade the
control plane first" is advice in `docs/self-hosting.md`, not a requirement, and this keeps it so.

### 7. There is no override

No flag publishes a policy over a device that cannot keep it, and no flag places such a device.
The operator narrows what the policy says about the device to the one thing it can keep — a rule
from `"*"` to it — or moves it out of the network.

An override would be the policy document saying one thing and the network doing another, and
saying so only in an audit row. The whole value of the policy being one reviewable document
(ADR-0007) is that reading it tells you what is enforced; a policy published with an override
would have to be read together with the list of devices it was overridden for, which is the
second document this design exists not to have. And the cost of having none is small: the
escape the error describes is one rule, written in the same document, visible in the same diff —
which is an override that cannot be forgotten about.

## The claims this rests on, and which are not established

- **pf orders a wildcard's children by name** (§3). Inferred, not observed. The implementation
  observes it first; if it is false the anchor is placed some other way before anything ships.
- **WFP arbitration lets a block in one sublayer override a soft permit in another** (§2).
  Documented behaviour, not yet exercised against ADR-0030's own filters, whose lifetime claim is
  itself still the first thing that implementation tests.
- **Whether WFP re-authorises existing connections when filters change.** If it does, a tightened
  policy cuts connections on Windows that it would leave alone on Linux and macOS. That is a
  divergence to document, not a failure, but it should be found out rather than discovered.

## Consequences

**A macOS or Windows device lives in a network with a policy only where the policy says, in a
rule, that every device may reach it.** Until the follow-ups land that is the whole of it. It is a
real configuration and a common one — a laptop that reaches servers and is reached by nothing in
particular — and the servers, which can filter, still enforce what reaches them. But it is a
narrower thing than ADR-0007 promised, and the policy has to say it out loud.

**Publishing can be refused during an incident.** An operator tightening a policy in a hurry, in
a network holding a laptop that cannot filter, is refused until they add the laptop's rule or
remove it. The old policy stays in force meanwhile, and it may be looser than the new one for
every other device. The error names the device and the rule; it is seconds of typing. It is still
a refusal at the worst moment, and it is the price of a document that never claims what the
network does not do.

**A device's claim is trusted.** A device that says it can filter and cannot is placed under a
policy it does not keep. The only device that lie exposes is the liar — every peer still enforces
what reaches it — which is why the claim is trusted when a tag, which grants access, never is.

**"Every device" means devices.** A filter compiled from `"*"` admits device addresses; a device
with no filter admits anything that arrives. They differ only for traffic from a subnet that is
routed *into* the mesh rather than out of it, which nothing in meshp sets up: gateways rewrite
what they forward, and the LAN behind one has no route to a mesh address. A site that builds such
a route has built a path this rule does not see.

**Host-level enforcement remains the alternative to build.** If peer scoping (ADR-0008) arrives,
a device with no filter can keep more than this — not everything, because a peer it may reach
can also reach it on every port, but a policy whose restrictions are symmetric and per device.
The rule in §4 then widens; nothing about where it is evaluated changes.

**Enrolling a device that cannot filter reads the policy.** One query and one compile per such
enrolment, and none for any other.

**ADR-0007 is amended** for its platform list and its fallback sentence, and says so at its top.

## Alternatives considered

**A network extension on macOS (`NEFilterPacketProvider`).** The platform's own answer, and it
would not depend on pf's anchor arrangement at all. Rejected for ADR-0026's reason: it is an app
bundle, an entitlement and a provisioning profile — a change to what meshp is on a Mac, which
deserves its own decision rather than arriving inside this one. It is the option to take if that
decision is ever taken for some other reason, and this one reverses cleanly when it is.

**Windows Firewall rules.** ADR-0030 covers why its precedence inverts the shape every other
platform uses and why its undo is somebody else's setting. Nothing about the policy changes that.

**Refuse only where the policy needs ports** (the starting position, and ADR-0007's sentence).
Rejected on what the code does: with no peer scoping there is no host-level enforcement to fall
back to, so a host-level policy at a device with no filter is enforced no more than a port-level
one.

**Refuse any device with no filter from any network with a policy.** Simpler, and wrong in one
useful case: a policy that admits every device to the laptop is one the laptop keeps, and
refusing it would make policies and macOS incompatible for no property gained.

**Report and never refuse** (#211's third option). Visible, and it leaves the operator to find a
fault after the fact that the control plane knew about before. Kept as the third leg, for what
cannot be refused; rejected as the only one.

**Narrow peer distribution now, so host-level enforcement exists.** The right long-term answer
and the one that would let §4 widen. Rejected for this record because it is ADR-0008's lazy
scoping, a change to what every delta carries, and it would turn a capability check into a
protocol change.
