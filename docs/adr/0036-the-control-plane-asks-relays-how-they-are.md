# ADR-0036: The control plane asks relays how they are; relays do not check in

- **Status:** accepted
- **Date:** 2026-11-02

## Context

#162 made a relay drainable without a restart: an operator marks it `draining`, agents
stop being told about it, and the sessions already on it are left to empty. What it could
not say is when they had. `last_seen_at` has been in the `relays` table since the first
migration with nothing writing it, so the listing answered "is relay1 up" and "has relay1
emptied" with `null`, and an operator judged both by reading a relay's local `/stats` on a
loopback port. That is the half of #128 the issue called the honest one.

The product requirement behind it is that the relay and the control plane both run as
more than one instance. Retiring one relay out of several is the operation that requirement
exists for, and a drain nobody can see finish is one nobody can trust.

Three constraints shape the answer.

**Only a relay knows how many sessions it holds.** Agents know which relay they are
attached to, but the set that matters for a drain is everyone the relay would still forward
for — and that includes agents with no control session at all, because a relay attachment
outlives the control channel by design (Invariant 15, ADR-0016), and agents too old to
report anything. A count assembled from agents' reports is a lower bound, and "empty" is
precisely the claim a lower bound cannot support.

**Trust runs one way.** The control plane signs a capability and the relay verifies it
(ADR-0016, ADR-0017). A relay holds the deployment's public key and nothing else: no
identity the control plane trusts, no address for the control plane, no credential to
present to it. `public_key` in the table anticipates relays with identities and nothing
issues one.

**The deployment that exists has one relay and wants no new configuration.** An upgrade
must work with `MESHP_RELAYS` and the signing key it already has, and a relay and a control
plane at different versions — which is what every upgrade is, for a while — must degrade to
"not known" rather than to "down".

## Decision

### 1. The control plane asks

Every control-plane replica sends each relay a status request every 15 seconds, on the
relay's own UDP endpoints, and the relay answers with how many sessions it holds. Two new
frame types in `relayproto`, `status` (8) and `status-reply` (9).

The request is authenticated the way a hello is: it carries a relaytoken the control plane
signs and the relay verifies with the key it already holds. The token names the nil UUID as
its network — `relayproto.DeploymentNetwork`, which no network can have — and the relay
treats that as "the deployment itself":

- it answers a status request only for a deployment token, so an agent, which holds a
  valid token for its own network, cannot ask a relay what it is carrying for every other
  customer;
- it refuses a hello carrying one, so the question cannot be replayed to join anything.

The reply echoes a 16-byte nonce from the request and is read on a connected socket. It is
not signed, because a relay has nothing to sign with; the nonce is what stops a sender off
the path answering for the relay. The reply is never larger than the request, which is the
rule every frame from a relay already keeps.

Asking creates no session on the relay. A question about how many sessions a relay holds
that added one could never be answered with zero.

### 2. A session is what the relay would still forward for

The count is every session heard from within the relay's idle window — the same test the
forwarding path applies, through one function, so the number a drain waits on cannot
disagree with what the relay would actually do for a sender. It is deliberately not "who is
sending right now": a relay that said "nobody is talking" while it held sessions it would
forward for would be reporting itself empty while it is not.

The consequence is that a drained relay reads as drained about `MESHP_RELAY_IDLE` (five
minutes by default) after the last device left it, not the moment it left. That delay is the
relay telling the truth about its own state, and the place to shorten it is that setting.

### 3. What a relay said is written to PostgreSQL

`last_seen_at` and a new `sessions` column, written together by one statement, with the
time the answer arrived. Only a newer observation replaces an older one, so replicas asking
the same relay agree by construction: an answer that lands late cannot put back a count that
has since changed. A record more than a minute ahead of the answer in hand is the exception
and is replaced: it came from a replica with a wrong clock, and keeping it would leave the
relay `unknown` until that time came round.

Nothing is written when a relay does not answer. Silence is the absence of a newer answer, so
a replica that cannot reach a relay never overrules one that can, and "up" means some replica
heard from it.

PostgreSQL rather than `Presence`, which is where ADR-0012 puts liveness. That decision is
about write rate — device heartbeats, hundreds a second at modest scale, on the rows that
hold desired state — and this is one row per relay, updated every few seconds by each
replica: a handful of writes a minute, on columns no index covers, so each can be a HOT
update that touches no index. What does apply from ADR-0012 is that replicas must agree, and
`Presence` has no shared implementation. Nothing correct depends on these columns surviving a
restart, and they do.

### 4. The verdicts are the server's

`relayhealth.Judge` decides what a record means, against the reader's clock, in the one place
the threshold lives — the constraint ADR-0023 puts on the overview, because the commercial
layer builds on this API rather than on a page. `GET /api/v1/relays` carries, for each relay:

| | |
| --- | --- |
| `health` | `up` (answered within 45 seconds), `silent` (answered before, not since), `unknown` (never answered, or a timestamp from a clock too far ahead to judge) |
| `last_seen_at` | when it last answered |
| `sessions` | the count, **only while up** — a silent relay's last count is not a current one |
| `drained` | `true` only for a relay not handed out, up, with a current answer of zero; `false` for one still handed out or still holding sessions; `null` when nobody can know |
| `faults` | `relay_silent` for a relay agents are still being told to use that has stopped answering |

with `as_of` and `fault_count` beside them, as on the overview.

Never `down`. The control plane can tell that a relay has stopped answering it and not why:
stopped, unreachable from the control plane, or replaced by a version that does not answer.
`silent` says what it knows, and the fault says how long.

`unknown` is not a fault. It is what an upgrade looks like when the control plane arrives
before the relay, and an upgrade must not read as an outage.

## Consequences

**No new configuration, on either side.** The control plane already knows every relay's
endpoints from `MESHP_RELAYS` and already holds the signing key; every relay already holds
the public half. The single-relay deployment upgrades and its relay reads `up`.

**Old and new mix honestly.** An old relay drops type 8 as undecodable — it counts it in
`dropped_undecodable` and answers nothing — so a new control plane reads it as `unknown`,
never `down` and never `drained`, until it is upgraded. An old control plane sends nothing
new, so a new relay behaves exactly as before. No agent changes at all: agents never send or
receive either frame.

**The control plane now sends UDP.** To the relays' public endpoints, from wherever it runs.
A control plane that cannot reach them — egress filtered, or `MESHP_RELAYS` naming addresses
only agents can resolve — sees every relay as `unknown`, and an operator has to know that
`unknown` can mean this. Where it once could and now cannot, relays go `silent` and the
active ones raise a fault, which is the loud direction to be wrong in.

**The vantage point is the control plane's, not the agents'.** A relay the control plane can
reach and agents cannot reads as up. Liveness here means "the process is running, accepting
this deployment's credentials, and reachable from the control plane", which is what an
operator retiring one needs and is not a promise about every network a device might be on.

**A misconfigured relay is caught by something that is not an agent.** A relay holding the
wrong public key refuses the control plane's question as it would refuse every agent, and the
control plane logs that by name — the failure ADR-0017 warns "looks like every device losing
relaying at once" is now visible before a device tries.

**A relay is one process.** The count is one relay's; a name in `MESHP_RELAYS` that resolved
to several relay processes would be counted as whichever one answered. That arrangement does
not work for relaying either — sessions live in one process's memory — so this assumes nothing
new, and it is written down because it would become wrong quietly if that changed.

**The answer is only as trustworthy as the path.** Somebody on the path between the control
plane and a relay can answer for it, with any count, because the reply is not signed. Signing
it needs relays to have identities a deployment trusts, which is what `public_key` and
ADR-0017 anticipate; the status reply's layout leaves room for a field and a reader ignores
what it does not know, so that can be added without a flag day.

**`region` and `public_key` stay unread.** Neither was needed, and neither is in the API.

## Alternatives considered

**Relays check in.** The obvious shape, and what `last_seen_at` was named for. Rejected
because it needs, on every relay, an address for the control plane, an identity, and a
credential the control plane will accept — three new settings for a deployment that has one
relay and asked for none, and a second trust relationship running the other way from the
first, with its own rotation story. It also gives every relay a way to write to the control
plane's database, which nothing else about a relay needs. If relays gain identities for
another reason, this becomes cheaper, and the probe's direction would still be the one that
needs no configuration.

**Learn it from agents.** Agents are authenticated already and know which relay they use, so
the control plane could count attachments. Rejected because it cannot produce the one answer
a drain needs: an agent with no control session is still relaying (Invariant 15), an old agent
reports nothing, and a lower bound of zero is not zero. It would also say nothing about a
standby relay nobody is attached to — agents attach to the preferred relay only — and it
would put a write per device per heartbeat where ADR-0012 says it must not go.

**Read the relay's `/stats` over HTTP.** It already has the count. Rejected because the admin
listener is unauthenticated and on loopback by default, and making it reachable means a new
address in configuration and an authentication scheme for it — the check-in's costs, for a
port the documentation tells operators to keep private.

**Keep it in each replica's memory.** No schema change, no writes. Rejected because two
replicas would then disagree about whether a relay is up depending on which one an operator's
request reached, which is the failure #145 removed from device presence.
