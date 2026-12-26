# ADR-0037: Whether a device is connected is a lease its replica renews

- **Status:** accepted
- **Date:** 2026-12-26
- **Amends:** [ADR-0012](0012-presence-and-bus-interface.md), for one fact `Presence` holds:
  whether a session exists

## Context

`membership_state.connected_since` was set when a session opened and cleared when it ended, and
only the session's own teardown cleared it. Three things skip that teardown:

- a control plane that crashes, is killed, or runs out of memory;
- one that restarts, because `Shutdown` does not wait for hijacked connections and every control
  session is one;
- a teardown whose write fails.

Each left the device reading as connected until it next connected (#251). A device that is
running reconnects in seconds and corrects its own row, so what was left wrong was exactly the
devices that could not: asleep, switched off, or unreachable. Those are the ones somebody opens
the overview to find. With more than one replica, one crashing left its share of devices wrong
on every other, which is the monitoring view that lies about when it last heard anything that
ADR-0022 §4 set out not to build.

## Decision

The row also says until when. `connected_until` is how long the replica holding a session
vouches for it: `LivenessBound`, 45 seconds, from the last answer to a liveness probe that it
recorded. A device reads as connected only while that is in the future.

- **Only an answered probe renews it.** Not a heartbeat or anything else the agent sends when it
  chooses, because that is the clock #247 took away from the agent.
- **It is written on every second answer,** about every thirty seconds per connected device.
- **It is reckoned on the database's clock,** in the statement that writes it and the one that
  reads it, so no two replicas' clocks ever have to agree.
- **Teardown still clears the row.** That is the prompt path. The lease is what happens when it
  does not run.

## Consequences

**A replica may stop in any way at all** and nothing it held reads as connected for longer than
the bound. Nobody has to notice that it stopped, and no replica has to know which sessions were
another's.

**This is a periodic write to PostgreSQL, which ADR-0012 set out to avoid.** Its argument was
about heartbeats and health checks at hundreds of writes a second. This is about seventeen a
second for five hundred connected devices, to one narrow row each, of a column in no index, on a
table given room for in-page updates. It is affordable, and it is a real cost that grows with
connected devices. What a device *reports* stays in memory; anything that proposes to write that
here should not cite this as precedent.

**A slow answer can briefly read as disconnected on other replicas.** Writing every second answer
leaves fifteen seconds of margin at the defaults. An agent slower than that to answer, but inside
the thirty seconds it is allowed, lapses elsewhere until its next answer is written. The replica
holding it is unaffected.

**A rolling upgrade under-reports.** A replica from before this writes no lease, so its devices
read as disconnected on upgraded replicas until they reconnect to one. That direction is chosen:
the other one is the bug.

## Alternatives considered

**Clear the rows at startup.** Enough for one replica, which can say that every session on record
is gone. With several, a replica starting up cannot tell a dead one's sessions from a living
one's without knowing who owns each and whether they are alive, which is a lease on the replica
instead of the session. It also does nothing until something starts, and a control plane that
stays down is when the wrong answer lasts longest.

**A lease per replica, joined to its sessions.** One write per replica per interval rather than one
per device, and the better shape at tens of thousands of devices. Rejected for now because it says
only that the replica is alive. A teardown whose write failed on a healthy replica would still
read as connected for ever, and that is one of the three cases above. Worth returning to if the
write rate becomes a constraint rather than a paragraph.

**Presence in Redis with expiring keys.** What ADR-0012 pictured, and the same idea as this with an
extra component to run. ADR-0025's reasons for not requiring one apply here too.
