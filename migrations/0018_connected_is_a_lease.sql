-- +goose Up

-- Whether a device is connected is a lease, not a flag (ADR-0037, #251).
--
-- connected_since was set when a session opened and cleared when it ended, and only the
-- session's own teardown cleared it. Three things skip that teardown: a control plane that
-- crashes, one that restarts (Shutdown does not wait for hijacked connections, which every
-- control session is), and a teardown whose write fails. Each left a device reading as
-- connected until it next connected — which, for a laptop asleep in a bag or a machine that
-- was switched off, could be never.
--
-- connected_until is how long the replica holding the session vouches for it: until the
-- moment it would give up on the agent itself, counted from the last answer it recorded.
-- The holder renews it as the agent answers liveness probes; a holder that stops for any
-- reason stops renewing, and the row lapses on its own. Nobody has to notice the holder is
-- gone, which is the part no startup sweep can do once there is more than one replica.
--
-- NULL reads as not connected. That is what a row from before this migration holds, so the
-- stale rows #251 is about stop reading as connected the moment this is applied, and it is
-- what a row written by an older replica during a rolling upgrade holds: that replica's
-- devices read as disconnected elsewhere until they reconnect to a newer one. Erring that way
-- is deliberate; the other way is the bug.
ALTER TABLE membership_state
    ADD COLUMN connected_until timestamptz;

-- The lease is renewed about every thirty seconds per connected device, which is the first
-- periodic write this table has had. The column is in no index, so the update can be HOT and
-- leave every index alone, if the page it lives on has room for the new version; this leaves
-- that room. It applies to pages written from now on, which on a table this narrow is soon.
ALTER TABLE membership_state
    SET (fillfactor = 80);

-- +goose Down

ALTER TABLE membership_state
    RESET (fillfactor);

ALTER TABLE membership_state
    DROP COLUMN connected_until;
