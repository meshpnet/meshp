-- +goose Up

-- What a relay last said about itself, so an operator can tell whether it is up and when a
-- drained one has emptied (#128, ADR-0036).
--
-- `last_seen_at` has been in the table since the first migration with nothing writing it.
-- It now means the last time a control-plane replica asked this relay how it was and was
-- answered, and `sessions` is the count that answer carried — written together, by the
-- same statement, so a count is never paired with a time it was not true at.
--
-- In PostgreSQL rather than in each replica's memory, because replicas must agree: the
-- relay one replica can reach is up for the operator asking another. ADR-0012 keeps liveness
-- out of these tables for its write rate, and that argument is about devices — one row per
-- relay, updated every few seconds by each replica, is a handful of writes nobody will see,
-- and neither column is indexed, so each can be a HOT update that touches no index.
--
-- NULL means unknown: a relay that has never answered, either because it predates the
-- question or because no replica has been able to reach it. Never zero, which would read as
-- "empty" — the one answer a drain is waiting for, and the one this must not give by
-- default.
ALTER TABLE relays ADD COLUMN sessions integer CHECK (sessions >= 0);

-- +goose Down

ALTER TABLE relays DROP COLUMN IF EXISTS sessions;
