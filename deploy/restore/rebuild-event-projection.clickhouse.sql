-- Step 1 of rebuilding the event projection (docs/runbooks/backup-restore.md).
--
-- security_events, hook_events, performance_events and crash_events are a
-- projection of the PostgreSQL table event_ingest_outbox, keyed by each row's
-- generation. After a restore whose PostgreSQL and ClickHouse snapshots are
-- from different moments, or onto an empty ClickHouse, the projection can hold
-- generations PostgreSQL will allocate again, or lack events PostgreSQL has
-- already marked projected. Emptying the four tables loses nothing that
-- PostgreSQL does not hold: step 2 makes the API project every event again.
-- Run it against the ClickHouse database the API uses, with the API stopped.
-- It is safe to repeat.
TRUNCATE TABLE security_events;
TRUNCATE TABLE hook_events;
TRUNCATE TABLE performance_events;
TRUNCATE TABLE crash_events;
