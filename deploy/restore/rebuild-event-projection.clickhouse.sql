-- Step 1 of rebuilding the event projection (docs/runbooks/backup-restore.md).
--
-- security_events and performance_events are a projection of the PostgreSQL
-- table event_ingest_outbox, rebuilt from it a month at a time. After a
-- restore whose PostgreSQL and ClickHouse snapshots are from different
-- moments, ClickHouse can hold months PostgreSQL no longer has, or months as
-- they were before a purge. Emptying the tables loses nothing PostgreSQL does
-- not hold: step 2 makes the API rebuild every month. Run it against the
-- ClickHouse database the API uses, with the API stopped. It is safe to repeat.
TRUNCATE TABLE security_events;
TRUNCATE TABLE performance_events;
