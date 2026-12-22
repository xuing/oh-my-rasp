-- Step 2 of rebuilding the event projection (docs/runbooks/backup-restore.md).
--
-- Run it after rebuild-event-projection.clickhouse.sql, against the control
-- plane database, with the API stopped. Every month that holds events becomes
-- unprojected, so the API's reconciler rebuilds each from the events
-- PostgreSQL holds once it starts; purged events stay out. It is safe to
-- repeat.
UPDATE event_months SET projected_generation = 0 WHERE projected_generation <> 0;
