-- Step 2 of rebuilding the event projection (docs/runbooks/backup-restore.md).
--
-- Run it after rebuild-event-projection.clickhouse.sql, against the control
-- plane database, with the API stopped and in one transaction
-- (psql --single-transaction). Every event that has not been purged becomes
-- unprojected with no claim on it, so the outbox worker projects it again
-- once the API starts; purged events stay out, which is how a purge that
-- reached the old ClickHouse stays purged. Retractions still owed keep their
-- place and only lose the claim of a replica that no longer exists. Failed
-- attempts were counted against the old ClickHouse, so they start again at
-- zero and nothing stays quarantined or delayed. It is safe to repeat.
UPDATE event_ingest_outbox
SET projected_at = NULL,
	claimed_by = NULL,
	lease_until = NULL,
	projection_attempts = 0
WHERE purged_at IS NULL;

UPDATE event_retractions
SET claimed_by = NULL,
	lease_until = NULL,
	attempts = 0,
	due_at = LEAST(due_at, now())
WHERE claimed_by IS NOT NULL OR lease_until IS NOT NULL OR attempts <> 0;
