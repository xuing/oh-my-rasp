-- A recorded actor is the id, the email and the name the account had when it
-- acted. The audit log and the system settings kept all three; these four
-- kept only the id and the email, so the recycle bin, the settings panel and
-- the policy history lost the name the audit log shows for the same change.
-- Rows written before this keep no name.
ALTER TABLE event_ingest_outbox ADD COLUMN deleted_by_name TEXT;
ALTER TABLE protection_settings ADD COLUMN updated_by_name TEXT;
ALTER TABLE policy_versions ADD COLUMN created_by_name TEXT;
ALTER TABLE policy_assignments ADD COLUMN created_by_name TEXT;
