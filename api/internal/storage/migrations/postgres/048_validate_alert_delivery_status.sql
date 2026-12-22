-- Validates the checks the previous migration added NOT VALID. Validating
-- scans the table under a lock that lets reads and writes continue, and the
-- scan runs in its own transaction, apart from the previous migration's lock.
ALTER TABLE alert_deliveries VALIDATE CONSTRAINT alert_deliveries_status_check;
ALTER TABLE alert_deliveries VALIDATE CONSTRAINT alert_deliveries_ownership_check;
