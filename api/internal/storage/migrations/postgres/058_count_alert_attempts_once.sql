-- 036 added attempt_count beside attempts, and every read since took the larger.
UPDATE alert_deliveries SET attempts = attempt_count WHERE attempt_count > attempts;
ALTER TABLE alert_deliveries DROP COLUMN attempt_count;
