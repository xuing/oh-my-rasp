ALTER TABLE security_events
	ADD COLUMN IF NOT EXISTS algorithm_canonical String DEFAULT algorithm;
