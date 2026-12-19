package control

// StoredAlertDeliveries counts the deliveries the store holds for the
// application, including those no read shows, for tests of what an operation
// stored rather than of what callers see.
func (s *MemoryStore) StoredAlertDeliveries(applicationID string) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	stored := 0
	for _, delivery := range s.alertDeliveries {
		if delivery.ApplicationID == applicationID {
			stored++
		}
	}
	return stored
}

// StoreEarlierAlertRule stores a rule as an earlier version did: its
// condition unchecked and read as legacy text.
func (s *MemoryStore) StoreEarlierAlertRule(rule AlertRule) AlertRule {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	rule.ID, rule.Activation, rule.LegacyCondition, rule.CreatedAt, rule.UpdatedAt = newID("alr"), 1, true, now, now
	s.alertRules[rule.ID] = rule
	return rule
}
