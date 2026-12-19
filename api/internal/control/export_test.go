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
