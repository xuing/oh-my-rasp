package control

// EmptyPolicyVersion makes a stored version hold no rules, a state no write
// can reach, so tests can see what reads do with it.
func (s *MemoryStore) EmptyPolicyVersion(policyID string, number int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.policy(policyID).versions[number-1].Rules, s.policy(policyID).versions[number-1].RuleCount = nil, 0
}
