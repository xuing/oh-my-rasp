package control

// EmptyPolicyVersion makes a stored version hold no rules, a state no write
// can reach, so tests can see what reads do with it.
func (s *MemoryStore) EmptyPolicyVersion(policyID string, number int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.policy(policyID).versions[number-1].Rules, s.policy(policyID).versions[number-1].RuleCount = nil, 0
}

// ChangeUserEmail and RemoveUser change an account the way the users area
// does, for tests of what history keeps of it.
func (s *MemoryStore) ChangeUserEmail(userID string, email string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	user := s.users[userID]
	user.Email = email
	s.users[userID] = user
}

func (s *MemoryStore) RemoveUser(userID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.users, userID)
}
