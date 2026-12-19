package control

// EmptyPolicyVersion makes a stored version hold no rules, and
// DeletePolicyVersion removes the newest, states no write can reach, so
// tests can see what reads do with them.
func (s *MemoryStore) EmptyPolicyVersion(policyID string, number int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.policy(policyID).versions[number-1].Rules, s.policy(policyID).versions[number-1].RuleCount = nil, 0
}

func (s *MemoryStore) DeletePolicyVersion(policyID string, number int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	policy := s.policy(policyID)
	if number != len(policy.versions) {
		panic("only the newest version can be removed")
	}
	policy.versions = policy.versions[:number-1]
}

// ChangeUserEmail changes an account's email as no store operation does, for
// tests of what history keeps of the account.
func (s *MemoryStore) ChangeUserEmail(userID string, email string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	user := s.users[userID]
	user.Email = email
	s.users[userID] = user
}

// MoveAgent stores an agent under an environment as only a database can,
// without the registration's check that it belongs to the agent's application.
func (s *MemoryStore) MoveAgent(agentID string, environmentID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	agent := s.agents[agentID]
	agent.EnvironmentID = environmentID
	s.agents[agentID] = agent
}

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
