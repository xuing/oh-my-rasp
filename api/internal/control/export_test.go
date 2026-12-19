package control

// DeleteUserForTest removes a user without touching anything that names them,
// as deleting the account row would.
func (s *MemoryStore) DeleteUserForTest(userID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.users, userID)
}
