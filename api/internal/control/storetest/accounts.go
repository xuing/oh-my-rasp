package storetest

import (
	"sync"

	"golang.org/x/crypto/bcrypt"
)

// PasswordChecks is a control.PasswordCheck that records the hash each
// comparison is against, and compares with bcrypt.
type PasswordChecks struct {
	mu     sync.Mutex
	hashes []string
}

func (c *PasswordChecks) Check(hash string, password string) bool {
	c.mu.Lock()
	c.hashes = append(c.hashes, hash)
	c.mu.Unlock()
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

// Take returns the hashes compared since the last Take.
func (c *PasswordChecks) Take() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	hashes := c.hashes
	c.hashes = nil
	return hashes
}
