package control

import (
	"context"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
)

type OperatorStore interface {
	Login(ctx context.Context, email string, password string) (Session, User, error)
	Logout(ctx context.Context, token string) error
	UserForToken(ctx context.Context, token string) (User, error)
	ListUsers(ctx context.Context, query UserQuery) ([]User, error)
	CreateUser(ctx context.Context, actor Actor, input NewUser) (User, error)
	UpdateUser(ctx context.Context, actor Actor, userID string, patch UserPatch) (User, error)
	DeleteUser(ctx context.Context, actor Actor, userID string) error
	ResetUserPassword(ctx context.Context, actor Actor, userID string, password string) error
	ChangeOwnPassword(ctx context.Context, actor Actor, currentPassword string, newPassword string) error
	HasRestrictedOperators(context.Context) (bool, error)
}

// SessionTTL is how long a session lives from the moment its user's sign-in
// is recorded.
const SessionTTL = 12 * time.Hour

// DummyPasswordHash is compared when no enabled user has the email, so an
// unknown email costs the same bcrypt work as a wrong password and the
// response time does not reveal which emails exist.
const DummyPasswordHash = "$2b$10$/CHaTReo9tJyit919fhz5Octbyggnip1NsNnsJ4DaP.HrFtCb52xq"

// LoginEmail is the email a sign-in looks up, trimmed; ok is false when it
// cannot name an account. Control characters (NUL included) and invalid UTF-8
// never can, and Postgres refuses them as text, so a sign-in answers them like
// an unknown email without looking them up.
func LoginEmail(raw string) (email string, ok bool) {
	email = strings.TrimSpace(raw)
	if !utf8.ValidString(email) || strings.ContainsFunc(email, unicode.IsControl) {
		return "", false
	}
	return email, true
}

func (s *MemoryStore) Login(_ context.Context, email string, password string) (Session, User, error) {
	var verified User
	found := false
	if email, ok := LoginEmail(email); ok {
		s.mu.RLock()
		for _, user := range s.users {
			if strings.EqualFold(user.Email, email) && user.DisabledAt == nil {
				verified, found = user, true
				break
			}
		}
		s.mu.RUnlock()
	}
	hash := DummyPasswordHash
	if found {
		hash = verified.PasswordHash
	}
	if !verifyMemoryPassword(hash, password) || !found {
		return Session{}, User{}, ErrInvalidCredentials
	}
	return s.issueSession(verified)
}

// issueSession mints a session for a user whose password was checked against
// verified.PasswordHash outside the lock. A password change or disable that
// landed since then wins. The recorded sign-in time never moves backwards,
// matching the database store, and the session expires a TTL after it.
func (s *MemoryStore) issueSession(verified User) (Session, User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.users[verified.ID]
	if !ok || current.PasswordHash != verified.PasswordHash || current.DisabledAt != nil {
		return Session{}, User{}, ErrInvalidCredentials
	}
	signedInAt := s.now()
	if last := current.LastLoginAt; last != nil && last.After(signedInAt) {
		signedInAt = *last
	}
	session := Session{
		Token:     newID("ses"),
		UserID:    current.ID,
		ExpiresAt: signedInAt.Add(SessionTTL),
	}
	s.sessions[session.Token] = session
	current.LastLoginAt = &signedInAt
	s.users[current.ID] = current
	s.audit(current.ID, "auth.login", "session", map[string]any{"email": current.Email})
	return session, publicUser(current), nil
}

func (s *MemoryStore) Logout(_ context.Context, token string) error {
	token = strings.TrimSpace(token)
	if token == "" {
		return ErrUnauthorized
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	session, ok := s.sessions[token]
	if ok {
		delete(s.sessions, token)
		s.audit(session.UserID, "auth.logout", "session", nil)
	}
	return nil
}

func (s *MemoryStore) UserForToken(_ context.Context, token string) (User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	session, ok := s.sessions[token]
	if !ok || !s.now().Before(session.ExpiresAt) {
		return User{}, ErrUnauthorized
	}
	user, ok := s.users[session.UserID]
	if !ok || user.DisabledAt != nil {
		return User{}, ErrUnauthorized
	}
	return publicUser(user), nil
}

// publicUser is what the store hands out: no hash, and nothing a caller can
// mutate to change the stored account.
func publicUser(user User) User {
	user.PasswordHash = ""
	user.AllowedApplicationIDs = slices.Clone(user.AllowedApplicationIDs)
	user.Roles = slices.Clone(user.Roles)
	user.DisabledAt = cloneTime(user.DisabledAt)
	user.LastLoginAt = cloneTime(user.LastLoginAt)
	return user
}

func cloneTime(at *time.Time) *time.Time {
	if at == nil {
		return nil
	}
	copied := *at
	return &copied
}

func mustHashMemoryPassword(password string) string {
	hash, err := hashMemoryPassword(password)
	if err != nil {
		panic(err)
	}
	return hash
}

func hashMemoryPassword(password string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(hash), nil
}

func verifyMemoryPassword(passwordHash string, password string) bool {
	return bcrypt.CompareHashAndPassword([]byte(passwordHash), []byte(password)) == nil
}

func RoleStrings(roles []Role) []string {
	out := make([]string, 0, len(roles))
	for _, role := range roles {
		out = append(out, string(role))
	}
	return out
}

func (s *MemoryStore) HasRestrictedOperators(context.Context) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, u := range s.users {
		if u.AllowedApplicationIDs != nil {
			return true, nil
		}
	}
	return false, nil
}
