package control

import (
	"context"
	"fmt"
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

// MaxAccountEmailLength is the most characters an account email has: the
// longest address SMTP carries (RFC 5321's 256-octet path less its angle
// brackets), and the maxLength of UserCreate.email.
const MaxAccountEmailLength = 254

// AccountKey is the identity of the account an email names, the one every
// reader of an email shares: creation stores it, sign-in looks it up and the
// sign-in throttle counts failures against it, each by exact equality. It is
// the email lowercased; ok is false when no account can have the email: it
// holds a control character or U+FFFD (AccountEmail), has no @, or is longer
// than MaxAccountEmailLength characters.
func AccountKey(email string) (key string, ok bool) {
	if !AccountEmail(email) || !strings.Contains(email, "@") || utf8.RuneCountInString(email) > MaxAccountEmailLength {
		return "", false
	}
	return strings.ToLower(email), true
}

// LoginEmail is the account key a sign-in names (AccountKey); ok is false
// when it names no account, and the sign-in then compares the dummy hash
// without a lookup. Surrounding Unicode whitespace (spaces, tabs, line
// breaks) is trimmed first, as before: a pasted trailing newline still signs
// in. U+FFFD is also what invalid UTF-8 reads as, so lossy input never
// matches an account by accident.
func LoginEmail(raw string) (key string, ok bool) {
	return AccountKey(strings.TrimSpace(raw))
}

// AccountEmail reports whether an email can belong to an account: it holds no
// control character (NUL included) and no U+FFFD. Ranging over invalid UTF-8
// yields U+FFFD, so such bytes are refused too, and Postgres never sees them.
func AccountEmail(email string) bool {
	return !strings.ContainsFunc(email, func(r rune) bool { return unicode.IsControl(r) || r == utf8.RuneError })
}

// PasswordCheck reports whether password matches a bcrypt hash. A store
// takes one so a test can see which hashes a sign-in compares; nil is bcrypt.
type PasswordCheck func(hash string, password string) bool

// SignIn is the sign-in check of every store. It looks the account up only
// when the email names one (LoginEmail), and compares exactly one password
// either way, the account's hash or DummyPasswordHash, so neither the answer
// nor the work it takes tells which emails exist. lookup finds the enabled
// account whose AccountKey is key; found is false when none has it.
func SignIn(email string, password string, check PasswordCheck, lookup func(key string) (account User, found bool, err error)) (User, error) {
	var account User
	found := false
	if key, ok := LoginEmail(email); ok {
		var err error
		if account, found, err = lookup(key); err != nil {
			return User{}, err
		}
	}
	hash := DummyPasswordHash
	if found {
		hash = account.PasswordHash
	}
	if check == nil {
		check = bcryptPasswordCheck
	}
	// bcrypt reads 72 bytes at most, so a longer password would match an
	// account whose password it only begins with. It is compared all the
	// same, so its length costs no less time than a wrong password.
	if !check(hash, password) || !found || len(password) > MaxPasswordBytes {
		return User{}, ErrInvalidCredentials
	}
	return account, nil
}

func bcryptPasswordCheck(hash string, password string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

func (s *MemoryStore) WithPasswordCheck(check PasswordCheck) *MemoryStore {
	s.checkPassword = check
	return s
}

func (s *MemoryStore) Login(_ context.Context, email string, password string) (Session, User, error) {
	verified, err := SignIn(email, password, s.checkPassword, func(key string) (User, bool, error) {
		s.mu.RLock()
		defer s.mu.RUnlock()
		for _, user := range s.users {
			if user.Email == key && user.DisabledAt == nil {
				return user, true, nil
			}
		}
		return User{}, false, nil
	})
	if err != nil {
		return Session{}, User{}, err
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

// NormalizeAccountEmail is the email an account is stored with, the
// bootstrap administrator's included: its AccountKey once trimmed, so every
// account signs in with its email as given. It is checked as given first, so
// trimming cannot hide a control character, a trailing line break included,
// or U+FFFD (AccountEmail).
func NormalizeAccountEmail(raw string) (string, error) {
	email, fields := normalizeAccountEmail(raw)
	if len(fields) > 0 {
		return "", ValidationError{Fields: fields}
	}
	return email, nil
}

func normalizeAccountEmail(raw string) (string, []FieldError) {
	refuse := func(code string, message string) (string, []FieldError) {
		return "", []FieldError{{Path: "/email", Code: code, Message: message}}
	}
	email := strings.TrimSpace(raw)
	switch {
	case !AccountEmail(raw):
		return refuse(FieldInvalidFormat, "must not contain control characters or U+FFFD")
	case email == "":
		return refuse(FieldRequired, "is required")
	case utf8.RuneCountInString(email) > MaxAccountEmailLength:
		return refuse(FieldTooLong, fmt.Sprintf("must be at most %d characters", MaxAccountEmailLength))
	}
	key, ok := AccountKey(email)
	if !ok {
		return refuse(FieldInvalidFormat, "must be an email address")
	}
	return key, nil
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
