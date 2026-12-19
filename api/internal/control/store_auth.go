package control

import (
	"context"
	"fmt"
	"slices"
	"sort"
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
	ListUsers(ctx context.Context, queries ...UserQuery) ([]User, error)
	CreateUser(ctx context.Context, actorID string, input User, password string) (User, error)
	UpdateUser(ctx context.Context, actorID string, userID string, input User) (User, error)
	HasRestrictedOperators(context.Context) (bool, error)
}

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
	if !check(hash, password) || !found {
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
// landed since then wins.
func (s *MemoryStore) issueSession(verified User) (Session, User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.users[verified.ID]
	if !ok || current.PasswordHash != verified.PasswordHash || current.DisabledAt != nil {
		return Session{}, User{}, ErrInvalidCredentials
	}
	session := Session{
		Token:     newID("ses"),
		UserID:    current.ID,
		ExpiresAt: s.now().Add(12 * time.Hour),
	}
	s.sessions[session.Token] = session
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
	if !ok || s.now().After(session.ExpiresAt) {
		return User{}, ErrUnauthorized
	}
	user, ok := s.users[session.UserID]
	if !ok || user.DisabledAt != nil {
		return User{}, ErrUnauthorized
	}
	return publicUser(user), nil
}

func (s *MemoryStore) ListUsers(_ context.Context, queries ...UserQuery) ([]User, error) {
	query, err := NormalizeUserQuery(first(queries))
	if err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	users := make([]User, 0, len(s.users))
	for _, user := range s.users {
		if !userMatchesQuery(user, query) {
			continue
		}
		users = append(users, publicUser(user))
	}
	sort.Slice(users, func(i, j int) bool { return users[i].Email < users[j].Email })
	return users, nil
}

func (s *MemoryStore) CreateUser(_ context.Context, actorID string, input User, password string) (User, error) {
	user, password, err := PrepareUser(input, password, s.now())
	if err != nil {
		return User{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, existing := range s.users {
		if existing.Email == user.Email {
			return User{}, ErrUserEmailTaken
		}
	}
	if err := s.validateScopes(user.AllowedApplicationIDs); err != nil {
		return User{}, err
	}
	if len(user.AllowedApplicationIDs) == 0 {
		user.AllowedApplicationIDs = nil
	}
	user.ID = newID("usr")
	passwordHash, err := hashMemoryPassword(password)
	if err != nil {
		return User{}, err
	}
	user.PasswordHash = passwordHash
	s.users[user.ID] = user
	s.audit(actorID, "user.create", user.ID, map[string]any{"email": user.Email, "roles": RoleStrings(user.Roles)})
	return publicUser(user), nil
}

func (s *MemoryStore) UpdateUser(_ context.Context, actorID string, userID string, input User) (User, error) {
	user, err := PrepareUserUpdate(input, s.now())
	if err != nil {
		return User{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.users[userID]
	if !ok {
		return User{}, ErrNotFound
	}
	if actorID == userID {
		if user.DisabledAt != nil {
			return User{}, fmt.Errorf("%w: cannot disable your own user", ErrInvalid)
		}
		if !slices.Contains(user.Roles, RoleAdmin) {
			return User{}, fmt.Errorf("%w: cannot remove your own admin role", ErrInvalid)
		}
	}
	if user.AllowedApplicationIDs == nil {
		user.AllowedApplicationIDs = current.AllowedApplicationIDs
	} else if err := s.validateScopes(user.AllowedApplicationIDs); err != nil {
		return User{}, err
	} else if len(user.AllowedApplicationIDs) == 0 {
		user.AllowedApplicationIDs = nil
	}
	rolesChanged := !RolesEqual(current.Roles, user.Roles)
	user.ID = userID
	user.Email = current.Email
	user.PasswordHash = current.PasswordHash
	user.CreatedAt = current.CreatedAt
	s.users[userID] = user
	if user.DisabledAt != nil || rolesChanged {
		for token, session := range s.sessions {
			if session.UserID == userID {
				delete(s.sessions, token)
			}
		}
	}
	s.audit(actorID, "user.update", userID, map[string]any{"email": user.Email, "roles": RoleStrings(user.Roles), "disabled": user.DisabledAt != nil})
	return publicUser(user), nil
}

// NormalizeAccountEmail is the email an account is stored with, the
// bootstrap administrator's included: its AccountKey once trimmed, so every
// account signs in with its email as given. It is checked as given first, so
// trimming cannot hide a control character, a trailing line break included,
// or U+FFFD (AccountEmail).
func NormalizeAccountEmail(raw string) (string, error) {
	if !AccountEmail(raw) {
		return "", InvalidField("/email", FieldInvalidFormat, "must not contain control characters or U+FFFD")
	}
	email := strings.TrimSpace(raw)
	if utf8.RuneCountInString(email) > MaxAccountEmailLength {
		return "", InvalidField("/email", FieldTooLong, fmt.Sprintf("must be at most %d characters", MaxAccountEmailLength))
	}
	key, ok := AccountKey(email)
	if !ok {
		return "", fmt.Errorf("%w: user email is required", ErrInvalid)
	}
	return key, nil
}

func PrepareUser(input User, password string, now time.Time) (User, string, error) {
	email, err := NormalizeAccountEmail(input.Email)
	if err != nil {
		return User{}, "", err
	}
	input.Email = email
	password = strings.TrimSpace(password)
	if len(password) < 8 {
		return User{}, "", fmt.Errorf("%w: user password must be at least 8 characters", ErrInvalid)
	}
	input, err = PrepareUserUpdate(input, now)
	if err != nil {
		return User{}, "", err
	}
	input.CreatedAt = now
	return input, password, nil
}

func PrepareUserUpdate(input User, now time.Time) (User, error) {
	input.AllowedApplicationIDs = slices.Clone(input.AllowedApplicationIDs)
	input.Name = strings.TrimSpace(input.Name)
	if input.Name == "" {
		return User{}, fmt.Errorf("%w: user name is required", ErrInvalid)
	}
	roles, err := NormalizeUserRoles(input.Roles)
	if err != nil {
		return User{}, err
	}
	input.Roles = roles
	if input.DisabledAt != nil {
		disabledAt := now
		input.DisabledAt = &disabledAt
	}
	input.UpdatedAt = now
	return input, nil
}

func NormalizeUserRoles(roles []Role) ([]Role, error) {
	if len(roles) == 0 {
		return nil, fmt.Errorf("%w: at least one user role is required", ErrInvalid)
	}
	seen := map[Role]bool{}
	for _, role := range roles {
		role = Role(strings.ToLower(strings.TrimSpace(string(role))))
		if !validHumanRole(role) {
			return nil, fmt.Errorf("%w: user role is not supported", ErrInvalid)
		}
		seen[role] = true
	}
	ordered := make([]Role, 0, len(seen))
	for _, role := range []Role{RoleAdmin, RoleSecurityEngineer, RoleViewer} {
		if seen[role] {
			ordered = append(ordered, role)
		}
	}
	return ordered, nil
}

func NormalizeUserQuery(input UserQuery) (UserQuery, error) {
	input.Search = strings.ToLower(strings.TrimSpace(input.Search))
	input.Role = strings.ToLower(strings.TrimSpace(input.Role))
	input.Status = strings.ToLower(strings.TrimSpace(input.Status))
	if input.Role != "" && !validHumanRole(Role(input.Role)) {
		return UserQuery{}, fmt.Errorf("%w: user role filter is not supported", ErrInvalid)
	}
	if input.Status != "" && !slices.Contains([]string{"active", "disabled"}, input.Status) {
		return UserQuery{}, fmt.Errorf("%w: user status filter is not supported", ErrInvalid)
	}
	return input, nil
}

func userMatchesQuery(user User, query UserQuery) bool {
	if query.Search != "" {
		haystack := strings.ToLower(strings.Join([]string{user.ID, user.Email, user.Name}, " "))
		if !strings.Contains(haystack, query.Search) {
			return false
		}
	}
	if query.Role != "" && !slices.Contains(user.Roles, Role(query.Role)) {
		return false
	}
	if query.Status == "active" && user.DisabledAt != nil {
		return false
	}
	if query.Status == "disabled" && user.DisabledAt == nil {
		return false
	}
	return true
}

func validHumanRole(role Role) bool {
	return role == RoleAdmin || role == RoleSecurityEngineer || role == RoleViewer
}

func RolesEqual(a []Role, b []Role) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

func publicUser(user User) User {
	user.PasswordHash = ""
	user.AllowedApplicationIDs = slices.Clone(user.AllowedApplicationIDs)
	return user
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

func (s *MemoryStore) validateScopes(ids []string) error {
	for _, id := range ids {
		if _, ok := s.applications[id]; !ok {
			return ErrInvalid
		}
	}
	return nil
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
