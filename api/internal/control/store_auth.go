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

// LoginEmail is the email a sign-in looks up; ok is false when it cannot name
// an account, and the sign-in then compares the dummy hash without a lookup.
// Surrounding Unicode whitespace (spaces, tabs, line breaks) is trimmed, as
// before: a pasted trailing newline still signs in. Any other control
// character, or U+FFFD, cannot name an account: no stored email holds one
// (AccountEmail). U+FFFD is also what invalid UTF-8 reads as, here and in the
// JSON decoder, which substitutes it before the store sees the request, so
// lossy input never matches an account by accident.
func LoginEmail(raw string) (email string, ok bool) {
	email = strings.TrimSpace(raw)
	return email, AccountEmail(email)
}

// AccountEmail reports whether an email can belong to an account: it holds no
// control character (NUL included) and no U+FFFD. Ranging over invalid UTF-8
// yields U+FFFD, so such bytes are refused too, and Postgres never sees them.
func AccountEmail(email string) bool {
	return !strings.ContainsFunc(email, func(r rune) bool { return unicode.IsControl(r) || r == utf8.RuneError })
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
		if strings.EqualFold(existing.Email, user.Email) {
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

func PrepareUser(input User, password string, now time.Time) (User, string, error) {
	input.Email = strings.ToLower(strings.TrimSpace(input.Email))
	password = strings.TrimSpace(password)
	if !strings.Contains(input.Email, "@") {
		return User{}, "", fmt.Errorf("%w: user email is required", ErrInvalid)
	}
	if !AccountEmail(input.Email) {
		return User{}, "", InvalidField("/email", FieldInvalidFormat, "must not contain control characters or U+FFFD")
	}
	if len(password) < 8 {
		return User{}, "", fmt.Errorf("%w: user password must be at least 8 characters", ErrInvalid)
	}
	input, err := PrepareUserUpdate(input, now)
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
