package control

import (
	"context"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// Actor is the signed-in user behind a request that changes users, with the
// session token the request presented. Stores re-check both under the
// organization lock, so a session or role revoked after the request was
// authenticated cannot still change anything.
type Actor struct {
	UserID       string
	SessionToken string
}

// Access modes of a user: every application, or only the listed ones.
const (
	AccessAll      = "all"
	AccessSelected = "selected"
)

// UserAccess is which applications a user may see. Selected with no ids means
// none; the mode is stored on its own and never inferred from the list.
type UserAccess struct {
	Mode           string
	ApplicationIDs []string
}

// NewUser is a user to create. Normalize validates it.
type NewUser struct {
	Email    string
	Name     string
	Password string
	Roles    []Role
	Access   UserAccess
}

// UserPatch changes the members that are set. Normalize validates it.
type UserPatch struct {
	Name     *string
	Roles    *[]Role
	Disabled *bool
	Access   *UserAccess
}

const (
	MinPasswordLength = 8
	// MaxPasswordBytes is bcrypt's limit: it ignores, and Go refuses, more.
	MaxPasswordBytes = 72
	maxEmailLength   = 254
	maxUserNameRunes = 120
	maxSearchLength  = 200
)

// ValidatePassword reports a password that is too short or too long. A
// password is used exactly as typed, never trimmed.
func ValidatePassword(path string, password string) []FieldError {
	switch {
	case utf8.RuneCountInString(password) < MinPasswordLength:
		return []FieldError{{Path: path, Code: FieldTooShort, Message: "must be at least 8 characters"}}
	case len(password) > MaxPasswordBytes:
		return []FieldError{{Path: path, Code: FieldTooLong, Message: "must be at most 72 bytes"}}
	}
	return nil
}

// Normalize validates the user and returns it with the email lower-cased, the
// name trimmed, roles ordered and the access resolved: administrators always
// see every application (Access.Scope is nil for them).
func (u NewUser) Normalize() (NewUser, error) {
	var fields []FieldError
	u.Email = strings.ToLower(strings.TrimSpace(u.Email))
	switch {
	case u.Email == "":
		fields = append(fields, FieldError{Path: "/email", Code: FieldRequired, Message: "is required"})
	case len(u.Email) > maxEmailLength:
		fields = append(fields, FieldError{Path: "/email", Code: FieldTooLong, Message: "must be at most 254 characters"})
	case !strings.Contains(u.Email, "@") || !plainText(u.Email):
		fields = append(fields, FieldError{Path: "/email", Code: FieldInvalidFormat, Message: "must be an email address"})
	}
	name, nameFields := normalizeUserName(u.Name)
	u.Name, fields = name, append(fields, nameFields...)
	fields = append(fields, ValidatePassword("/password", u.Password)...)
	roles, roleFields := normalizeUserRoles(u.Roles)
	u.Roles, fields = roles, append(fields, roleFields...)
	access, accessFields := normalizeUserAccess(u.Access, slices.Contains(roles, RoleAdmin))
	u.Access, fields = access, append(fields, accessFields...)
	if len(fields) > 0 {
		return NewUser{}, ValidationError{Fields: fields}
	}
	return u, nil
}

// Normalize validates the patch the same way NewUser does. Whether the access
// of an administrator is kept is decided when the patch is applied, when the
// resulting roles are known.
func (p UserPatch) Normalize() (UserPatch, error) {
	var fields []FieldError
	if p.Name == nil && p.Roles == nil && p.Disabled == nil && p.Access == nil {
		fields = append(fields, FieldError{Path: "", Code: FieldRequired, Message: "must set at least one of name, roles, disabled or access"})
	}
	if p.Name != nil {
		name, nameFields := normalizeUserName(*p.Name)
		p.Name, fields = &name, append(fields, nameFields...)
	}
	if p.Roles != nil {
		roles, roleFields := normalizeUserRoles(*p.Roles)
		p.Roles, fields = &roles, append(fields, roleFields...)
	}
	if p.Access != nil {
		access, accessFields := normalizeUserAccess(*p.Access, false)
		p.Access, fields = &access, append(fields, accessFields...)
	}
	if len(fields) > 0 {
		return UserPatch{}, ValidationError{Fields: fields}
	}
	return p, nil
}

func normalizeUserName(raw string) (string, []FieldError) {
	name := strings.TrimSpace(raw)
	switch {
	case name == "":
		return name, []FieldError{{Path: "/name", Code: FieldRequired, Message: "is required"}}
	case utf8.RuneCountInString(name) > maxUserNameRunes:
		return name, []FieldError{{Path: "/name", Code: FieldTooLong, Message: "must be at most 120 characters"}}
	case !plainText(name):
		return name, []FieldError{{Path: "/name", Code: FieldInvalidFormat, Message: "must not contain control characters"}}
	}
	return name, nil
}

func normalizeUserRoles(roles []Role) ([]Role, []FieldError) {
	if len(roles) == 0 {
		return nil, []FieldError{{Path: "/roles", Code: FieldRequired, Message: "must name at least one role"}}
	}
	var fields []FieldError
	seen := map[Role]bool{}
	for i, role := range roles {
		path := "/roles/" + strconv.Itoa(i)
		switch {
		case !validHumanRole(role):
			fields = append(fields, FieldError{Path: path, Code: FieldInvalidFormat, Message: "must be admin, security_engineer or viewer"})
		case seen[role]:
			fields = append(fields, FieldError{Path: path, Code: FieldInvalid, Message: "is listed twice"})
		}
		seen[role] = true
	}
	if len(fields) > 0 {
		return roles, fields
	}
	ordered := make([]Role, 0, len(seen))
	for _, role := range []Role{RoleAdmin, RoleSecurityEngineer, RoleViewer} {
		if seen[role] {
			ordered = append(ordered, role)
		}
	}
	return ordered, nil
}

// normalizeUserAccess checks the mode and sorts the ids. An administrator's
// access is set to all whatever was sent, but the ids they came with stay, so
// the store refuses ones that name no application like it does for anyone.
func normalizeUserAccess(access UserAccess, administrator bool) (UserAccess, []FieldError) {
	ids := slices.Clone(access.ApplicationIDs)
	slices.Sort(ids)
	ids = slices.Compact(ids)
	if ids == nil {
		ids = []string{}
	}
	access.ApplicationIDs = ids
	if administrator {
		access.Mode = AccessAll
		return access, nil
	}
	switch access.Mode {
	case AccessAll:
		if len(ids) > 0 {
			return access, []FieldError{{Path: "/access/application_ids", Code: FieldInvalid, Message: "must be empty when mode is all"}}
		}
	case AccessSelected:
	default:
		return access, []FieldError{{Path: "/access/mode", Code: FieldInvalidFormat, Message: "must be all or selected"}}
	}
	return access, nil
}

// Scope is the application list the API enforces: nil is every application.
func (a UserAccess) Scope() tenancy.Scope {
	if a.Mode != AccessSelected {
		return nil
	}
	return append(tenancy.Scope{}, a.ApplicationIDs...)
}

// UnknownApplications is the field error for application ids that do not name
// a visible application of the organization.
func UnknownApplications() ValidationError {
	return InvalidField("/access/application_ids", FieldNotFound, "must name existing applications")
}

// StorableApplicationIDs reports whether every id could name a stored
// application; text with control characters never can, and Postgres refuses it.
func StorableApplicationIDs(ids []string) bool {
	return !slices.ContainsFunc(ids, func(id string) bool { return !plainText(id) })
}

// NormalizeUserQuery validates the list filters.
func NormalizeUserQuery(input UserQuery) (UserQuery, error) {
	var fields []FieldError
	input.Search = strings.ToLower(strings.TrimSpace(input.Search))
	switch {
	case utf8.RuneCountInString(input.Search) > maxSearchLength:
		fields = append(fields, FieldError{Path: "/q", Code: FieldTooLong, Message: "must be at most 200 characters"})
	case !plainText(input.Search):
		fields = append(fields, FieldError{Path: "/q", Code: FieldInvalidFormat, Message: "must not contain control characters"})
	}
	if input.Role != "" && !validHumanRole(Role(input.Role)) {
		fields = append(fields, FieldError{Path: "/role", Code: FieldInvalidFormat, Message: "must be admin, security_engineer or viewer"})
	}
	if input.Status != "" && input.Status != "active" && input.Status != "disabled" {
		fields = append(fields, FieldError{Path: "/status", Code: FieldInvalidFormat, Message: "must be active or disabled"})
	}
	if len(fields) > 0 {
		return UserQuery{}, ValidationError{Fields: fields}
	}
	return input, nil
}

func userMatchesQuery(user User, query UserQuery) bool {
	if query.Search != "" && !strings.Contains(strings.ToLower(user.Email), query.Search) && !strings.Contains(strings.ToLower(user.Name), query.Search) {
		return false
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

// plainText is text a database can store and a person can read: valid UTF-8
// without control characters.
func plainText(text string) bool {
	return utf8.ValidString(text) && !strings.ContainsFunc(text, unicode.IsControl)
}

func RolesEqual(a []Role, b []Role) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

// IsActiveAdmin reports whether the user can sign in as an administrator.
func IsActiveAdmin(user User) bool {
	return user.DisabledAt == nil && slices.Contains(user.Roles, RoleAdmin)
}

// ApplyUserPatch is the user after the patch, or the conflict that refuses
// it. The refusals that need no other user: callers cannot disable, demote or
// restrict themselves. Administrators always keep every application.
func ApplyUserPatch(current User, patch UserPatch, actorID string, now time.Time) (User, error) {
	updated := current
	updated.Roles = slices.Clone(current.Roles)
	updated.AllowedApplicationIDs = slices.Clone(current.AllowedApplicationIDs)
	if patch.Name != nil {
		updated.Name = *patch.Name
	}
	self := current.ID == actorID
	if patch.Roles != nil {
		updated.Roles = slices.Clone(*patch.Roles)
		if self && !slices.Contains(updated.Roles, RoleAdmin) {
			return User{}, refusedUserChange("/roles", "cannot remove the administrator role from your own account", "You cannot remove the administrator role from your own account.")
		}
	}
	if patch.Disabled != nil {
		switch {
		case *patch.Disabled && self:
			return User{}, refusedUserChange("/disabled", "cannot be set on your own account", "You cannot disable your own account.")
		case *patch.Disabled && updated.DisabledAt == nil:
			disabledAt := now
			updated.DisabledAt = &disabledAt
		case !*patch.Disabled:
			updated.DisabledAt = nil
		}
	}
	if patch.Access != nil {
		if self && patch.Access.Mode == AccessSelected {
			return User{}, refusedUserChange("/access", "cannot be restricted on your own account", "You cannot restrict your own account.")
		}
		updated.AllowedApplicationIDs = patch.Access.Scope()
	}
	if slices.Contains(updated.Roles, RoleAdmin) {
		updated.AllowedApplicationIDs = nil
	}
	updated.UpdatedAt = now
	return updated, nil
}

// LastAdminRefusal is the conflict for a change that would leave the
// organization without an active administrator; field names the member that
// causes it.
func LastAdminRefusal(field string) ConflictError {
	return refusedUserChange(field, "would leave the organization without an active administrator", "The organization needs at least one active administrator.")
}

func refusedUserChange(field string, fieldMessage string, message string) ConflictError {
	return ConflictError{Resource: "user", Field: field, FieldMessage: fieldMessage, Message: message}
}

// ErrDeleteSelf and ErrResetSelf refuse the caller's own account.
var (
	ErrDeleteSelf = refusedUserChange("", "", "You cannot delete your own account.")
	ErrResetSelf  = refusedUserChange("", "", "Use the change password form for your own account.")
)

// CurrentPasswordMatches compares a presented current password with its hash.
// bcrypt reads 72 bytes at most, so a longer value would match a stored one it
// only begins like; it never matches.
func CurrentPasswordMatches(hash string, presented string) bool {
	return len(presented) <= MaxPasswordBytes && verifyMemoryPassword(hash, presented)
}

// WrongCurrentPassword is the field error for a failed re-authentication. It
// is a validation error, never a 401: the session itself is fine.
func WrongCurrentPassword() ValidationError {
	return InvalidField("/current_password", FieldIncorrect, "is incorrect")
}

func (s *MemoryStore) ListUsers(_ context.Context, query UserQuery) ([]User, error) {
	query, err := NormalizeUserQuery(query)
	if err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	users := make([]User, 0, len(s.users))
	for _, user := range s.users {
		if userMatchesQuery(user, query) {
			users = append(users, publicUser(user))
		}
	}
	sort.Slice(users, func(i, j int) bool { return users[i].Email < users[j].Email })
	return users, nil
}

// requireAdminActor is the memory store's counterpart of the checks Postgres
// makes under the organization lock: the presented session is live and the
// actor, as they are now, is an enabled administrator. The caller holds s.mu.
func (s *MemoryStore) requireAdminActor(actor Actor) error {
	if err := s.requireSession(actor); err != nil {
		return err
	}
	if !slices.Contains(s.users[actor.UserID].Roles, RoleAdmin) {
		return ErrForbidden
	}
	return nil
}

func (s *MemoryStore) requireSession(actor Actor) error {
	session, ok := s.sessions[actor.SessionToken]
	if !ok || session.UserID != actor.UserID || !s.now().Before(session.ExpiresAt) {
		return ErrUnauthorized
	}
	if user, ok := s.users[actor.UserID]; !ok || user.DisabledAt != nil {
		return ErrUnauthorized
	}
	return nil
}

func (s *MemoryStore) CreateUser(_ context.Context, actor Actor, input NewUser) (User, error) {
	input, err := input.Normalize()
	if err != nil {
		return User{}, err
	}
	passwordHash, err := hashMemoryPassword(input.Password)
	if err != nil {
		return User{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireAdminActor(actor); err != nil {
		return User{}, err
	}
	if err := s.validateScopes(input.Access); err != nil {
		return User{}, err
	}
	for _, existing := range s.users {
		if strings.EqualFold(existing.Email, input.Email) {
			return User{}, ErrUserEmailTaken
		}
	}
	now := s.now()
	user := User{
		ID:                    newID("usr"),
		Email:                 input.Email,
		Name:                  input.Name,
		PasswordHash:          passwordHash,
		Roles:                 input.Roles,
		AllowedApplicationIDs: input.Access.Scope(),
		CreatedAt:             now,
		UpdatedAt:             now,
	}
	s.users[user.ID] = user
	s.audit(actor.UserID, "user.create", user.ID, map[string]any{"email": user.Email, "roles": RoleStrings(user.Roles)})
	return publicUser(user), nil
}

func (s *MemoryStore) UpdateUser(_ context.Context, actor Actor, userID string, patch UserPatch) (User, error) {
	patch, err := patch.Normalize()
	if err != nil {
		return User{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireAdminActor(actor); err != nil {
		return User{}, err
	}
	if patch.Access != nil {
		if err := s.validateScopes(*patch.Access); err != nil {
			return User{}, err
		}
	}
	current, ok := s.users[userID]
	if !ok {
		return User{}, ErrNotFound
	}
	updated, err := ApplyUserPatch(current, patch, actor.UserID, s.now())
	if err != nil {
		return User{}, err
	}
	if IsActiveAdmin(current) && !IsActiveAdmin(updated) && !s.hasOtherActiveAdmin(userID) {
		field := "/roles"
		if updated.DisabledAt != nil {
			field = "/disabled"
		}
		return User{}, LastAdminRefusal(field)
	}
	s.users[userID] = updated
	if updated.DisabledAt != nil && current.DisabledAt == nil || !RolesEqual(current.Roles, updated.Roles) {
		s.revokeSessions(userID, "")
	}
	s.audit(actor.UserID, "user.update", userID, map[string]any{"email": updated.Email, "roles": RoleStrings(updated.Roles), "disabled": updated.DisabledAt != nil})
	return publicUser(updated), nil
}

func (s *MemoryStore) DeleteUser(_ context.Context, actor Actor, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireAdminActor(actor); err != nil {
		return err
	}
	if userID == actor.UserID {
		return ErrDeleteSelf
	}
	user, ok := s.users[userID]
	if !ok {
		return ErrNotFound
	}
	if IsActiveAdmin(user) && !s.hasOtherActiveAdmin(userID) {
		return LastAdminRefusal("")
	}
	s.audit(actor.UserID, "user.delete", userID, map[string]any{"email": user.Email, "name": user.Name, "roles": RoleStrings(user.Roles)})
	s.revokeSessions(userID, "")
	s.clearAuthor(userID)
	delete(s.users, userID)
	return nil
}

// clearAuthor removes a deleted user from the records they authored, as the
// foreign keys do in PostgreSQL. Audit entries keep their identity.
func (s *MemoryStore) clearAuthor(userID string) {
	for key, setting := range s.settings {
		if setting.UpdatedBy == userID {
			setting.UpdatedBy = ""
			s.settings[key] = setting
		}
	}
	for key, setting := range s.applicationSettings {
		if setting.UpdatedBy == userID {
			setting.UpdatedBy = ""
			s.applicationSettings[key] = setting
		}
	}
	for id, event := range s.events {
		if event.DeletedBy == userID {
			event.DeletedBy = ""
			s.events[id] = event
		}
	}
}

func (s *MemoryStore) ResetUserPassword(_ context.Context, actor Actor, userID string, password string) error {
	if fields := ValidatePassword("/password", password); len(fields) > 0 {
		return ValidationError{Fields: fields}
	}
	passwordHash, err := hashMemoryPassword(password)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireAdminActor(actor); err != nil {
		return err
	}
	if userID == actor.UserID {
		return ErrResetSelf
	}
	user, ok := s.users[userID]
	if !ok {
		return ErrNotFound
	}
	user.PasswordHash = passwordHash
	user.UpdatedAt = s.now()
	s.users[userID] = user
	s.revokeSessions(userID, "")
	s.audit(actor.UserID, "user.password_reset", userID, map[string]any{"email": user.Email})
	return nil
}

func (s *MemoryStore) ChangeOwnPassword(_ context.Context, actor Actor, currentPassword string, newPassword string) error {
	if fields := ValidatePassword("/new_password", newPassword); len(fields) > 0 {
		return ValidationError{Fields: fields}
	}
	s.mu.RLock()
	err := s.requireSession(actor)
	verified := s.users[actor.UserID]
	s.mu.RUnlock()
	if err != nil {
		return err
	}
	// The hash is compared outside the lock, then confirmed unchanged under it,
	// the way Postgres does.
	if !CurrentPasswordMatches(verified.PasswordHash, currentPassword) {
		return WrongCurrentPassword()
	}
	passwordHash, err := hashMemoryPassword(newPassword)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireSession(actor); err != nil {
		return err
	}
	user := s.users[actor.UserID]
	if user.PasswordHash != verified.PasswordHash {
		return WrongCurrentPassword()
	}
	user.PasswordHash = passwordHash
	user.UpdatedAt = s.now()
	s.users[actor.UserID] = user
	s.revokeSessions(actor.UserID, actor.SessionToken)
	s.audit(actor.UserID, "user.password_change", actor.UserID, map[string]any{"email": user.Email})
	return nil
}

// revokeSessions ends the user's sessions except keep, which may be empty.
func (s *MemoryStore) revokeSessions(userID string, keep string) {
	for token, session := range s.sessions {
		if session.UserID == userID && token != keep {
			delete(s.sessions, token)
		}
	}
}

func (s *MemoryStore) hasOtherActiveAdmin(userID string) bool {
	for id, user := range s.users {
		if id != userID && IsActiveAdmin(user) {
			return true
		}
	}
	return false
}

// validateScopes refuses ids that name no application, whatever the mode:
// an administrator's access is all, but what they sent must still exist.
func (s *MemoryStore) validateScopes(access UserAccess) error {
	for _, id := range access.ApplicationIDs {
		if _, ok := s.applications[id]; !ok {
			return UnknownApplications()
		}
	}
	return nil
}
