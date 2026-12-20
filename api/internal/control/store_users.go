package control

import (
	"slices"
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

// Normalize validates the user and returns it with the email as its account
// key (NormalizeAccountEmail), the name trimmed, roles ordered and the access
// resolved: administrators always see every application (Access.Scope is nil
// for them).
func (u NewUser) Normalize() (NewUser, error) {
	email, fields := normalizeAccountEmail(u.Email)
	u.Email = email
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
	return len(presented) <= MaxPasswordBytes && bcryptPasswordCheck(hash, presented)
}

// WrongCurrentPassword is the field error for a failed re-authentication. It
// is a validation error, never a 401: the session itself is fine.
func WrongCurrentPassword() ValidationError {
	return InvalidField("/current_password", FieldIncorrect, "is incorrect")
}
