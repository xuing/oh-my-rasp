package httpapi

import (
	"context"
	"slices"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
)

// Login answers every failed sign-in alike, including an empty or malformed
// email: the store compares a dummy hash for it so the answer and its timing
// reveal nothing.
func (s *strictServer) Login(ctx context.Context, request generated.LoginRequestObject) (generated.LoginResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	session, user, err := s.server.store.Login(ctx, request.Body.Email, request.Body.Password)
	if err != nil {
		return nil, err
	}
	return generated.Login200JSONResponse{
		Session: openAPISession(session),
		User:    openAPIUser(user),
	}, nil
}

func (s *strictServer) Logout(ctx context.Context, _ generated.LogoutRequestObject) (generated.LogoutResponseObject, error) {
	if err := s.server.store.Logout(ctx, sessionTokenFromContext(ctx)); err != nil {
		return nil, err
	}
	return generated.Logout204Response{}, nil
}

func (s *strictServer) GetMe(ctx context.Context, _ generated.GetMeRequestObject) (generated.GetMeResponseObject, error) {
	caller := userFromContext(ctx)
	return generated.GetMe200JSONResponse{User: openAPIUser(caller), Capabilities: capabilities(caller)}, nil
}

func (s *strictServer) ChangeOwnPassword(ctx context.Context, request generated.ChangeOwnPasswordRequestObject) (generated.ChangeOwnPasswordResponseObject, error) {
	if request.Body == nil {
		return nil, bodyRequired()
	}
	if err := s.server.store.ChangeOwnPassword(ctx, userActor(ctx), request.Body.CurrentPassword, request.Body.NewPassword); err != nil {
		return nil, err
	}
	return generated.ChangeOwnPassword204Response{}, nil
}

func (s *strictServer) ListUsers(ctx context.Context, request generated.ListUsersRequestObject) (generated.ListUsersResponseObject, error) {
	query := control.UserQuery{Search: stringFromPointer(request.Params.Q)}
	if request.Params.Role != nil {
		query.Role = string(*request.Params.Role)
	}
	if request.Params.Status != nil {
		query.Status = string(*request.Params.Status)
	}
	users, err := s.server.store.ListUsers(ctx, query)
	if err != nil {
		return nil, err
	}
	items := make([]generated.User, 0, len(users))
	for _, user := range users {
		items = append(items, openAPIUser(user))
	}
	return generated.ListUsers200JSONResponse{Items: items}, nil
}

func (s *strictServer) CreateUser(ctx context.Context, request generated.CreateUserRequestObject) (generated.CreateUserResponseObject, error) {
	if request.Body == nil {
		return nil, bodyRequired()
	}
	body := request.Body
	created, err := s.server.store.CreateUser(ctx, userActor(ctx), control.NewUser{
		Email:    string(body.Email),
		Name:     body.Name,
		Password: body.Password,
		Roles:    controlRoles(body.Roles),
		Access:   controlAccess(body.Access),
	})
	if err != nil {
		return nil, err
	}
	return generated.CreateUser201JSONResponse(openAPIUser(created)), nil
}

func (s *strictServer) UpdateUser(ctx context.Context, request generated.UpdateUserRequestObject) (generated.UpdateUserResponseObject, error) {
	if request.Body == nil {
		return nil, bodyRequired()
	}
	body := request.Body
	patch := control.UserPatch{Name: body.Name, Disabled: body.Disabled}
	if body.Roles != nil {
		roles := controlRoles(*body.Roles)
		patch.Roles = &roles
	}
	if body.Access != nil {
		access := controlAccess(*body.Access)
		patch.Access = &access
	}
	updated, err := s.server.store.UpdateUser(ctx, userActor(ctx), request.UserID, patch)
	if err != nil {
		return nil, err
	}
	return generated.UpdateUser200JSONResponse(openAPIUser(updated)), nil
}

func (s *strictServer) DeleteUser(ctx context.Context, request generated.DeleteUserRequestObject) (generated.DeleteUserResponseObject, error) {
	if err := s.server.store.DeleteUser(ctx, userActor(ctx), request.UserID); err != nil {
		return nil, err
	}
	return generated.DeleteUser204Response{}, nil
}

func (s *strictServer) ResetUserPassword(ctx context.Context, request generated.ResetUserPasswordRequestObject) (generated.ResetUserPasswordResponseObject, error) {
	if request.Body == nil {
		return nil, bodyRequired()
	}
	if err := s.server.store.ResetUserPassword(ctx, userActor(ctx), request.UserID, request.Body.Password); err != nil {
		return nil, err
	}
	return generated.ResetUserPassword204Response{}, nil
}

// userActor is the caller and the session the request presented, which the
// store re-checks before it changes anything.
func userActor(ctx context.Context) control.Actor {
	return control.Actor{UserID: userFromContext(ctx).ID, SessionToken: sessionTokenFromContext(ctx)}
}

func bodyRequired() error {
	return control.InvalidField("", control.FieldRequired, "is required")
}

func controlRoles(roles []generated.Role) []control.Role {
	converted := make([]control.Role, 0, len(roles))
	for _, role := range roles {
		converted = append(converted, control.Role(role))
	}
	return converted
}

func controlAccess(access generated.UserAccess) control.UserAccess {
	return control.UserAccess{Mode: string(access.Mode), ApplicationIDs: access.ApplicationIds}
}

func openAPISession(session control.Session) generated.Session {
	return generated.Session{
		Token:     session.Token,
		UserId:    session.UserID,
		ExpiresAt: session.ExpiresAt,
	}
}

// openAPIUser reports access as the scope the API enforces: administrators
// and users without an application list see every application.
func openAPIUser(user control.User) generated.User {
	access := generated.UserAccess{Mode: generated.All, ApplicationIds: []string{}}
	if user.AllowedApplicationIDs != nil && !slices.Contains(user.Roles, control.RoleAdmin) {
		access = generated.UserAccess{Mode: generated.Selected, ApplicationIds: append([]string{}, user.AllowedApplicationIDs...)}
	}
	return generated.User{
		Id:          user.ID,
		Access:      access,
		Email:       user.Email,
		Name:        user.Name,
		Roles:       openAPIUserRoles(user.Roles),
		CreatedAt:   user.CreatedAt,
		UpdatedAt:   user.UpdatedAt,
		DisabledAt:  user.DisabledAt,
		LastLoginAt: user.LastLoginAt,
	}
}

func openAPIUserRoles(roles []control.Role) []generated.Role {
	result := make([]generated.Role, 0, len(roles))
	for _, role := range roles {
		switch role {
		case control.RoleAdmin:
			result = append(result, generated.Admin)
		case control.RoleSecurityEngineer:
			result = append(result, generated.SecurityEngineer)
		case control.RoleViewer:
			result = append(result, generated.Viewer)
		}
	}
	return result
}
