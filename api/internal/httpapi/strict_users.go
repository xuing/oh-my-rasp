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

func (s *strictServer) ChangeOwnPassword(context.Context, generated.ChangeOwnPasswordRequestObject) (generated.ChangeOwnPasswordResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) ListUsers(context.Context, generated.ListUsersRequestObject) (generated.ListUsersResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) CreateUser(context.Context, generated.CreateUserRequestObject) (generated.CreateUserResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) UpdateUser(context.Context, generated.UpdateUserRequestObject) (generated.UpdateUserResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) DeleteUser(context.Context, generated.DeleteUserRequestObject) (generated.DeleteUserResponseObject, error) {
	return nil, control.ErrNotImplemented
}

func (s *strictServer) ResetUserPassword(context.Context, generated.ResetUserPasswordRequestObject) (generated.ResetUserPasswordResponseObject, error) {
	return nil, control.ErrNotImplemented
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
		Id:         user.ID,
		Access:     access,
		Email:      user.Email,
		Name:       user.Name,
		Roles:      openAPIUserRoles(user.Roles),
		CreatedAt:  user.CreatedAt,
		UpdatedAt:  user.UpdatedAt,
		DisabledAt: user.DisabledAt,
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
