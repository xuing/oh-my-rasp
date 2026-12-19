package httpapi

import (
	"context"
	"time"

	openapi_types "github.com/oapi-codegen/runtime/types"
	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
)

func (s *strictServer) Login(ctx context.Context, request generated.LoginRequestObject) (generated.LoginResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	session, user, err := s.server.store.Login(ctx, string(request.Body.Email), request.Body.Password)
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
	return generated.GetMe200JSONResponse{User: openAPIUser(userFromContext(ctx))}, nil
}

func (s *strictServer) ListUsers(ctx context.Context, request generated.ListUsersRequestObject) (generated.ListUsersResponseObject, error) {
	users, err := s.server.store.ListUsers(ctx, controlUserQueryFromParams(request.Params))
	if err != nil {
		return nil, err
	}
	return generated.ListUsers200JSONResponse{Items: openAPIUsers(users)}, nil
}

func (s *strictServer) CreateUser(ctx context.Context, request generated.CreateUserRequestObject) (generated.CreateUserResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	user, err := s.server.store.CreateUser(ctx, userFromContext(ctx).ID, control.User{
		AllowedApplicationIDs: scopeInput(request.Body.AllowedApplicationIds),
		Email:                 string(request.Body.Email),
		Name:                  request.Body.Name,
		Roles:                 controlRolesFromUserCreate(request.Body.Roles),
	}, request.Body.Password)
	if err != nil {
		return nil, err
	}
	return generated.CreateUser201JSONResponse(openAPIUser(user)), nil
}

func (s *strictServer) UpdateUser(ctx context.Context, request generated.UpdateUserRequestObject) (generated.UpdateUserResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	var disabledAt *time.Time
	if request.Body.Disabled {
		disabledAt = &time.Time{}
	}
	user, err := s.server.store.UpdateUser(ctx, userFromContext(ctx).ID, request.UserID, control.User{
		Name:                  request.Body.Name,
		Roles:                 controlRolesFromUserUpdate(request.Body.Roles),
		DisabledAt:            disabledAt,
		AllowedApplicationIDs: scopeInput(request.Body.AllowedApplicationIds),
	})
	if err != nil {
		return nil, err
	}
	return generated.UpdateUser200JSONResponse(openAPIUser(user)), nil
}

func openAPISession(session control.Session) generated.Session {
	return generated.Session{
		Token:     session.Token,
		UserId:    session.UserID,
		ExpiresAt: session.ExpiresAt,
	}
}

func openAPIUser(user control.User) generated.User {
	var scope *[]string
	if user.AllowedApplicationIDs != nil {
		scope = (*[]string)(&user.AllowedApplicationIDs)
	}
	return generated.User{
		Id: user.ID, AllowedApplicationIds: scope,
		Email:      openapi_types.Email(user.Email),
		Name:       user.Name,
		Roles:      openAPIUserRoles(user.Roles),
		CreatedAt:  user.CreatedAt,
		UpdatedAt:  user.UpdatedAt,
		DisabledAt: user.DisabledAt,
	}
}

func openAPIUserRoles(roles []control.Role) []generated.UserRoles {
	result := make([]generated.UserRoles, 0, len(roles))
	for _, role := range roles {
		switch role {
		case control.RoleAdmin:
			result = append(result, generated.UserRolesAdmin)
		case control.RoleSecurityEngineer:
			result = append(result, generated.UserRolesSecurityEngineer)
		case control.RoleViewer:
			result = append(result, generated.UserRolesViewer)
		}
	}
	return result
}

func openAPIUsers(users []control.User) []generated.User {
	result := make([]generated.User, 0, len(users))
	for _, user := range users {
		result = append(result, openAPIUser(user))
	}
	return result
}

func controlRolesFromUserCreate(roles []generated.UserCreateRoles) []control.Role {
	result := make([]control.Role, 0, len(roles))
	for _, role := range roles {
		result = append(result, control.Role(role))
	}
	return result
}

func controlRolesFromUserUpdate(roles []generated.UserUpdateRoles) []control.Role {
	result := make([]control.Role, 0, len(roles))
	for _, role := range roles {
		result = append(result, control.Role(role))
	}
	return result
}

func controlUserQueryFromParams(params generated.ListUsersParams) control.UserQuery {
	query := control.UserQuery{}
	if params.Search != nil {
		query.Search = *params.Search
	}
	if params.Role != nil {
		query.Role = string(*params.Role)
	}
	if params.Status != nil {
		query.Status = string(*params.Status)
	}
	return query
}

func scopeInput(ids *[]string) []string {
	if ids == nil {
		return nil
	}
	return *ids
}
