package httpapi

import (
	"context"
	"time"

	openapi_types "github.com/oapi-codegen/runtime/types"
	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/generated"
)

func (s *strictServer) PostApiV1AuthLogin(ctx context.Context, request generated.PostApiV1AuthLoginRequestObject) (generated.PostApiV1AuthLoginResponseObject, error) {
	if request.Body == nil {
		return nil, control.ErrInvalid
	}
	session, user, err := s.server.store.Login(ctx, string(request.Body.Email), request.Body.Password)
	if err != nil {
		return nil, err
	}
	return generated.PostApiV1AuthLogin200JSONResponse{
		Session: openAPISession(session),
		User:    openAPIUser(user),
	}, nil
}

func (s *strictServer) PostApiV1AuthLogout(ctx context.Context, _ generated.PostApiV1AuthLogoutRequestObject) (generated.PostApiV1AuthLogoutResponseObject, error) {
	if err := s.server.store.Logout(ctx, sessionTokenFromContext(ctx)); err != nil {
		return nil, err
	}
	return generated.PostApiV1AuthLogout204Response{}, nil
}

func (s *strictServer) GetApiV1Me(ctx context.Context, _ generated.GetApiV1MeRequestObject) (generated.GetApiV1MeResponseObject, error) {
	return generated.GetApiV1Me200JSONResponse{User: openAPIUser(userFromContext(ctx))}, nil
}

func (s *strictServer) GetApiV1Users(ctx context.Context, request generated.GetApiV1UsersRequestObject) (generated.GetApiV1UsersResponseObject, error) {
	users, err := s.server.store.ListUsers(ctx, controlUserQueryFromParams(request.Params))
	if err != nil {
		return nil, err
	}
	return generated.GetApiV1Users200JSONResponse{Items: openAPIUsers(users)}, nil
}

func (s *strictServer) PostApiV1Users(ctx context.Context, request generated.PostApiV1UsersRequestObject) (generated.PostApiV1UsersResponseObject, error) {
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
	return generated.PostApiV1Users201JSONResponse(openAPIUser(user)), nil
}

func (s *strictServer) PutApiV1UsersUserID(ctx context.Context, request generated.PutApiV1UsersUserIDRequestObject) (generated.PutApiV1UsersUserIDResponseObject, error) {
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
	return generated.PutApiV1UsersUserID200JSONResponse(openAPIUser(user)), nil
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

func controlUserQueryFromParams(params generated.GetApiV1UsersParams) control.UserQuery {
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
