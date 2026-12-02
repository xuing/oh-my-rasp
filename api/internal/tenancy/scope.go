// Package tenancy represents the application IDs visible to a human operator.
// A nil scope is organization-wide. An empty non-nil scope grants no access.
package tenancy

import (
	"context"
	"fmt"
	"slices"
	"strings"
)

type Scope []string

func (s Scope) Allows(id string) bool { return s == nil || slices.Contains(s, id) }

func (s Scope) PostgreSQL(column string, clauses []string, args []any) ([]string, []any) {
	if s == nil {
		return clauses, args
	}
	args = append(args, []string(s))
	return append(clauses, fmt.Sprintf("%s = ANY($%d::text[])", column, len(args))), args
}

func (s Scope) ClickHouse(column string, clauses []string, args []any) ([]string, []any) {
	if s == nil {
		return clauses, args
	}
	if len(s) == 0 {
		return append(clauses, "0"), args
	}
	for _, id := range s {
		args = append(args, id)
	}
	return append(clauses, column+" IN ("+strings.TrimSuffix(strings.Repeat("?,", len(s)), ",")+")"), args
}

func (s Scope) Matches(id, filter string) bool { return (filter == "" || filter == id) && s.Allows(id) }

type key struct{}

func WithScope(ctx context.Context, scope Scope) context.Context {
	return context.WithValue(ctx, key{}, scope)
}
func FromContext(ctx context.Context) Scope { scope, _ := ctx.Value(key{}).(Scope); return scope }

func (s Scope) Without(id string) Scope {
	if !slices.Contains(s, id) {
		return s
	}
	return slices.DeleteFunc(slices.Clone(s), func(value string) bool { return value == id })
}
