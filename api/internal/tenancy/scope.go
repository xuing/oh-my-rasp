// Package tenancy represents the applications a human operator may see.
package tenancy

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// Scope is either every application of the installation or a named set of
// them. The zero value is the empty set, so a scope nobody chose grants
// nothing.
type Scope struct {
	all bool
	ids []string
}

// All is the scope of every application, present and future.
func All() Scope { return Scope{all: true} }

// Only is the scope of the named applications and no others.
func Only(ids ...string) Scope { return Scope{ids: slices.Clone(ids)} }

// IsAll reports whether the scope is every application.
func (s Scope) IsAll() bool { return s.all }

// IDs lists the applications of a named set, nil for All.
func (s Scope) IDs() []string { return slices.Clone(s.ids) }

func (s Scope) Allows(id string) bool { return s.all || slices.Contains(s.ids, id) }

func (s Scope) Matches(id, filter string) bool { return (filter == "" || filter == id) && s.Allows(id) }

func (s Scope) Without(id string) Scope {
	if s.all || !slices.Contains(s.ids, id) {
		return s
	}
	return Scope{ids: slices.DeleteFunc(slices.Clone(s.ids), func(value string) bool { return value == id })}
}

func (s Scope) PostgreSQL(column string, clauses []string, args []any) ([]string, []any) {
	if s.all {
		return clauses, args
	}
	ids := s.ids
	if ids == nil {
		ids = []string{}
	}
	args = append(args, ids)
	return append(clauses, fmt.Sprintf("%s = ANY($%d::text[])", column, len(args))), args
}

func (s Scope) ClickHouse(column string, clauses []string, args []any) ([]string, []any) {
	if s.all {
		return clauses, args
	}
	if len(s.ids) == 0 {
		return append(clauses, "0"), args
	}
	for _, id := range s.ids {
		args = append(args, id)
	}
	return append(clauses, column+" IN ("+strings.TrimSuffix(strings.Repeat("?,", len(s.ids)), ",")+")"), args
}

type key struct{}

func WithScope(ctx context.Context, scope Scope) context.Context {
	return context.WithValue(ctx, key{}, scope)
}

// FromContext is the scope the context carries, the empty set when it
// carries none.
func FromContext(ctx context.Context) Scope { scope, _ := ctx.Value(key{}).(Scope); return scope }

// MarshalJSON writes All as "all" and a set as its list, so neither a missing
// member nor a null reads back as every application.
func (s Scope) MarshalJSON() ([]byte, error) {
	if s.all {
		return []byte(`"all"`), nil
	}
	ids := s.ids
	if ids == nil {
		ids = []string{}
	}
	return json.Marshal(ids)
}

func (s *Scope) UnmarshalJSON(data []byte) error {
	if string(data) == `"all"` {
		*s = All()
		return nil
	}
	var ids []string
	if err := json.Unmarshal(data, &ids); err != nil || ids == nil {
		return fmt.Errorf("a scope is \"all\" or a list of application ids")
	}
	*s = Only(ids...)
	return nil
}
