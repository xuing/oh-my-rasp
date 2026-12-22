package postgres

// Generator for the settings upgrade golden file. It runs only in an export of
// the tree before the settings slice (aad5950f), where the legacy
// application_settings table and its resolver still exist.

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
)

type goldenCase struct {
	Name        string                     `json:"name"`
	Application map[string]json.RawMessage `json:"application"`
	Environment map[string]json.RawMessage `json:"environment"`
	Skipped     []string                   `json:"skipped,omitempty"`
	Before      map[string]any             `json:"before,omitempty"`
}

func TestGenerateSettingsUpgradeGolden(t *testing.T) {
	// The export root holds cases.json; the test runs in api/internal/storage/postgres.
	in, out := "../../../../cases.json", "../../../../golden.json"
	body, err := os.ReadFile(in)
	if err != nil {
		t.Skip("no cases.json in the export root")
	}
	var cases []goldenCase
	if err := json.Unmarshal(body, &cases); err != nil {
		t.Fatal(err)
	}
	db := openScratchDB(t)
	ctx := t.Context()
	store := NewStore(db, time.Now).WithBootstrapAdmin("admin@ohmyrasp.local", integrationAdminPassword, "Default Admin")
	if err := store.EnsureSeedData(ctx); err != nil {
		t.Fatal(err)
	}
	session, _, err := store.Login(ctx, "admin@ohmyrasp.local", integrationAdminPassword)
	if err != nil {
		t.Fatal(err)
	}
	var policies []string
	for i := range cases {
		c := &cases[i]
		app, err := store.CreateApplication(session.UserID.In(ctx), control.Application{Name: fmt.Sprintf("golden %d", i)})
		if err != nil {
			t.Fatal(err)
		}
		env, err := store.CreateEnvironment(session.UserID.In(ctx), app.ID, control.Environment{Name: "env", Kind: "test"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, `DELETE FROM application_settings WHERE application_id = $1`, app.ID); err != nil {
			t.Fatal(err)
		}
		insert := func(envID string, rows map[string]json.RawMessage) {
			for key, value := range rows {
				if _, err := db.ExecContext(ctx, `INSERT INTO application_settings (application_id, environment_id, key, value) VALUES ($1, NULLIF($2, ''), $3, $4::jsonb)`, app.ID, envID, key, string(value)); err != nil {
					t.Fatalf("%s: %v", c.Name, err)
				}
			}
		}
		insert("", c.Application)
		insert(env.ID, c.Environment)
		appConfig, err := store.ResolveApplicationConfig(ctx, app.ID, "")
		if err != nil {
			t.Fatal(err)
		}
		envConfig, err := store.ResolveApplicationConfig(ctx, app.ID, env.ID)
		if err != nil {
			t.Fatal(err)
		}
		c.Before = map[string]any{"application": appConfig, "environment": envConfig}
		for scope, config := range map[string]control.ApplicationConfig{"application": appConfig, "environment": envConfig} {
			wire, err := json.Marshal(config)
			if err != nil {
				t.Fatal(err)
			}
			policies = append(policies, fmt.Sprintf("%d/%s\t{\"version\":1,\"status\":\"active\",\"rules\":[],\"config\":%s}\n", i, scope, wire))
		}
	}
	encoded, err := json.MarshalIndent(cases, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, append(encoded, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	slices.Sort(policies) // map order above is random; the files must be reproducible
	if err := os.WriteFile("../../../../policies.jsonl", []byte(strings.Join(policies, "")), 0o644); err != nil {
		t.Fatal(err)
	}
}
