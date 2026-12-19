package migrations

import (
	"database/sql"
	"slices"
	"strings"
	"testing"
)

// upgradeAcross applies every migration before the one named by suffix, runs
// seed against that schema, and then applies the rest.
func upgradeAcross(t *testing.T, suffix string, seed string) *sql.Conn {
	t.Helper()
	all, err := List(Postgres)
	if err != nil {
		t.Fatal(err)
	}
	at := slices.IndexFunc(all, func(m Migration) bool { return strings.HasSuffix(m.Name, suffix) })
	if at < 0 {
		t.Fatalf("migration %s not found", suffix)
	}
	conn := scratchConn(t)
	ctx := t.Context()
	if err := applyPostgresMigrations(ctx, conn, all[:at]); err != nil {
		t.Fatalf("apply the migrations before %s: %v", suffix, err)
	}
	if _, err := conn.ExecContext(ctx, seed); err != nil {
		t.Fatalf("seed an installation from before %s: %v", suffix, err)
	}
	if err := applyPostgresMigrations(ctx, conn, all); err != nil {
		t.Fatalf("apply %s: %v", suffix, err)
	}
	return conn
}

// Entries written before audit entries recorded their actor are given the
// kind, email and name the log and the users table still know, and an
// entry's actor no longer depends on the user existing.
func TestUpgradeRecordsTheActorsOfExistingAuditEntries(t *testing.T) {
	conn := upgradeAcross(t, "_record_audit_actors.sql", `
		INSERT INTO organizations (id, name) VALUES ('org_default', 'Default Organization');
		INSERT INTO users (id, organization_id, email, name, password_hash)
			VALUES ('usr_ada', 'org_default', 'Ada@Example.test', 'Ada', 'hash');
		INSERT INTO audit_logs (id, actor_id, action, resource, details, created_at) VALUES
			('aud_user',    'usr_ada',  'policy.create',   'pol_1',   '{}', now() - interval '6 hours'),
			('aud_gone',    'usr_gone', 'auth.login',      'session', '{"email":"gone@example.test"}', now() - interval '5 hours'),
			('aud_unknown', 'usr_lost', 'policy.create',   'pol_2',   '{}', now() - interval '4 hours'),
			('aud_agent',   'agent',    'agent.register',  'agt_one', '{}', now() - interval '3 hours'),
			('aud_ingest',  'agt_two',  'dependency.ingest', 'dep_1', '{}', now() - interval '2 hours'),
			('aud_collect', 'collector', 'baseline.ingest', 'bsl_1',  '{}', now() - interval '1 hour'),
			('aud_none',    NULL,       'maintenance.cleanup', 'operational-data', '{}', now())`)
	ctx := t.Context()
	type actor struct{ kind, id, email, name string }
	read := func(entry string) actor {
		t.Helper()
		var a actor
		if err := conn.QueryRowContext(ctx, `SELECT actor_kind, COALESCE(actor_id, ''), COALESCE(actor_email, ''), COALESCE(actor_name, '') FROM audit_logs WHERE id = $1`, entry).
			Scan(&a.kind, &a.id, &a.email, &a.name); err != nil {
			t.Fatalf("read %s: %v", entry, err)
		}
		return a
	}
	for entry, want := range map[string]actor{
		"aud_user":    {"user", "usr_ada", "Ada@Example.test", "Ada"},
		"aud_gone":    {"user", "usr_gone", "gone@example.test", ""},
		"aud_unknown": {"user", "usr_lost", "", ""},
		"aud_agent":   {"agent", "agt_one", "", ""},
		"aud_ingest":  {"agent", "agt_two", "", ""},
		"aud_collect": {"system", "", "", ""},
		"aud_none":    {"system", "", "", ""},
	} {
		if got := read(entry); got != want {
			t.Errorf("%s: got %+v, want %+v", entry, got, want)
		}
	}
	// Deleting the user changes no entry: nothing links to users.
	if _, err := conn.ExecContext(ctx, `DELETE FROM users WHERE id = 'usr_ada'`); err != nil {
		t.Fatalf("delete the user: %v", err)
	}
	if got := read("aud_user"); got.id != "usr_ada" || got.email != "Ada@Example.test" || got.name != "Ada" {
		t.Errorf("expected the entry to survive its user's deletion, got %+v", got)
	}
	// A system actor has no id and every other has one.
	for _, row := range []string{
		`('aud_bad1', 'system', 'usr_x', 'a', 'r')`,
		`('aud_bad2', 'user', NULL, 'a', 'r')`,
		`('aud_bad3', 'robot', 'x', 'a', 'r')`,
	} {
		if _, err := conn.ExecContext(ctx, `INSERT INTO audit_logs (id, actor_kind, actor_id, action, resource) VALUES `+row); err == nil {
			t.Errorf("expected %s to be refused", row)
		}
	}
}

// The settings that were free-form key/value rows become the typed row of
// the organization, keeping what the API would accept: the console's two
// settings, as a person set them, and who set them.
func TestUpgradeConvertsSystemSettingsToTypedColumns(t *testing.T) {
	type settings struct{ url, version, by, email, name string }
	for name, tc := range map[string]struct {
		rows string
		want *settings
	}{
		"values a person set": {`
			INSERT INTO system_settings (key, value, updated_by, updated_at) VALUES
				('server.public_url', '{"url":"HTTPS://Rasp.Example.test/base"}', 'usr_ada', now() - interval '1 hour'),
				('agent.minimum_version', '{"version":"2.1.0-rc.1","enforcement":"warn"}', 'usr_ada', now()),
				('events.retention', '{"attack_days":180}', NULL, now()),
				('policy.canary', '{"default_percent":25}', NULL, now())`,
			&settings{"HTTPS://Rasp.Example.test/base", "2.1.0-rc.1", "usr_ada", "ada@example.test", "Ada"}},
		"the seeded defaults nobody chose": {`
			INSERT INTO system_settings (key, value, updated_by) VALUES
				('server.public_url', '{"url":""}', NULL),
				('agent.minimum_version', '{"version":"1.0.0","enforcement":"warn"}', NULL)`, nil},
		"a minimum someone set to the default": {`
			INSERT INTO system_settings (key, value, updated_by) VALUES
				('agent.minimum_version', '{"version":"1.0.0"}', 'usr_ada')`,
			&settings{"", "1.0.0", "usr_ada", "ada@example.test", "Ada"}},
		"values the API would refuse": {`
			INSERT INTO system_settings (key, value, updated_by) VALUES
				('server.public_url', '{"url":"ftp://rasp.example.test"}', 'usr_ada'),
				('agent.minimum_version', '{"version":"v1.2"}', 'usr_ada')`, nil},
		"nothing at all": {``, nil},
	} {
		t.Run(name, func(t *testing.T) {
			conn := upgradeAcross(t, "_type_system_settings.sql", `
				INSERT INTO organizations (id, name) VALUES ('org_default', 'Default Organization');
				INSERT INTO users (id, organization_id, email, name, password_hash)
					VALUES ('usr_ada', 'org_default', 'ada@example.test', 'Ada', 'hash');`+tc.rows)
			ctx := t.Context()
			var got settings
			err := conn.QueryRowContext(ctx, `
				SELECT COALESCE(public_url, ''), COALESCE(agent_minimum_version, ''), COALESCE(updated_by, ''), COALESCE(updated_by_email, ''), COALESCE(updated_by_name, '')
				FROM organization_settings WHERE organization_id = 'org_default'`).Scan(&got.url, &got.version, &got.by, &got.email, &got.name)
			switch {
			case tc.want == nil && err != sql.ErrNoRows:
				t.Fatalf("expected no row, got %+v (%v)", got, err)
			case tc.want != nil && (err != nil || got != *tc.want):
				t.Fatalf("got %+v (%v), want %+v", got, err, *tc.want)
			}
			var table sql.NullString
			if err := conn.QueryRowContext(ctx, `SELECT to_regclass('system_settings')::text`).Scan(&table); err != nil || table.Valid {
				t.Fatalf("expected the key/value table to be retired, got %v (%v)", table, err)
			}
			// The editor is recorded, not linked: deleting the user keeps it.
			if _, err := conn.ExecContext(ctx, `DELETE FROM users WHERE id = 'usr_ada'`); err != nil {
				t.Fatalf("delete the user: %v", err)
			}
		})
	}
}
