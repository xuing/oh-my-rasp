package migrations

import (
	"database/sql"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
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
			VALUES ('usr_ada', 'org_default', 'Ada@Example.test', 'Ada', 'hash'),
			-- Rows whose ids would name a user if the log looked there: an
			-- agent's entries and the collector's never do.
			('agt_clash', 'org_default', 'clash@example.test', 'Clash', 'hash'),
			('collector', 'org_default', 'collector@example.test', 'Collector', 'hash');
		INSERT INTO audit_logs (id, actor_id, action, resource, details, created_at) VALUES
			('aud_user',    'usr_ada',  'policy.create',   'pol_1',   '{}', now() - interval '6 hours'),
			('aud_gone',    'usr_gone', 'auth.login',      'session', '{"email":"gone@example.test"}', now() - interval '5 hours'),
			('aud_unknown', 'usr_lost', 'policy.create',   'pol_2',   '{}', now() - interval '4 hours'),
			('aud_agent',   'agent',    'agent.register',  'agt_one', '{}', now() - interval '3 hours'),
			('aud_ingest',  'agt_two',  'dependency.ingest', 'dep_1', '{}', now() - interval '2 hours'),
			('aud_collect', 'collector', 'baseline.ingest', 'bsl_1',  '{}', now() - interval '1 hour'),
			('aud_none',    NULL,       'maintenance.cleanup', 'operational-data', '{}', now()),
			('aud_clash',   'agt_clash', 'dependency.ingest', 'dep_2', '{}', now())`)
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
		"aud_clash":   {"agent", "agt_clash", "", ""},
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

// What an installation held before the settings were typed: the bootstrap
// administrator, two people, and the audit entries the API wrote for each change
// to a setting (the old action named the setting's key as its resource). Rows
// are inserted before the audit actors were recorded, as an installation
// upgrading across both migrations has them.
const settingsFixturePrelude = `
	INSERT INTO organizations (id, name) VALUES ('org_default', 'Default Organization');
	INSERT INTO users (id, organization_id, email, name, password_hash) VALUES
		('usr_admin', 'org_default', 'admin@ohmyrasp.local', 'Default Admin', 'hash'),
		('usr_alice', 'org_default', 'alice@example.test', 'Alice', 'hash'),
		('usr_bob',   'org_default', 'bob@example.test',   'Bob',   'hash');`

// upsertAudit is the entry an old API wrote when who set the setting at the
// given time before now.
func upsertAudit(id, who, key, ago string) string {
	return `INSERT INTO audit_logs (id, actor_id, action, resource, details, created_at)
		VALUES ('` + id + `', '` + who + `', 'system_settings.upsert', '` + key + `', '{"key":"` + key + `"}', now() - interval '` + ago + `');`
}

// Settings that were free-form key/value rows become the typed row of the
// organization. An operator's choice is kept when the grammar allows it and
// otherwise set aside where an operator can read it; a seeded default is not a
// choice; and who changed the settings is whoever made the change that is in
// the row.
func TestUpgradeConvertsSystemSettingsToTypedColumns(t *testing.T) {
	type settings struct{ url, version, by, email, name string }
	seeded := `
		INSERT INTO system_settings (key, value, updated_by, updated_at) VALUES
			('server.public_url', '{"url":""}', 'usr_admin', now() - interval '90 days'),
			('agent.minimum_version', '{"version":"1.0.0","enforcement":"warn"}', 'usr_admin', now() - interval '90 days'),
			('events.retention', '{"attack_days":180}', 'usr_admin', now() - interval '90 days'),
			('policy.canary', '{"default_percent":25}', 'usr_admin', now() - interval '90 days');`
	for name, tc := range map[string]struct {
		rows      string
		want      *settings
		recovered map[string]string
	}{
		"the settings a v0.4.0 installation was seeded with": {seeded, nil, nil},
		"a minimum someone set to the default, and then the account was deleted": {`
			INSERT INTO system_settings (key, value, updated_by, updated_at) VALUES
				('agent.minimum_version', '{"version":"1.0.0","enforcement":"warn"}', NULL, now() - interval '1 hour');
			INSERT INTO audit_logs (id, actor_id, action, resource, details, created_at)
				VALUES ('aud_login', 'usr_gone', 'auth.login', 'session', '{"email":"gone@example.test"}', now() - interval '2 days');` +
			upsertAudit("aud_set", "usr_gone", "agent.minimum_version", "1 hour"),
			&settings{"", "1.0.0", "usr_gone", "gone@example.test", ""}, nil},
		"a minimum set to the default by someone still here": {seeded + `
			UPDATE system_settings SET updated_by = 'usr_alice', updated_at = now() WHERE key = 'agent.minimum_version';` +
			upsertAudit("aud_set", "usr_alice", "agent.minimum_version", "1 minute"),
			&settings{"", "1.0.0", "usr_alice", "alice@example.test", "Alice"}, nil},
		"values a person set, with a retired setting they also changed": {`
			INSERT INTO system_settings (key, value, updated_by, updated_at) VALUES
				('server.public_url', '{"url":"HTTPS://Rasp.Example.test/base"}', 'usr_alice', now() - interval '1 hour'),
				('agent.minimum_version', '{"version":"2.1.0-rc.1+build.5","enforcement":"warn"}', 'usr_bob', now()),
				('events.retention', '{"attack_days":30}', 'usr_alice', now() - interval '1 hour'),
				('policy.canary', '{"default_percent":25}', 'usr_admin', now() - interval '90 days');` +
			upsertAudit("aud_1", "usr_alice", "server.public_url", "1 hour") + upsertAudit("aud_2", "usr_bob", "agent.minimum_version", "1 minute") +
			upsertAudit("aud_3", "usr_alice", "events.retention", "1 hour"),
			&settings{"HTTPS://Rasp.Example.test/base", "2.1.0-rc.1+build.5", "usr_bob", "bob@example.test", "Bob"},
			map[string]string{"events.retention": "retired"}},
		"Alice's valid URL and then Bob's minimum, which the grammar refuses": {`
			INSERT INTO system_settings (key, value, updated_by, updated_at) VALUES
				('server.public_url', '{"url":"https://rasp.example.test"}', 'usr_alice', now() - interval '2 hours'),
				('agent.minimum_version', '{"version":"1.2"}', 'usr_bob', now() - interval '1 hour');` +
			upsertAudit("aud_1", "usr_alice", "server.public_url", "2 hours") + upsertAudit("aud_2", "usr_bob", "agent.minimum_version", "1 hour"),
			&settings{"https://rasp.example.test", "", "usr_alice", "alice@example.test", "Alice"},
			map[string]string{"agent.minimum_version": "not_valid"}},
		"a version with the v the first contract allowed": {`
			INSERT INTO system_settings (key, value, updated_by, updated_at) VALUES ('agent.minimum_version', '{"version":"v1.2.3"}', 'usr_alice', now());` +
			upsertAudit("aud_1", "usr_alice", "agent.minimum_version", "1 minute"),
			&settings{"", "1.2.3", "usr_alice", "alice@example.test", "Alice"}, nil},
		"a value changed with no entry to say so": {`
			INSERT INTO system_settings (key, value, updated_by, updated_at) VALUES ('agent.minimum_version', '{"version":"2.0.0"}', 'usr_alice', now());`,
			&settings{"", "2.0.0", "", "", ""}, nil},
		"cleared, which is to say set to nothing": {`
			INSERT INTO system_settings (key, value, updated_by, updated_at) VALUES ('server.public_url', '{"url":""}', 'usr_alice', now());` +
			upsertAudit("aud_1", "usr_alice", "server.public_url", "1 minute"), nil, nil},
		"a port no host has": {`
			INSERT INTO system_settings (key, value, updated_by, updated_at) VALUES ('server.public_url', '{"url":"https://example.test:70000"}', 'usr_alice', now());` +
			upsertAudit("aud_1", "usr_alice", "server.public_url", "1 minute"), nil, map[string]string{"server.public_url": "not_valid"}},
		"a leading zero in a pre-release": {`
			INSERT INTO system_settings (key, value, updated_by, updated_at) VALUES ('agent.minimum_version', '{"version":"1.2.3-01"}', 'usr_alice', now());` +
			upsertAudit("aud_1", "usr_alice", "agent.minimum_version", "1 minute"), nil, map[string]string{"agent.minimum_version": "not_valid"}},
		"an empty pre-release identifier": {`
			INSERT INTO system_settings (key, value, updated_by, updated_at) VALUES ('agent.minimum_version', '{"version":"1.2.3-a..b"}', 'usr_alice', now());` +
			upsertAudit("aud_1", "usr_alice", "agent.minimum_version", "1 minute"), nil, map[string]string{"agent.minimum_version": "not_valid"}},
		"two v prefixes and a scheme that is no http": {`
			INSERT INTO system_settings (key, value, updated_by, updated_at) VALUES
				('agent.minimum_version', '{"version":"vv1.2.3"}', 'usr_alice', now()),
				('server.public_url', '{"url":"ftp://rasp.example.test"}', 'usr_alice', now());` +
			upsertAudit("aud_1", "usr_alice", "agent.minimum_version", "1 minute") + upsertAudit("aud_2", "usr_alice", "server.public_url", "1 minute"),
			nil, map[string]string{"agent.minimum_version": "not_valid", "server.public_url": "not_valid"}},
		"a value that is no object": {`
			INSERT INTO system_settings (key, value, updated_by, updated_at) VALUES ('server.public_url', '"https://rasp.example.test"', 'usr_alice', now());` +
			upsertAudit("aud_1", "usr_alice", "server.public_url", "1 minute"), nil, map[string]string{"server.public_url": "not_valid"}},
		"nothing at all": {``, nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			conn := upgradeAcross(t, "_record_audit_actors.sql", settingsFixturePrelude+tc.rows)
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
			rows, err := conn.QueryContext(ctx, `SELECT key, reason FROM unmigrated_system_settings`)
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			recovered := map[string]string{}
			for rows.Next() {
				var key, reason string
				if err := rows.Scan(&key, &reason); err != nil {
					t.Fatal(err)
				}
				recovered[key] = reason
			}
			if want := tc.recovered; !maps.Equal(recovered, want) && !(len(recovered) == 0 && len(want) == 0) {
				t.Fatalf("expected the values set aside to be %v, got %v", want, recovered)
			}
			var table sql.NullString
			if err := conn.QueryRowContext(ctx, `SELECT to_regclass('system_settings')::text`).Scan(&table); err != nil || table.Valid {
				t.Fatalf("expected the key/value table to be retired, got %v (%v)", table, err)
			}
			// The editor is recorded, not linked: deleting the user keeps it.
			if _, err := conn.ExecContext(ctx, `DELETE FROM users WHERE id IN ('usr_alice', 'usr_bob')`); err != nil {
				t.Fatalf("delete the users: %v", err)
			}
		})
	}
}

// The columns' checks and the API's validators are one grammar written twice.
// Every value of a corpus built to sit on both sides of each rule is held by
// the column exactly when the API accepts it, so nothing the API stores is
// refused by the database and the migration keeps no value the API would not.
func TestSettingColumnChecksAreTheGrammarsTheAPIEnforces(t *testing.T) {
	all, err := List(Postgres)
	if err != nil {
		t.Fatal(err)
	}
	conn := scratchConn(t)
	ctx := t.Context()
	if err := applyPostgresMigrations(ctx, conn, all); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(ctx, `INSERT INTO organizations (id, name) VALUES ('org_default', 'Default Organization'); INSERT INTO organization_settings (organization_id) VALUES ('org_default')`); err != nil {
		t.Fatal(err)
	}
	held := func(column string, value string) bool {
		t.Helper()
		tx, err := conn.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		_, err = tx.ExecContext(ctx, `UPDATE organization_settings SET `+column+` = $1`, value)
		switch {
		case err == nil:
			return true
		case strings.Contains(err.Error(), "SQLSTATE 23514"):
			return false
		}
		t.Fatalf("store %q: %v", value, err)
		return false
	}

	var urls []string
	for _, scheme := range []string{"http", "https", "HTTP", "Https", "ftp", "", "http:", "https:/"} {
		for _, host := range []string{"rasp.example.test", "localhost", "10.0.0.1", "[::1]", "[2001:db8::1]", "[]", "", "a_b.c~d-e", "münchen.test", "host name", "ho\tst",
			"h%41st", "user@host", "user:pw@host", "host\u00a0", "[::1", "::1]", "ex\u3000ample", "日本.test", "ho\u212ast", "host.", ".", "a..b"} {
			for _, port := range []string{"", ":", ":0", ":1", ":80", ":0080", ":65535", ":65536", ":70000", ":99999", ":a", ":-1", ":１２", ":00000", ":8o"} {
				for _, path := range []string{"", "/", "/a/b", "/a b", "/a%20b", "/a%2", "/a%zz", "/é", "/a?b", "/a#b", "?q", "#f", "/a\n", "\n/", "/\u00a0", "/a\x01", "/a;b=c,d",
					"/~user", "/a[b]", "/a|b", `/a\b`, `/"q"`, "/a@b", "//", "/%", "/%41%4a", "/a\u2028"} {
					urls = append(urls, scheme+"://"+host+port+path)
				}
			}
		}
	}
	urls = append(urls, "https://"+strings.Repeat("a", 2040), "https://"+strings.Repeat("a", 2041), "https://x/"+strings.Repeat("é", 10), "rasp.example.test", "")
	// The whole product is too much to send; every 7th keeps each rule in play.
	var checked, accepted int
	for i, value := range urls {
		if i%7 != 0 && !strings.HasPrefix(value, "https://aaa") && !strings.HasSuffix(value, ":65536") && !strings.HasSuffix(value, ":65535") {
			continue
		}
		want := control.SystemSettingsChange{PublicURL: control.SettingChange{Set: &value}}.Normalize() == nil
		if got := held("public_url", value); got != want {
			t.Errorf("public_url %q: the API accepts it: %v, the column holds it: %v", value, want, got)
		}
		checked++
		if want {
			accepted++
		}
	}
	if accepted < 100 || checked-accepted < 100 {
		t.Fatalf("expected the URL corpus to hold values on both sides of the rules, got %d accepted of %d", accepted, checked)
	}

	var versions []string
	for _, core := range []string{"0.0.0", "1.2.3", "10.20.30", "1.2", "1", "1.2.3.4", "01.2.3", "1.02.3", "1.2.03", "v1.2.3", "V1.2.3", " 1.2.3", "1.2.3 ", "1.2.３", "-1.2.3", "1.-2.3", ""} {
		for _, pre := range []string{"", "-", "-a", "-a.b", "-a..b", "-a.", "-.a", "-0", "-00", "-01", "-1.01", "-0.1", "-alpha-1", "-1a", "-a1", "-0a", "-é", "--", "-a_b", "-rc.1", "-x.7.z.92"} {
			for _, build := range []string{"", "+", "+b", "+001", "+a.b", "+a..b", "+a_b", "+é", "+-", "++b"} {
				versions = append(versions, core+pre+build)
			}
		}
	}
	versions = append(versions, "1.2.3-"+strings.Repeat("a", 34), "1.2.3-"+strings.Repeat("a", 35), "1.2.3+"+strings.Repeat("a", 34), "1.2.3-"+strings.Repeat("a", 40))
	checked, accepted = 0, 0
	for _, value := range versions {
		want := control.SystemSettingsChange{AgentMinimumVersion: control.SettingChange{Set: &value}}.Normalize() == nil
		if got := held("agent_minimum_version", value); got != want {
			t.Errorf("agent_minimum_version %q: the API accepts it: %v, the column holds it: %v", value, want, got)
		}
		checked++
		if want {
			accepted++
		}
	}
	if accepted < 100 || checked-accepted < 100 {
		t.Fatalf("expected the version corpus to hold values on both sides of the rules, got %d accepted of %d", accepted, checked)
	}
}
