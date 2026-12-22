package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
)

// Two settings writes that run at the same time must end as one of the two
// orders they could have run in, one after the other: the same errors, the
// same stored settings and revisions, the same audit rows. The test here runs
// two real writers, UpdateScopeSettings on two backends of their own, and
// compares what happens with the same writes run one after the other on
// installations of their own.

// raceScopes is one application with two environments, and the three scopes
// a write can aim at.
type raceScopes struct {
	appID      string
	appName    string
	app        control.SettingsScope
	env1, env2 control.SettingsScope
}

func newRaceScopes(t *testing.T, store control.Store, actor storetest.Actor) raceScopes {
	t.Helper()
	ctx := t.Context()
	app, err := store.CreateApplication(actor.In(ctx), control.Application{Name: "Settings race " + control.NewID("race")})
	if err != nil {
		t.Fatal(err)
	}
	env := func(name string) control.SettingsScope {
		e, err := store.CreateEnvironment(actor.In(ctx), app.ID, control.Environment{Name: name, Kind: "staging"})
		if err != nil {
			t.Fatal(err)
		}
		return control.SettingsScope{ApplicationID: app.ID, EnvironmentID: e.ID}
	}
	return raceScopes{appID: app.ID, appName: app.Name, app: control.SettingsScope{ApplicationID: app.ID}, env1: env("one"), env2: env("two")}
}

// raceWrite is one settings write: where it aims and what it changes, as a
// function of the scopes of the run it is part of.
type raceWrite struct {
	name  string
	scope func(raceScopes) control.SettingsScope
	// revision is what the writer loaded before the race, which for a new
	// application is the same in every run.
	revision string
	patch    control.SettingsPatch
}

func (w raceWrite) run(ctx context.Context, store control.Store, actor storetest.Actor, scopes raceScopes) error {
	patch := w.patch
	patch.ExpectedRevision = w.revision
	_, err := store.UpdateScopeSettings(actor.In(ctx), w.scope(scopes), patch)
	return err
}

// openStoreOn is a Store on a handle of its own on the scratch schema dsn
// reaches.
func openStoreOn(t *testing.T, dsn string) *Store {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return NewStore(db, time.Now)
}

// outcome renders everything the two writes left behind: how each ended, the
// revision and settings of each scope, and the audit rows of the application.
func raceOutcome(t *testing.T, store control.Store, scopes raceScopes, errs [2]error) string {
	t.Helper()
	ended := func(err error) string {
		var conflict control.ConflictError
		switch {
		case err == nil:
			return "ok"
		case errors.As(err, &conflict) && conflict.Field == "/expected_revision":
			return "stale"
		}
		return "failed: " + err.Error()
	}
	out := fmt.Sprintf("first %s, second %s", ended(errs[0]), ended(errs[1]))
	for _, scope := range []control.SettingsScope{scopes.app, scopes.env1, scopes.env2} {
		settings, err := store.ScopeSettings(t.Context(), scope)
		if err != nil {
			t.Fatal(err)
		}
		effective, err := json.Marshal(settings.Effective)
		if err != nil {
			t.Fatal(err)
		}
		out += fmt.Sprintf("\n  revision %s own %v effective %s", settings.Revision, settings.Own.Names(), effective)
	}
	logs := storetest.AuditLogs(t, store, control.AuditFilter{})
	var audited []string
	for _, log := range logs {
		if log.Action == "settings.update" && log.Resource == scopes.appID {
			detail, _ := json.Marshal(log.Details)
			audited = append(audited, normalizeRace(string(detail), scopes))
		}
	}
	slices.Sort(audited)
	return out + fmt.Sprintf("\n  audit %v", audited)
}

// serialOutcomes runs the two writes one after the other, in both orders, each
// order on an installation of its own.
func serialOutcomes(t *testing.T, writes [2]raceWrite) map[string]string {
	t.Helper()
	outcomes := map[string]string{}
	for _, order := range [][2]int{{0, 1}, {1, 0}} {
		store, admin := openScratchStore(t)
		scopes := newRaceScopes(t, store, admin)
		var errs [2]error
		for _, i := range order {
			errs[i] = writes[i].run(t.Context(), store, admin, scopes)
		}
		outcomes[fmt.Sprintf("%d then %d", order[0], order[1])] = raceOutcome(t, store, scopes, errs)
	}
	return outcomes
}

// normalizeRace makes text comparable across runs, which have an application
// name and environment ids of their own.
func normalizeRace(outcome string, scopes raceScopes) string {
	for from, to := range map[string]string{scopes.appName: "<app>", scopes.env1.EnvironmentID: "<env one>", scopes.env2.EnvironmentID: "<env two>"} {
		outcome = strings.ReplaceAll(outcome, from, to)
	}
	return outcome
}

func settingsRaceWrites() map[string]raceWrite {
	enforce, monitor := "enforce", "monitor"
	on, off := true, false
	return map[string]raceWrite{
		"application mode": {"application mode", func(s raceScopes) control.SettingsScope { return s.app }, "0",
			control.SettingsPatch{Hardening: &control.HardeningFields{Mode: &enforce}}},
		"application mode again": {"application mode again", func(s raceScopes) control.SettingsScope { return s.app }, "0",
			control.SettingsPatch{Hardening: &control.HardeningFields{Mode: &monitor, BlockProcessExecution: &off}}},
		"environment one": {"environment one", func(s raceScopes) control.SettingsScope { return s.env1 }, "0.0",
			control.SettingsPatch{Hardening: &control.HardeningFields{BlockReflectionAbuse: &off}}},
		"environment two": {"environment two", func(s raceScopes) control.SettingsScope { return s.env2 }, "0.0",
			control.SettingsPatch{Allowlist: &control.AllowlistFields{Enabled: &on}}},
	}
}

// The race scenarios: which two writes race.
var settingsRaces = []struct {
	name        string
	first, next string
}{
	{"two writes of one scope", "application mode", "application mode again"},
	{"application and environment", "application mode", "environment one"},
	{"two environments of one application", "environment one", "environment two"},
}

// Nothing says which writer comes first. Whichever does, the two end as one
// of the two serial orders: repeated on fresh applications, no
// run may end any other way.
func TestPostgresSettingsWritesOfOneApplicationEndAsOneOfTheirSerialOrders(t *testing.T) {
	writes := settingsRaceWrites()
	dsn, admin := seededScratchSchema(t)
	setup := openStoreOn(t, dsn)
	for _, race := range settingsRaces {
		t.Run(race.name, func(t *testing.T) {
			pair := [2]raceWrite{writes[race.first], writes[race.next]}
			allowed := serialOutcomes(t, pair)
			first, _ := pinnedStore(t, setup, time.Now)
			second, _ := pinnedStore(t, setup, time.Now)
			seen := map[string]int{}
			for range 25 {
				scopes := newRaceScopes(t, setup, admin)
				var errs [2]error
				var ready, done sync.WaitGroup
				release := make(chan struct{})
				for i, store := range []*Store{first, second} {
					ready.Add(1)
					done.Add(1)
					go func() {
						defer done.Done()
						ready.Done()
						<-release
						errs[i] = pair[i].run(t.Context(), store, admin, scopes)
					}()
				}
				ready.Wait()
				close(release)
				done.Wait()
				got := raceOutcome(t, setup, scopes, errs)
				matched := ""
				for order, want := range allowed {
					if got == want {
						matched = order
					}
				}
				if matched == "" {
					t.Fatalf("the race ended in neither serial order\nrace:\n%s\nfirst then second:\n%s\nsecond then first:\n%s", got, allowed["0 then 1"], allowed["1 then 0"])
				}
				seen[matched]++
			}
			t.Logf("%s: ended as %v", race.name, seen)
		})
	}
}
