package postgres

import (
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/control"
	"github.com/ohmyrasp/control-plane/internal/control/storetest"
	"golang.org/x/crypto/bcrypt"
)

// personHistory is what a serial order of the five operations on one account
// leaves behind: how the requests that can be refused ended, the password
// that signs in, whether the account is disabled and which sessions are live.
type personHistory struct {
	changeOwn, signIn string
	reset, disable    string
	password          string
	disabled          bool
	ownSession        bool
	leavingSession    bool
	signInSession     bool
}

// serialHistory runs the operations one after another, each atomically, on an
// account that starts with its original password, enabled and signed in twice.
// The administrator prepared the reset and the disable against the account as
// it was before any of them ran, so each is refused as stale once another
// edit of the account (a password change included) has landed.
func serialHistory(order []string) personHistory {
	h := personHistory{password: "original", ownSession: true, leavingSession: true}
	revised := false
	for _, operation := range order {
		switch operation {
		case "change own password":
			if h.disabled || !h.ownSession {
				h.changeOwn = "unauthorized"
				continue
			}
			h.changeOwn, h.password = "done", "own"
			h.leavingSession, h.signInSession = false, false
			revised = true
		case "reset":
			if revised {
				h.reset = "stale"
				continue
			}
			h.reset, h.password = "done", "reset"
			h.ownSession, h.leavingSession, h.signInSession = false, false, false
			revised = true
		case "disable":
			if revised {
				h.disable = "stale"
				continue
			}
			h.disable, h.disabled = "done", true
			h.ownSession, h.leavingSession, h.signInSession = false, false, false
			revised = true
		case "sign in":
			if h.password != "original" || h.disabled {
				h.signIn = "refused"
				continue
			}
			h.signIn, h.signInSession = "done", true
		case "logout":
			h.leavingSession = false
		}
	}
	return h
}

func permutations(items []string) [][]string {
	if len(items) <= 1 {
		return [][]string{slices.Clone(items)}
	}
	var all [][]string
	for i, first := range items {
		rest := slices.Concat(items[:i], items[i+1:])
		for _, tail := range permutations(rest) {
			all = append(all, append([]string{first}, tail...))
		}
	}
	return all
}

func auditCount(t *testing.T, store *Store, where string, args ...any) int {
	t.Helper()
	return countRows(t, store, `SELECT count(*) FROM audit_logs WHERE `+where, args...)
}

func sessionIsLive(t *testing.T, store *Store, token string) bool {
	t.Helper()
	return countRows(t, store, `SELECT count(*) FROM sessions WHERE token_hash = $1 AND revoked_at IS NULL`, hashSecret(token)) == 1
}

// Credential changes, revocations, sign-ins, logouts and privilege changes on
// the same accounts finish without a deadlock and leave what some serial order
// of them leaves. Every operation runs on a backend of its own and is proven
// to be queued behind the installation lock before it is released, so the
// operations really overlap; the order they start in, and with it the order
// the lock queue serves them, differs from round to round. Each has valid
// input and a session of its own, so none is refused for another reason: a
// refusal must be the one a serial order gives.
func TestPostgresUserLocksNeverDeadlock(t *testing.T) {
	store, admin := openScratchStore(t)
	ctx := t.Context()
	boss := storetest.NewUser(t, store, admin, []control.Role{control.RoleAdmin}, storetest.AllApplications)
	bossActor := storetest.SignIn(t, store, boss.Email, storetest.InitialPassword)
	yes := true
	candidates := map[string]string{"original": storetest.InitialPassword, "own": "changed-password", "reset": "reset-password"}
	// possibleHistories are the histories of every serial order of the operations.
	possibleHistories := func(names []string) map[personHistory]bool {
		possible := map[personHistory]bool{}
		for _, order := range permutations(names) {
			possible[serialHistory(order)] = true
		}
		return possible
	}

	type operation struct {
		name string
		run  func(w worker) error
	}
	// Reset and disable each end every session, which would hide what the other
	// three operations do to them, so the rounds take turns leaving them out.
	for round := range 12 {
		withReset, withDisable := round%4 < 2, round%4%2 == 0
		person := storetest.NewUser(t, store, admin, []control.Role{control.RoleViewer}, storetest.AllApplications)
		own := storetest.SignIn(t, store, person.Email, storetest.InitialPassword)
		leaving := storetest.SignIn(t, store, person.Email, storetest.InitialPassword)
		bossLeaving := storetest.SignIn(t, store, boss.Email, storetest.InitialPassword)
		newName := "Boss " + control.NewID("n")
		var signedIn control.Session

		operations := []operation{
			{"change own password", func(w worker) error {
				return w.ChangeOwnPassword(own.In(ctx), storetest.InitialPassword, candidates["own"])
			}},
			{"sign in", func(w worker) (err error) {
				signedIn, _, err = w.Login(ctx, person.Email, storetest.InitialPassword)
				return err
			}},
			{"logout", func(w worker) error { return w.Logout(ctx, leaving.SessionToken) }},
			// An administrator editing their own record, changing their own
			// password and signing another session out: all on the same row.
			{"rename self", func(w worker) error {
				_, err := storetest.EditUser(bossActor.In(ctx), w, boss.ID, control.UserPatch{Name: &newName})
				return err
			}},
			{"change own password as administrator", func(w worker) error {
				return w.ChangeOwnPassword(bossActor.In(ctx), storetest.InitialPassword, storetest.InitialPassword)
			}},
			{"logout as administrator", func(w worker) error { return w.Logout(ctx, bossLeaving.SessionToken) }},
		}
		personOperations := []string{"change own password", "sign in", "logout"}
		if withReset {
			operations = append(operations, operation{"reset", func(w worker) error { return storetest.ResetPassword(admin.In(ctx), w, person.ID, candidates["reset"]) }})
			personOperations = append(personOperations, "reset")
		}
		if withDisable {
			operations = append(operations, operation{"disable", func(w worker) error {
				_, err := storetest.EditUser(admin.In(ctx), w, person.ID, control.UserPatch{Disabled: &yes})
				return err
			}})
			personOperations = append(personOperations, "disable")
		}
		workers := make([]worker, len(operations))
		for i := range workers {
			workers[i] = newWorker(t, store)
		}
		auditEntries := []struct{ what, action, column, id string }{
			{"person password change", "user.password_change", "resource", person.ID},
			{"person reset", "user.password_reset", "resource", person.ID},
			{"person update", "user.update", "resource", person.ID},
			{"person sign-in", "auth.login", "actor_id", person.ID},
			{"person logout", "auth.logout", "actor_id", person.ID},
			{"boss password change", "user.password_change", "resource", boss.ID},
			{"boss update", "user.update", "resource", boss.ID},
			{"boss logout", "auth.logout", "actor_id", boss.ID},
		}
		countAudit := func(action, column, id string) int {
			return auditCount(t, store, fmt.Sprintf(`action = '%s' AND %s = $1`, action, column), id)
		}
		auditBefore := map[string]int{}
		for _, e := range auditEntries {
			auditBefore[e.what] = countAudit(e.action, e.column, e.id)
		}

		gate := holdInstallation(t, store)
		results := make([]chan error, len(operations))
		for _, i := range rand.New(rand.NewPCG(uint64(round), 7)).Perm(len(operations)) {
			results[i] = pending(func() error { return operations[i].run(workers[i]) })
			requireBlocked(t, store, fmt.Sprintf("round %d: %s", round, operations[i].name), gate, workers[i], results[i])
		}
		if err := gate.tx.Commit(); err != nil {
			t.Fatal(err)
		}
		errs := map[string]error{}
		for i, operation := range operations {
			errs[operation.name] = requireFinished(t, fmt.Sprintf("round %d: %s", round, operation.name), results[i])
		}

		// The administrator's operations complete, but for an edit refused
		// because another edit of the same account landed first.
		for _, name := range []string{"change own password as administrator", "logout as administrator", "logout"} {
			if err := errs[name]; err != nil {
				t.Fatalf("round %d: %s must always complete, got %v", round, name, err)
			}
		}
		edited := func(name string) string {
			switch err := errs[name]; {
			case err == nil:
				return "done"
			case errors.Is(err, control.ErrConflict):
				return "stale"
			default:
				t.Fatalf("round %d: %s ended with %v, which no serial order produces", round, name, err)
				return ""
			}
		}
		got := personHistory{
			ownSession:     sessionIsLive(t, store, own.SessionToken),
			leavingSession: sessionIsLive(t, store, leaving.SessionToken),
			signInSession:  errs["sign in"] == nil && sessionIsLive(t, store, signedIn.Token),
		}
		switch err := errs["change own password"]; {
		case err == nil:
			got.changeOwn = "done"
		case errors.Is(err, control.ErrUnauthorized):
			got.changeOwn = "unauthorized"
		default:
			t.Fatalf("round %d: change own password ended with %v, which no serial order produces", round, err)
		}
		switch err := errs["sign in"]; {
		case err == nil:
			got.signIn = "done"
		case errors.Is(err, control.ErrInvalidCredentials):
			got.signIn = "refused"
		default:
			t.Fatalf("round %d: sign in ended with %v, which no serial order produces", round, err)
		}
		if withReset {
			got.reset = edited("reset")
		}
		if withDisable {
			got.disable = edited("disable")
		}
		var hash string
		var disabled sql.NullTime
		if err := store.db.QueryRowContext(ctx, `SELECT password_hash, disabled_at FROM users WHERE id = $1`, person.ID).Scan(&hash, &disabled); err != nil {
			t.Fatal(err)
		}
		got.disabled = disabled.Valid
		for name, password := range candidates {
			if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil {
				got.password = name
			}
		}
		if possible := possibleHistories(personOperations); !possible[got] {
			t.Fatalf("round %d: the account ended as %+v, which no serial order of %v leaves; the possible ones are:\n%v", round, got, personOperations, slices.Collect(maps.Keys(possible)))
		}

		// Each operation's effect on the audit log matches how it ended.
		wantAudit := map[string]int{
			"person password change": b2i(got.changeOwn == "done"),
			"person reset":           b2i(got.reset == "done"),
			"person update":          b2i(got.disable == "done"),
			"person sign-in":         b2i(got.signIn == "done"),
			"person logout":          1,
			"boss password change":   1,
			"boss update":            b2i(edited("rename self") == "done"),
			"boss logout":            1,
		}
		for _, e := range auditEntries {
			if recorded := countAudit(e.action, e.column, e.id) - auditBefore[e.what]; recorded != wantAudit[e.what] {
				t.Fatalf("round %d: %s recorded %d audit entries, want %d", round, e.what, recorded, wantAudit[e.what])
			}
		}

		// The administrator's own account: renamed unless their password
		// change landed first, and the signed-out session gone while the
		// current one is kept.
		var name string
		if err := store.db.QueryRowContext(ctx, `SELECT name FROM users WHERE id = $1`, boss.ID).Scan(&name); err != nil || (name == newName) != (edited("rename self") == "done") {
			t.Fatalf("round %d: the administrator's rename ended %s and the name is %q (%v)", round, edited("rename self"), name, err)
		}
		if !sessionIsLive(t, store, bossActor.SessionToken) || sessionIsLive(t, store, bossLeaving.SessionToken) {
			t.Fatalf("round %d: the administrator keeps the session that changed the password and loses the one that signed out", round)
		}
	}
}

func b2i(ok bool) int {
	if ok {
		return 1
	}
	return 0
}
