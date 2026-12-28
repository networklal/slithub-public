// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package adminflagtest holds the accounts, barriers and snapshots of the last-administrator tests (contract X17f
// section 6 b). Only tests import it.
package adminflagtest

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_erasure_model "gitea.dev/models/slithub/erasure"
	slithub_recovery_model "gitea.dev/models/slithub/recovery"
	slithub_scim_model "gitea.dev/models/slithub/scim"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"
	repo_service "gitea.dev/services/repository"
	"gitea.dev/services/slithub/adminflag"
	user_service "gitea.dev/services/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// Bound ends every wait.
	Bound = 10 * time.Second
	// stillWaiting is how long a call must not return to count as waiting for the lock.
	stillWaiting = 300 * time.Millisecond
)

// counted are the events whose number every test states exactly.
var counted = []string{
	"erasure_submit", "erasure_fail", "erasure_complete", "erasure_cancel", "org_owner_takeover",
	"user_demote", "user_promote", "user:delete", "user:status:admin",
}

// running holds one channel for each call that Go started; the channel is closed when the call has ended.
var running []<-chan struct{}

// Reset loads the fixtures, takes the flag from every fixture administrator and empties the tables that the fixtures
// do not cover, now and after the test, because a row left behind would name a later test's user. The test gets an
// empty repository folder of its own, because a later test creates the same repository again. Its end waits for every
// call of Go, because a call left behind would write its events into a later test.
func Reset(t *testing.T) {
	t.Helper()
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.RepoRootPath, t.TempDir()))
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	t.Cleanup(test.MockVariableValue(&setting.Service.NoReplyAddress, "noreply.example.org"))
	t.Cleanup(test.MockVariableValue(&setting.Admin.DisableRegularOrgCreation, false))
	empty := func(ctx context.Context) error {
		for _, bean := range []any{
			new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor),
			new(slithub_audit_model.Redaction), new(slithub_recovery_model.Setup), new(slithub_recovery_model.Code),
			new(slithub_erasure_model.Request), new(slithub_erasure_model.PurgeHold), new(slithub_erasure_model.ErasedEmail),
			new(slithub_scim_model.Mapping),
		} {
			if _, err := db.GetEngine(ctx).Where("1=1").Delete(bean); err != nil {
				return err
			}
		}
		return db.Insert(ctx, &slithub_audit_model.ChainHead{ID: 1})
	}
	require.NoError(t, empty(t.Context()))
	ctx := context.WithoutCancel(t.Context())
	t.Cleanup(func() { assert.NoError(t, empty(ctx)) })
	t.Cleanup(func() { // runs before the one above
		started := running
		running = nil
		for _, ended := range started {
			Wait(t, ended, "a call that the test started")
		}
	})
	_, err := db.GetEngine(t.Context()).Where("is_admin = ?", true).Cols("is_admin").Update(&user_model.User{IsAdmin: false})
	require.NoError(t, err)
}

// Account creates an active account with a random password.
func Account(t *testing.T, name string, admin bool) *user_model.User {
	t.Helper()
	u := &user_model.User{Name: name, Email: name + "@example.com", Passwd: util.CryptoRandomString(24), IsAdmin: admin}
	require.NoError(t, user_model.CreateUser(t.Context(), u, &user_model.Meta{}, &user_model.CreateUserOverwriteOptions{
		IsActive: optional.Some(true), IsRestricted: optional.Some(false), AllowCreateOrganization: optional.Some(true),
	}))
	return Reload(t, u.ID)
}

// Setup creates the setup account acme_admin with its row and one unused recovery code.
func Setup(t *testing.T) *user_model.User {
	t.Helper()
	u := Account(t, "acme_admin", true)
	require.NoError(t, slithub_recovery_model.InsertSetup(t.Context(), &slithub_recovery_model.Setup{Shortcode: "acme", UserID: u.ID}))
	require.NoError(t, slithub_recovery_model.ReplaceCodes(t.Context(), u.ID, []string{util.CryptoRandomString(16)}))
	return u
}

// SetCols writes columns of an account directly: the input of a rule, never the result that a test judges.
func SetCols(t *testing.T, id int64, u *user_model.User, cols ...string) {
	t.Helper()
	_, err := db.GetEngine(t.Context()).ID(id).Cols(cols...).Update(u)
	require.NoError(t, err)
}

// DirectorySource inserts a sign-in source whose filter controls the administrator flag.
func DirectorySource(t *testing.T, name string) int64 {
	t.Helper()
	_, err := db.GetEngine(t.Context()).Exec("INSERT INTO login_source (type, name, is_active, is_sync_enabled, two_factor_policy, cfg, created_unix, updated_unix) VALUES (?, ?, ?, ?, '', ?, 0, 0)",
		int(auth_model.LDAP), name, true, false, `{"AdminFilter":"(uid=admin)"}`)
	require.NoError(t, err)
	var id int64
	_, err = db.GetEngine(t.Context()).Table("login_source").Where("name = ?", name).Cols("id").Get(&id)
	require.NoError(t, err)
	return id
}

// Promote, Demote and SyncDemote change the flag as a person or a directory sync does.
func Promote(ctx context.Context, u *user_model.User) error {
	return user_service.UpdateUser(ctx, u, &user_service.UpdateOptions{IsAdmin: user_service.UpdateOptionFieldFromValue(true)})
}

func Demote(ctx context.Context, u *user_model.User) error {
	return user_service.UpdateUser(ctx, u, &user_service.UpdateOptions{IsAdmin: user_service.UpdateOptionFieldFromValue(false)})
}

func SyncDemote(ctx context.Context, u *user_model.User) error {
	return user_service.UpdateUser(ctx, u, &user_service.UpdateOptions{IsAdmin: user_service.UpdateOptionFieldFromSync(false)})
}

// Deactivate makes the account inactive as an administrator or a directory does.
func Deactivate(ctx context.Context, u *user_model.User) error {
	return user_service.UpdateUser(ctx, u, &user_service.UpdateOptions{IsActive: optional.Some(false)})
}

// Removal is one way to take away an administrator.
type Removal struct {
	Name string
	Call func(ctx context.Context, u *user_model.User) error
	Tx   bool // one transaction: Retry may repeat it
	Skip bool // the last administrator gives no error, the call changes nothing
	Own  bool // the target may own a repository and an organisation; without it another rule could refuse the call
}

// Removals lists every way.
var Removals = []Removal{
	{Name: "manual demotion", Call: Demote, Tx: true, Own: true},
	{Name: "sync demotion", Call: SyncDemote, Tx: true, Own: true, Skip: true},
	{Name: "plain deletion", Call: func(ctx context.Context, u *user_model.User) error { return user_service.DeleteUser(ctx, u, false) }, Tx: true},
	{Name: "purge", Call: func(ctx context.Context, u *user_model.User) error { return user_service.DeleteUser(ctx, u, true) }, Own: true},
}

// RefusesAll checks that no removal takes away uid and that nothing of the account changes. The account owns nothing
// before; the last removal, the purge, meets a repository and an organisation.
func RefusesAll(t *testing.T, uid int64) {
	t.Helper()
	for _, r := range Removals {
		if r.Name == "purge" {
			Own(t, Reload(t, uid))
		}
		before := Read(t, uid)
		err := r.Call(t.Context(), Reload(t, uid))
		if r.Skip {
			require.NoError(t, err, r.Name)
		} else {
			Refused(t, err, uid, r.Name)
		}
		Unchanged(t, uid, before, "a refused "+r.Name)
	}
}

// Own gives u a repository with one issue and an organisation that u owns alone.
func Own(t *testing.T, u *user_model.User) (*repo_model.Repository, *organization.Organization) {
	t.Helper()
	repo, err := repo_service.CreateRepositoryDirectly(t.Context(), u, u, repo_service.CreateRepoOptions{Name: "kept"}, true)
	require.NoError(t, err)
	require.NoError(t, db.Insert(t.Context(), &issues_model.Issue{RepoID: repo.ID, PosterID: u.ID, Index: 1, Title: "kept"}))
	org := &organization.Organization{Name: "org-" + u.Name}
	require.NoError(t, organization.CreateOrganization(t.Context(), org, u))
	return repo, org
}

// Reload reads the account again.
func Reload(t *testing.T, id int64) *user_model.User {
	t.Helper()
	u, err := user_model.GetUserByID(t.Context(), id)
	require.NoError(t, err)
	return u
}

// Copy returns the account as it is loaded now, for a call that must not see the changes of another goroutine.
func Copy(u *user_model.User) *user_model.User {
	c := *u
	return &c
}

// Gone reports whether the account was deleted.
func Gone(t *testing.T, id int64) bool {
	t.Helper()
	_, err := user_model.GetUserByID(t.Context(), id)
	if err != nil {
		require.True(t, user_model.IsErrUserNotExist(err), "%v", err)
	}
	return err != nil
}

// Requests lists the deletion requests of the account, oldest first.
func Requests(t *testing.T, id int64) []*slithub_erasure_model.Request {
	t.Helper()
	list, err := slithub_erasure_model.AccountRequests(t.Context(), id)
	require.NoError(t, err)
	return list
}

// Holds counts the purge holds of the account.
func Holds(t *testing.T, id int64) int64 {
	t.Helper()
	n, err := db.GetEngine(t.Context()).Where("user_id = ?", id).Count(new(slithub_erasure_model.PurgeHold))
	require.NoError(t, err)
	return n
}

// Events checks the number of every counted event; an event that want does not name must not exist.
func Events(t *testing.T, want map[string]int64) {
	t.Helper()
	for _, action := range counted {
		n, err := db.GetEngine(t.Context()).Where("action = ?", action).Count(new(audit_model.Event))
		require.NoError(t, err)
		assert.Equal(t, want[action], n, "events %s", action)
	}
}

// EventsOf lists the events of one action, oldest first.
func EventsOf(t *testing.T, action audit_model.Action) (list []*audit_model.Event) {
	t.Helper()
	require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", string(action)).Asc("id").Find(&list))
	return list
}

// BreakAudit deletes the head row of the audit chain, so no event can be written until repair puts it back.
func BreakAudit(t *testing.T) (repair func()) {
	t.Helper()
	head := new(slithub_audit_model.ChainHead)
	has, err := db.GetEngine(t.Context()).ID(1).Get(head)
	require.NoError(t, err)
	require.True(t, has)
	_, err = db.GetEngine(t.Context()).ID(1).Delete(new(slithub_audit_model.ChainHead))
	require.NoError(t, err)
	return func() {
		t.Helper()
		require.NoError(t, db.Insert(t.Context(), head))
	}
}

// RefuseEvent makes the database refuse every new event of action until allow is called or the test ends. With an
// ending only the events whose message has that ending are refused: "/crew." for the member events of the team crew.
// Every other event can still be written, so one that outlives the change it belongs to is seen.
func RefuseEvent(t *testing.T, action audit_model.Action, ending string) (allow func()) {
	t.Helper()
	trigger := "CREATE TRIGGER x17f_refuse_event BEFORE INSERT ON audit_event FOR EACH ROW WHEN (NEW.action = '" + string(action) +
		"' AND NEW.message LIKE '%" + ending + "') "
	create := []string{trigger + "BEGIN SELECT RAISE(ABORT, 'x17f stop'); END"}
	drop := "DROP TRIGGER x17f_refuse_event"
	if setting.Database.Type.IsPostgreSQL() {
		create = []string{
			"CREATE FUNCTION x17f_refuse_event() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'x17f stop'; END $$",
			trigger + "EXECUTE FUNCTION x17f_refuse_event()",
		}
		drop = "DROP FUNCTION x17f_refuse_event() CASCADE" // with its trigger
	}
	ctx := context.WithoutCancel(t.Context())
	for _, sql := range create {
		_, err := db.GetEngine(ctx).Exec(sql)
		require.NoError(t, err)
	}
	dropped := false
	allow = func() {
		t.Helper()
		if dropped {
			return
		}
		dropped = true
		_, err := db.GetEngine(ctx).Exec(drop)
		assert.NoError(t, err)
	}
	t.Cleanup(allow)
	return allow
}

// AllEvents lists every event, oldest first.
func AllEvents(t *testing.T) (list []*audit_model.Event) {
	t.Helper()
	require.NoError(t, db.GetEngine(t.Context()).Asc("id").Find(&list))
	return list
}

// Refused checks that err is the bare last-administrator error of uid.
func Refused(t *testing.T, err error, uid int64, what string) {
	t.Helper()
	assert.Equal(t, user_model.ErrDeleteLastAdminUser{UID: uid}, err, "%s must be refused for the last administrator", what)
}

// State is what the database holds about one account.
type State map[string]any

func read(ctx context.Context, uid int64) (State, error) {
	s := State{}
	for _, q := range []struct {
		name, where string
		rows        any
	}{
		{"account", "id = ?", new([]*user_model.User)},
		{"addresses", "uid = ?", new([]*user_model.EmailAddress)},
		{"access tokens", "uid = ?", new([]*auth_model.AccessToken)},
		{"sign-in tokens", "user_id = ?", new([]*auth_model.AuthToken)},
		{"organisation memberships", "uid = ?", new([]*organization.OrgUser)},
		{"team memberships", "uid = ?", new([]*organization.TeamUser)},
		{"watches", "user_id = ?", new([]*repo_model.Watch)},
		{"repositories", "owner_id = ?", new([]*repo_model.Repository)},
		{"issues", "poster_id = ?", new([]*issues_model.Issue)},
		{"deletion requests", "user_id = ?", new([]*slithub_erasure_model.Request)},
		{"purge holds", "user_id = ?", new([]*slithub_erasure_model.PurgeHold)},
		{"audit events", "scope_type = '" + string(audit_model.ScopeUser) + "' AND scope_id = ?", new([]*audit_model.Event)},
	} {
		if err := db.GetEngine(ctx).Where(q.where, uid).Asc("id").Find(q.rows); err != nil {
			return nil, fmt.Errorf("%s: %w", q.name, err)
		}
		s[q.name] = q.rows
	}
	return s, nil
}

// Read takes the state of the account.
func Read(t *testing.T, uid int64) State {
	t.Helper()
	s, err := read(t.Context(), uid)
	require.NoError(t, err)
	return s
}

// Unchanged compares the account with before. A difference is reported by name only, so no hash reaches the output.
func Unchanged(t *testing.T, uid int64, before State, what string) {
	t.Helper()
	for name, now := range Read(t, uid) {
		assert.True(t, reflect.DeepEqual(before[name], now), "%s changed: %s", what, name)
	}
}

// Retry calls a product function that is one transaction. SQLite may answer busy (precedent
// services/slithub/signin/lockout_test.go): such a call is repeated after a fresh read of uid shows no change.
func Retry(ctx context.Context, uid int64, call func() error) error {
	for end := time.Now().Add(Bound); ; time.Sleep(10 * time.Millisecond) {
		before, err := read(ctx, uid)
		if err != nil {
			return err
		}
		err = call()
		if err == nil || !setting.Database.Type.IsSQLite3() || time.Now().After(end) {
			return err
		}
		if text := strings.ToLower(err.Error()); !strings.Contains(text, "locked") && !strings.Contains(text, "busy") {
			return err
		}
		if now, rerr := read(ctx, uid); rerr != nil || !reflect.DeepEqual(before, now) {
			return fmt.Errorf("a busy call is not repeated, the account changed: %w", errors.Join(err, rerr))
		}
	}
}

// Go starts call in its own goroutine. Only the goroutine of the test may use it.
func Go(call func() error) <-chan error {
	done, ended := make(chan error, 1), make(chan struct{})
	running = append(running, ended)
	go func() {
		defer close(ended)
		done <- call()
	}()
	return done
}

// Wait returns the next value of ch, or ends the test after the bound.
func Wait[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(Bound):
		require.FailNow(t, "no end within the bound", what)
		panic("unreachable")
	}
}

// Hold starts a transaction that takes the administrator lock and runs change (nil: nothing). It returns when the
// change is written and not committed; commit ends the transaction.
func Hold(t *testing.T, change func(ctx context.Context) error) (commit func()) {
	t.Helper()
	ready, release := make(chan struct{}), make(chan struct{})
	done := Go(func() error {
		return db.WithTx(t.Context(), func(ctx context.Context) error {
			if err := adminflag.Lock(ctx); err != nil {
				return err
			}
			if change != nil {
				if err := change(ctx); err != nil {
					return err
				}
			}
			close(ready)
			<-release
			return nil
		})
	})
	select {
	case <-ready:
	case err := <-done:
		require.FailNow(t, "the holding transaction ended early", "%v", err)
	case <-time.After(Bound):
		close(release)
		require.FailNow(t, "the holding transaction did not start")
	}
	released := false
	t.Cleanup(func() {
		if !released { // a failed test must not leave the lock behind
			close(release)
			<-done
		}
	})
	return func() {
		t.Helper()
		released = true
		close(release)
		require.NoError(t, Wait(t, done, "the holding transaction"))
	}
}

// Waiting checks that the call behind done has not returned yet.
func Waiting(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		require.FailNow(t, "the call did not wait for the administrator lock", "%v", err)
	case <-time.After(stillWaiting):
	}
}

// Behind starts call while another transaction holds the lock with change written, checks that call waits, commits
// change and returns the result of call.
func Behind(t *testing.T, change func(ctx context.Context) error, call func() error) error {
	t.Helper()
	commit := Hold(t, change)
	done := Go(call)
	Waiting(t, done)
	commit()
	return Wait(t, done, "the waiting call")
}

// Together starts the calls in order while the lock is held, checks that each waits, releases the lock and returns
// the results in the same order.
func Together(t *testing.T, calls ...func() error) []error {
	t.Helper()
	commit := Hold(t, nil)
	done := make([]<-chan error, len(calls))
	for i, call := range calls {
		done[i] = Go(call)
		Waiting(t, done[i])
	}
	commit()
	errs := make([]error, len(calls))
	for i := range calls {
		errs[i] = Wait(t, done[i], fmt.Sprintf("call %d", i+1))
	}
	return errs
}
