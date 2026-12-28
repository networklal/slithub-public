// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package scim

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_group_model "gitea.dev/models/slithub/group"
	slithub_scim_model "gitea.dev/models/slithub/scim"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git/gitrepo"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	repo_service "gitea.dev/services/repository"
	"gitea.dev/services/slithub/adminflag/adminflagtest"
	slithub_userrename "gitea.dev/services/slithub/userrename"
	user_service "gitea.dev/services/user"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tests of contract X17g 6 b (SEC-X17g, BR-IAM-03-015), beside the red test in scim_test.go. They rename the
// account of a scene from the old to the new values.
const (
	oldName, oldDir                    = "Ren-Old", "ren-old"
	oldUserName, oldEmail, oldExternal = "Ren.Old", "ren.old@example.org", "x17g-ren-old"
	newUserName, newName, newDir       = "Ren.New", "Ren-New", "ren-new"
	newEmail, newExternal              = "ren.new@example.org", "x17g-ren-new"
	otherEmail, otherExternal          = "ren.other@example.org", "x17g-ren-other"

	// faultMark is in every injected error, beside the values of the test.
	faultMark = "x17g-raw-mark"
	// lostEvent begins the line of a lost audit event, with and without raw data.
	lostEvent = "Error writing audit event action="
)

// errCommit is the report of a commit that failed; its text holds raw values like a database error can.
var errCommit = errors.New(faultMark + " commit of " + newUserName + " " + newEmail)

// scene is a SCIM account with a repository, a second one, and what the database and the disk held before the call.
type scene struct {
	ctx                  context.Context // names the doer as the actor of every best-effort event
	doer, u, other       *user_model.User
	repo                 *repo_model.Repository
	files                map[string]storedFile
	account, accountNext adminflagtest.State
	rows                 map[string]any
	private              []string // must not be in the log of a refused call
}

func newScene(t *testing.T) *scene {
	t.Helper()
	checkRestored(t) // before Reset, so that it runs after every other cleanup
	adminflagtest.Reset(t)
	s := &scene{doer: adminflagtest.Account(t, "x17g-actor", true)}
	s.ctx = audit.WithDoer(t.Context(), s.doer)
	s.u = s.create(t, oldUserName, oldEmail, oldExternal)
	s.repo = s.own(t, s.u)
	s.other = s.create(t, "Ren.Other", otherEmail, otherExternal)
	s.own(t, s.other)
	require.Equal(t, oldName, s.u.Name)
	s.private = []string{newUserName, oldName, oldDir, newName, newDir, newEmail, setting.RepoRootPath, s.doer.Name, faultMark, oldUserName, oldEmail, oldExternal, newExternal}
	s.remember(t)
	return s
}

// checkRestored checks at the end of the test that no fault is left, the chain head is present, and the seams, the
// repository root and the registry have their old values.
func checkRestored(t *testing.T) {
	t.Helper()
	ctx := context.WithoutCancel(t.Context())
	tx, wait, root := reflect.ValueOf(changeTx).Pointer(), settleWait, setting.RepoRootPath
	maxLength := registry.Int(registry.KeySCIMUsernameMaxLength, instance)
	t.Cleanup(func() {
		left := []string{"SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger' AND name LIKE 'x17%'"}
		if setting.Database.Type.IsPostgreSQL() {
			left = []string{"SELECT COUNT(*) FROM pg_trigger WHERE tgname LIKE 'x17%'", "SELECT COUNT(*) FROM pg_proc WHERE proname LIKE 'x17%'"}
		}
		for _, sql := range left {
			n := int64(-1)
			_, err := db.GetEngine(ctx).SQL(sql).Get(&n)
			assert.NoError(t, err)
			assert.Zero(t, n, "a fault is left")
		}
		heads, err := db.GetEngine(ctx).Where("id = 1").Count(new(slithub_audit_model.ChainHead))
		assert.NoError(t, err)
		assert.Equal(t, int64(1), heads, "the head of the audit chain")
		assert.Equal(t, tx, reflect.ValueOf(changeTx).Pointer(), "the transaction")
		assert.Equal(t, wait, settleWait)
		assert.Equal(t, root, setting.RepoRootPath)
		assert.Equal(t, maxLength, registry.Int(registry.KeySCIMUsernameMaxLength, instance))
	})
}

// create makes an account through SCIM.
func (s *scene) create(t *testing.T, userName, email, external string) *user_model.User {
	t.Helper()
	in := scimUser(userName, email)
	in.ExternalID = external
	out, _, err := CreateUser(s.ctx, s.doer, in)
	require.NoError(t, err)
	id, err := strconv.ParseInt(out.ID, 10, 64)
	require.NoError(t, err)
	return adminflagtest.Reload(t, id)
}

// own gives u a real repository with a marker file that names the account.
func (s *scene) own(t *testing.T, u *user_model.User) *repo_model.Repository {
	t.Helper()
	repo, err := repo_service.CreateRepositoryDirectly(s.ctx, u, u, repo_service.CreateRepoOptions{Name: "kept"}, true)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(gitrepo.RepoLocalPath(repo), "x17g-marker"), []byte(u.LowerName), 0o600))
	return repo
}

// sharedRows is what the database holds beside the rows of adminflagtest.Read.
func sharedRows(t *testing.T) map[string]any {
	t.Helper()
	var (
		redirects []*user_model.Redirect
		mappings  []*slithub_scim_model.Mapping
	)
	require.NoError(t, db.GetEngine(t.Context()).Asc("id").Find(&redirects))
	require.NoError(t, db.GetEngine(t.Context()).Asc("id").Find(&mappings))
	return map[string]any{"redirects": redirects, "mappings": mappings, "events": adminflagtest.AllEvents(t)}
}

// remember takes the present state as the one before the call.
func (s *scene) remember(t *testing.T) {
	t.Helper()
	s.files, s.rows = storedFiles(t), sharedRows(t)
	s.account, s.accountNext = adminflagtest.Read(t, s.u.ID), adminflagtest.Read(t, s.other.ID)
}

// rowsAsBefore checks the database. The stored name is one of its rows, so a reservation that was committed shows.
func (s *scene) rowsAsBefore(t *testing.T) {
	t.Helper()
	adminflagtest.Unchanged(t, s.u.ID, s.account, "the account")
	adminflagtest.Unchanged(t, s.other.ID, s.accountNext, "the other account")
	for name, now := range sharedRows(t) {
		assert.True(t, reflect.DeepEqual(s.rows[name], now), "changed: %s", name)
	}
}

// asBefore checks the database and every directory.
func (s *scene) asBefore(t *testing.T) {
	t.Helper()
	s.rowsAsBefore(t)
	sameFiles(t, s.files, oldDir, oldDir, "as before")
}

// isNew checks that the whole change is stored once, also on disk.
func (s *scene) isNew(t *testing.T) {
	t.Helper()
	u := adminflagtest.Reload(t, s.u.ID)
	assert.Equal(t, []string{newName, newDir, newEmail}, []string{u.Name, u.LowerName, u.Email})
	redirect, _ := user_model.LookupUserRedirect(s.ctx, oldName)
	assert.Equal(t, s.u.ID, redirect)
	assert.Equal(t, newName, unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: s.repo.ID}).OwnerName)
	m, err := slithub_scim_model.Get(s.ctx, slithub_scim_model.KindUser, s.u.ID)
	require.NoError(t, err)
	assert.Equal(t, []string{newUserName, newExternal}, []string{m.UserName, m.ExternalID})
	for _, action := range []audit_model.Action{audit_model.UserName, audit_model.UserEmailPrimaryChange, ActionUserUpdate} {
		assert.Len(t, adminflagtest.EventsOf(t, action), 1, "events %s", action)
	}
	sameFiles(t, s.files, oldDir, newDir, "after the change")
	adminflagtest.Unchanged(t, s.other.ID, s.accountNext, "the other account")
}

// patch submits the values for an account; "" is not submitted.
func (s *scene) patch(id int64, userName, email, external string) (*structs.SlithubSCIMUser, error) {
	ops := []structs.SlithubSCIMPatchOp{}
	for _, v := range [][2]string{{"userName", userName}, {"emails", email}, {"externalId", external}} {
		if v[1] != "" {
			ops = append(ops, structs.SlithubSCIMPatchOp{Op: "replace", Path: v[0], Value: json.RawMessage(strconv.Quote(v[1]))})
		}
	}
	return UpdateUser(s.ctx, s.doer, id, ops)
}

// change submits every new value for the account of the scene.
func (s *scene) change() (*structs.SlithubSCIMUser, error) {
	return s.patch(s.u.ID, newUserName, newEmail, newExternal)
}

// succeeds makes the change, which must be complete.
func (s *scene) succeeds(t *testing.T) {
	t.Helper()
	_, err := s.change()
	require.NoError(t, err)
	s.isNew(t)
}

// renamed, failed and lost are the log lines of contract X17g 3 and 4.6 for the account of the scene.
func (s *scene) renamed(code string) string {
	return fmt.Sprintf("scim: rename of account %d: %s", s.u.ID, code)
}

func (s *scene) failed(step, class string) string {
	return fmt.Sprintf("scim: change of account %d failed: %s %s", s.u.ID, step, class)
}

func (s *scene) lost(action audit_model.Action) string {
	return fmt.Sprintf("%s%s scope=user/%d to database: %s", lostEvent, action, s.u.ID, faultClass())
}

// logged runs call and reports which of the texts the application log held.
func logged(t *testing.T, call func(), texts []string) map[string]bool {
	t.Helper()
	const end = "the last line of this capture"
	lc, cancel := test.NewLogChecker(log.DEFAULT)
	defer cancel()
	lc.Filter(texts...).StopMark(end)
	call()
	log.Error(end)
	found, stopped := lc.Check(adminflagtest.Bound)
	require.True(t, stopped, "the log checker read the whole log")
	held := map[string]bool{}
	for i, text := range texts {
		held[text] = found[i]
	}
	return held
}

// refused runs a call that must end with exactly the error want. Of the lines of contract X17g the log holds exactly
// these, and it holds no private value. The counter of lost events rises once for a line of a lost event, else never.
func (s *scene) refused(t *testing.T, want error, call func() (*structs.SlithubSCIMUser, error), lines ...string) {
	t.Helper()
	known := []string{lostEvent, fmt.Sprintf("scim: change of account %d failed: ", s.u.ID), fmt.Sprintf("scim: change of account %d refused: ", s.u.ID)}
	for _, code := range []string{
		slithub_userrename.CodeTargetOccupied, slithub_userrename.CodeFilesUnclear, slithub_userrename.CodeFilesUnreadable,
		slithub_userrename.CodeMoveFailed, slithub_userrename.CodeSettlementStarted, slithub_userrename.CodeSettled, slithub_userrename.CodeManualRepair,
	} {
		known = append(known, s.renamed(code))
	}
	known = append(known, lines...)
	lostBefore := testutil.ToFloat64(slithub_audit_model.WriteFailures)

	var (
		out *structs.SlithubSCIMUser
		err error
	)
	held := logged(t, func() { out, err = call() }, slices.Concat(known, s.private))

	assert.Nil(t, out)
	assert.Equal(t, want, err, "the complete answer")
	assert.NoError(t, errors.Unwrap(err), "the answer wraps nothing")
	wantLost := 0
	for _, text := range known {
		expected := slices.ContainsFunc(lines, func(line string) bool { return strings.HasPrefix(line, text) })
		assert.Equal(t, expected, held[text], "the log line %q", text)
		if text == lostEvent && expected {
			wantLost = 1
		}
	}
	assert.Equal(t, wantLost, int(testutil.ToFloat64(slithub_audit_model.WriteFailures)-lostBefore), "lost events")
	for i, text := range s.private {
		assert.False(t, held[text], "the log holds the private value %d", i)
	}
}

// write is one kind of row that the database can refuse.
type write struct{ on, when string }

func eventOf(action audit_model.Action) write {
	return write{"INSERT ON audit_event", "NEW.action = '" + string(action) + "'"}
}

// refuseWrite makes the database refuse w until allow is called or the test ends. Unlike the harmless text of
// adminflagtest.RefuseEvent, this error text holds every value that must stay out of the log and the answer.
func (s *scene) refuseWrite(t *testing.T, w write) (allow func()) {
	t.Helper()
	text := "'" + strings.ReplaceAll(strings.Join([]string{faultMark, newUserName, oldName, newName, newEmail, setting.RepoRootPath, oldUserName, oldEmail, oldExternal, newExternal}, " "), "'", "") + "'"
	trigger := "CREATE TRIGGER x17g_refuse_write BEFORE " + w.on + " FOR EACH ROW WHEN (" + w.when + ") "
	create := []string{trigger + "BEGIN SELECT RAISE(ABORT, " + text + "); END"}
	drop := "DROP TRIGGER x17g_refuse_write"
	if setting.Database.Type.IsPostgreSQL() {
		create = []string{
			"CREATE FUNCTION x17g_refuse_write() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION USING MESSAGE = " + text + "; END $$",
			trigger + "EXECUTE FUNCTION x17g_refuse_write()",
		}
		drop = "DROP FUNCTION x17g_refuse_write() CASCADE" // with its trigger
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

// faultClass is the failure class of refuseWrite.
func faultClass() string {
	if setting.Database.Type.IsPostgreSQL() {
		return "sqlstate_P0001"
	}
	return "other"
}

// swapTx replaces the transaction of applyChange until the test ends.
func swapTx(t *testing.T, tx func(ctx context.Context, f func(ctx context.Context) error) error) {
	t.Helper()
	t.Cleanup(test.MockVariableValue(&changeTx, tx))
}

// failCommit makes a commit fail after everything was written; after runs when the rows are rolled back.
func failCommit(t *testing.T, after func()) {
	t.Helper()
	swapTx(t, func(ctx context.Context, f func(ctx context.Context) error) error {
		err := db.WithTx(ctx, func(ctx context.Context) error {
			if err := f(ctx); err != nil {
				return err
			}
			return errCommit
		})
		after()
		return err
	})
}

// moveAway takes what is under path out of the repository root and returns its new place.
func moveAway(t *testing.T, path string) string {
	t.Helper()
	away := filepath.Join(t.TempDir(), "away")
	require.NoError(t, os.Rename(path, away))
	return away
}

var (
	errOccupied = newErr(http.StatusConflict, scimTypeUnique, "userName: rule unique: files exist under the derived username")
	errUnclear  = newErr(http.StatusConflict, scimTypeMissing, "userName: rule owned: the repository files of the account need a manual check")
)

// markedContext has the database session of its Context and every other value also of marked.
type markedContext struct {
	context.Context
	marked context.Context
}

func (c markedContext) Value(key any) any {
	if v := c.Context.Value(key); v != nil {
		return v
	}
	return c.marked.Value(key)
}

// TestSCIMRenameRows: only Rows reaches the rename without its move, for one account, name and session, and a change
// in the transaction of a caller is refused.
func TestSCIMRenameRows(t *testing.T) {
	rename := func(s *scene, u *user_model.User) func(context.Context) error {
		return func(ctx context.Context) error { return user_service.RenameUser(ctx, u, newName, s.doer) }
	}

	t.Run("no transaction", func(t *testing.T) {
		s := newScene(t)
		assert.Error(t, slithub_userrename.Rows(s.ctx, s.u, newName, func(context.Context) error {
			assert.Fail(t, "the rename was called")
			return nil
		}))
		assert.Error(t, slithub_userrename.NewMove(s.u.ID, oldName, newName).Run(s.ctx))
		s.asBefore(t)
	})
	t.Run("capitals only", func(t *testing.T) {
		s := newScene(t)
		assert.Error(t, db.WithTx(s.ctx, func(ctx context.Context) error {
			return slithub_userrename.Rows(ctx, s.u, strings.ToUpper(oldName), func(context.Context) error {
				assert.Fail(t, "the rename was called")
				return nil
			})
		}))
		s.asBefore(t)
	})
	t.Run("an error of the rename", func(t *testing.T) {
		s := newScene(t)
		assert.Equal(t, errCommit, db.WithTx(s.ctx, func(ctx context.Context) error {
			return slithub_userrename.Rows(ctx, s.u, newName, func(ctx context.Context) error {
				require.NoError(t, rename(s, s.u)(ctx))
				return errCommit
			})
		}), "the error comes back unchanged")
		s.asBefore(t)
	})
	t.Run("a lost event", func(t *testing.T) {
		s := newScene(t)
		allow := s.refuseWrite(t, eventOf(audit_model.UserName))
		assert.Error(t, db.WithTx(s.ctx, func(ctx context.Context) error {
			return slithub_userrename.Rows(ctx, s.u, newName, rename(s, s.u))
		}))
		allow()
		s.asBefore(t)
	})
	t.Run("an unused marker", func(t *testing.T) { // judgment N2
		s := newScene(t)
		line := s.renamed(slithub_userrename.CodeManualRepair)
		var err error
		held := logged(t, func() {
			err = db.WithTx(s.ctx, func(ctx context.Context) error {
				return slithub_userrename.Rows(ctx, s.u, newName, func(context.Context) error { return nil })
			})
		}, []string{line})
		assert.Error(t, err)
		assert.True(t, held[line])
		s.asBefore(t)
	})
	t.Run("another marker", func(t *testing.T) {
		s := newScene(t)
		var marked context.Context
		only := slithub_userrename.RowsOnly
		assert.False(t, only(s.ctx, s.u.ID, oldName, newName), "no marker")
		assert.Equal(t, errCommit, db.WithTx(s.ctx, func(ctx context.Context) error {
			assert.False(t, only(ctx, s.u.ID, oldName, newName), "no marker in a transaction")
			return slithub_userrename.Rows(ctx, s.u, newName, func(ctx context.Context) error {
				assert.False(t, only(ctx, s.other.ID, oldName, newName), "another account")
				assert.False(t, only(ctx, s.u.ID, s.other.Name, newName), "another old name")
				assert.False(t, only(ctx, s.u.ID, oldName, s.other.Name), "another new name")
				marked = ctx
				return errCommit
			})
		}))
		assert.False(t, only(marked, s.u.ID, oldName, newName), "after the transaction")
		require.NoError(t, db.WithTx(s.ctx, func(ctx context.Context) error {
			assert.False(t, only(markedContext{ctx, marked}, s.u.ID, oldName, newName), "another session")
			return nil
		}))
		assert.Equal(t, errCommit, db.WithTx(s.ctx, func(ctx context.Context) error {
			return slithub_userrename.Rows(ctx, s.u, newName, func(ctx context.Context) error {
				assert.True(t, only(ctx, s.u.ID, oldName, newName), "the control: its own call")
				assert.False(t, only(ctx, s.u.ID, oldName, newName), "it counts once")
				return errCommit
			})
		}))
		s.asBefore(t)
	})
	t.Run("no marker", func(t *testing.T) {
		s := newScene(t)
		require.NoError(t, rename(s, s.u)(s.ctx))
		assert.Equal(t, newName, adminflagtest.Reload(t, s.u.ID).Name)
		assert.Len(t, adminflagtest.EventsOf(t, audit_model.UserName), 1)
		sameFiles(t, s.files, oldDir, newDir, "a rename of another caller")
	})
	t.Run("the transaction of a caller", func(t *testing.T) {
		s := newScene(t)
		s.refused(t, errChange, func() (out *structs.SlithubSCIMUser, err error) {
			_ = db.WithTx(s.ctx, func(ctx context.Context) error {
				inner := *s
				inner.ctx = ctx
				out, err = inner.change()
				return nil // the caller commits what there is: nothing
			})
			return out, err
		}, s.failed(stepLock, "other"))
		s.asBefore(t)
		s.succeeds(t)
	})
}

// TestSCIMRenameFiles has each row of the table in contract X17g 4.3.
func TestSCIMRenameFiles(t *testing.T) {
	outsideFile := func(t *testing.T) string {
		t.Helper()
		dir := filepath.Join(t.TempDir(), "outside")
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "kept.git"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "kept.git", "x17g-marker"), []byte("outside"), 0o600))
		return dir
	}
	// disturb changes the disk and returns a directory outside the repository root that a link points to, or ""
	for _, c := range []struct {
		name    string
		want    *Error
		code    string
		disturb func(t *testing.T, oldPath, newPath string) string
	}{
		{"new: an empty directory", errOccupied, slithub_userrename.CodeTargetOccupied, func(t *testing.T, _, newPath string) string {
			require.NoError(t, os.Mkdir(newPath, 0o755))
			return ""
		}},
		{"new: a full directory", errOccupied, slithub_userrename.CodeTargetOccupied, func(t *testing.T, _, newPath string) string {
			require.NoError(t, os.MkdirAll(filepath.Join(newPath, "foreign.git"), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(newPath, "foreign.git", "x17g-marker"), []byte("foreign"), 0o600))
			return ""
		}},
		{"new: a file", errOccupied, slithub_userrename.CodeTargetOccupied, func(t *testing.T, _, newPath string) string {
			require.NoError(t, os.WriteFile(newPath, []byte("foreign"), 0o600))
			return ""
		}},
		{"new: a link", errOccupied, slithub_userrename.CodeTargetOccupied, func(t *testing.T, _, newPath string) string {
			outside := outsideFile(t)
			require.NoError(t, os.Symlink(outside, newPath))
			return outside
		}},
		{"new: a link to nothing", errOccupied, slithub_userrename.CodeTargetOccupied, func(t *testing.T, _, newPath string) string {
			require.NoError(t, os.Symlink(filepath.Join(t.TempDir(), "absent"), newPath))
			return ""
		}},
		{"old: a link", errUnclear, slithub_userrename.CodeFilesUnclear, func(t *testing.T, oldPath, _ string) string {
			away := moveAway(t, oldPath)
			require.NoError(t, os.Symlink(away, oldPath))
			return away
		}},
		{"old: a file", errUnclear, slithub_userrename.CodeFilesUnclear, func(t *testing.T, oldPath, _ string) string {
			moveAway(t, oldPath)
			require.NoError(t, os.WriteFile(oldPath, []byte("foreign"), 0o600))
			return ""
		}},
		{"old: nothing, with a repository", errUnclear, slithub_userrename.CodeFilesUnclear, func(t *testing.T, oldPath, _ string) string {
			moveAway(t, oldPath)
			return ""
		}},
		{"old: an unknown directory", errUnclear, slithub_userrename.CodeFilesUnclear, func(t *testing.T, oldPath, _ string) string {
			require.NoError(t, os.Mkdir(filepath.Join(oldPath, "foreign.git"), 0o755))
			return ""
		}},
		{"old: the wiki of no repository", errUnclear, slithub_userrename.CodeFilesUnclear, func(t *testing.T, oldPath, _ string) string {
			require.NoError(t, os.Mkdir(filepath.Join(oldPath, "foreign.wiki.git"), 0o755))
			return ""
		}},
		{"old: an unknown file", errUnclear, slithub_userrename.CodeFilesUnclear, func(t *testing.T, oldPath, _ string) string {
			require.NoError(t, os.WriteFile(filepath.Join(oldPath, "foreign"), []byte("foreign"), 0o600))
			return ""
		}},
		{"old: a link as the repository", errUnclear, slithub_userrename.CodeFilesUnclear, func(t *testing.T, oldPath, _ string) string {
			moveAway(t, filepath.Join(oldPath, "kept.git"))
			outside := outsideFile(t)
			require.NoError(t, os.Symlink(filepath.Join(outside, "kept.git"), filepath.Join(oldPath, "kept.git")))
			return outside
		}},
		{"old: a missing repository", errUnclear, slithub_userrename.CodeFilesUnclear, func(t *testing.T, oldPath, _ string) string {
			moveAway(t, filepath.Join(oldPath, "kept.git"))
			return ""
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newScene(t)
			outside := c.disturb(t, gitrepo.UserLocalPath(oldName), gitrepo.UserLocalPath(newName))
			s.files = storedFiles(t)
			target := func() string {
				if outside == "" {
					return ""
				}
				data, err := os.ReadFile(filepath.Join(outside, "kept.git", "x17g-marker"))
				require.NoError(t, err)
				entries, err := os.ReadDir(outside)
				require.NoError(t, err)
				return fmt.Sprintf("%s in %d entries", data, len(entries))
			}
			before := target()
			s.refused(t, c.want, s.change, s.renamed(c.code))
			s.asBefore(t)
			assert.Equal(t, before, target(), "the target of the link")
		})
	}

	t.Run("old: not readable", func(t *testing.T) {
		require.NotZero(t, os.Getuid(), "this test needs an account without the rights of root")
		s := newScene(t)
		path, mode := gitrepo.UserLocalPath(oldName), s.files[oldDir].info.Mode().Perm()
		restore := func() { require.NoError(t, os.Chmod(path, mode)) }
		t.Cleanup(func() { _ = os.Chmod(path, mode) })
		require.NoError(t, os.Chmod(path, 0))
		s.refused(t, errChange, s.change, s.renamed(slithub_userrename.CodeFilesUnreadable), s.failed(stepFiles, "other"))
		restore()
		s.asBefore(t)
		s.succeeds(t)
	})

	// an account without a repository
	bare := func(t *testing.T, disturb func(path string)) (*scene, *user_model.User) {
		t.Helper()
		s := newScene(t)
		u := s.create(t, "Ren.Bare", "ren.bare@example.org", "x17g-ren-bare")
		disturb(gitrepo.UserLocalPath(u.Name))
		s.files = storedFiles(t)
		_, err := s.patch(u.ID, newUserName, "", "")
		require.NoError(t, err)
		assert.Equal(t, newName, adminflagtest.Reload(t, u.ID).Name)
		return s, u
	}
	t.Run("old: nothing, without a repository", func(t *testing.T) {
		s, _ := bare(t, func(path string) { require.NoDirExists(t, path) })
		sameFiles(t, s.files, oldDir, oldDir, "no directory is created")
	})
	t.Run("old: an empty directory, without a repository", func(t *testing.T) {
		s, u := bare(t, func(path string) { require.NoError(t, os.Mkdir(path, 0o755)) })
		sameFiles(t, s.files, "ren-bare", newDir, "the empty directory of account "+strconv.FormatInt(u.ID, 10))
	})
	t.Run("old: a repository with its wiki", func(t *testing.T) {
		s := newScene(t)
		require.NoError(t, os.Mkdir(filepath.Join(gitrepo.UserLocalPath(oldName), "kept.wiki.git"), 0o755))
		s.files = storedFiles(t)
		s.succeeds(t)
	})
}

// TestSCIMRenameCommitFailure: after a commit that reported an error the directory follows the stored name, and only
// when identity and ownership are certain.
func TestSCIMRenameCommitFailure(t *testing.T) {
	t.Run("rolled back", func(t *testing.T) {
		s := newScene(t)
		t.Run("the call", func(t *testing.T) {
			failCommit(t, func() { sameFiles(t, s.files, oldDir, newDir, "the control: the directory has moved") })
			s.refused(t, errChange, s.change,
				s.renamed(slithub_userrename.CodeSettlementStarted), s.renamed(slithub_userrename.CodeSettled), s.failed(stepCommit, "other"))
		})
		s.asBefore(t)
		s.succeeds(t)
	})
	t.Run("stored", func(t *testing.T) {
		s := newScene(t)
		t.Run("the call", func(t *testing.T) {
			swapTx(t, func(ctx context.Context, f func(ctx context.Context) error) error {
				if err := db.WithTx(ctx, f); err != nil {
					return err
				}
				return errCommit
			})
			s.refused(t, errChange, s.change,
				s.renamed(slithub_userrename.CodeSettlementStarted), s.renamed(slithub_userrename.CodeSettled), s.failed(stepCommit, "other"))
		})
		s.isNew(t)
		s.succeeds(t) // the repeat adds no event
	})

	for _, c := range []struct {
		name    string
		disturb func(t *testing.T, oldPath, newPath string)
	}{
		{"another account takes the new name", func(t *testing.T, _, _ string) { adminflagtest.Account(t, newName, false) }},
		{"a directory under the old name", func(t *testing.T, oldPath, _ string) { require.NoError(t, os.Mkdir(oldPath, 0o755)) }},
		{"a file under the old name", func(t *testing.T, oldPath, _ string) {
			require.NoError(t, os.WriteFile(oldPath, []byte("foreign"), 0o600))
		}},
		{"a link under the old name", func(t *testing.T, oldPath, newPath string) { require.NoError(t, os.Symlink(newPath, oldPath)) }},
		{"another directory under the new name", func(t *testing.T, _, newPath string) {
			moveAway(t, newPath)
			require.NoError(t, os.MkdirAll(filepath.Join(newPath, "kept.git"), 0o755)) // the right content, not the same directory
		}},
		{"a link to the directory under the new name", func(t *testing.T, _, newPath string) {
			require.NoError(t, os.Symlink(moveAway(t, newPath), newPath))
		}},
		{"nothing under either name", func(t *testing.T, _, newPath string) { moveAway(t, newPath) }},
		{"an unknown entry under the new name", func(t *testing.T, _, newPath string) {
			require.NoError(t, os.Mkdir(filepath.Join(newPath, "foreign.git"), 0o755))
		}},
		{"a missing repository under the new name", func(t *testing.T, _, newPath string) {
			moveAway(t, filepath.Join(newPath, "kept.git"))
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newScene(t)
			var files map[string]storedFile
			failCommit(t, func() {
				c.disturb(t, gitrepo.UserLocalPath(oldName), gitrepo.UserLocalPath(newName))
				files = storedFiles(t)
			})
			s.refused(t, errChange, s.change,
				s.renamed(slithub_userrename.CodeSettlementStarted), s.renamed(slithub_userrename.CodeManualRepair), s.failed(stepCommit, "other"))
			sameFiles(t, files, oldDir, oldDir, "the settlement moved something")
			s.rowsAsBefore(t)
		})
	}

	if !setting.Database.Type.IsPostgreSQL() {
		return // on SQLite no second transaction can be open
	}
	t.Run("an uncommitted account holds the new name", func(t *testing.T) { // preflight r1 A1
		// The two waits differ, so only the shorter one of the reservation, half the threshold, fits the bounds below.
		const short = time.Second
		s := newScene(t)
		t.Cleanup(test.MockVariableValue(&settleWait, 6*short))
		t.Cleanup(test.MockVariableValue(&setting.Database.SlowQueryThreshold, 2*short))

		written, end := make(chan struct{}), make(chan error, 2)
		t.Cleanup(func() { end <- errCommit }) // a failed test must not leave the transaction behind
		var (
			holder <-chan error
			start  time.Time
		)
		failCommit(t, func() {
			holder = adminflagtest.Go(func() error {
				return db.WithTx(s.ctx, func(ctx context.Context) error {
					u := &user_model.User{Name: newName, Email: "ren.foreign@example.org", Passwd: util.CryptoRandomString(24)}
					if err := user_model.CreateUser(ctx, u, &user_model.Meta{}); err != nil {
						return err
					}
					close(written)
					return <-end
				})
			})
			adminflagtest.Wait(t, written, "the uncommitted account")
			start = time.Now()
		})
		s.refused(t, errChange, s.change,
			s.renamed(slithub_userrename.CodeSettlementStarted), s.renamed(slithub_userrename.CodeManualRepair), s.failed(stepCommit, "other"))
		require.False(t, start.IsZero(), "the commit was reached")
		elapsed := time.Since(start)
		assert.GreaterOrEqual(t, elapsed, short, "the reservation waited")
		assert.Less(t, elapsed, 3*short, "the reservation used the shorter wait")
		end <- errCommit
		assert.Equal(t, errCommit, adminflagtest.Wait(t, holder, "the other account"))
		sameFiles(t, s.files, oldDir, newDir, "the settlement moved something")
		s.rowsAsBefore(t)
	})
}

// TestSCIMRenameGroupTree (preflight r1 A3): the rename drops a group path redirect inside its transaction, while the
// group tree cache keeps the committed row (X17c 4.1) until the change is stored.
func TestSCIMRenameGroupTree(t *testing.T) {
	const path = newDir + "/moved"
	// prepare makes an account of its own and a committed group path redirect on the new name, known to the tree.
	prepare := func(t *testing.T) (*scene, string) {
		t.Helper()
		s := newScene(t)
		ctx := context.WithoutCancel(t.Context())
		t.Cleanup(func() {
			assert.NoError(t, slithub_group_model.DeleteRedirect(ctx, path))
			assert.NoError(t, slithub_group_model.Load(ctx))
		})
		require.NoError(t, slithub_group_model.AddRedirect(ctx, path, 3))
		require.NoError(t, slithub_group_model.Load(ctx))
		known := grouptree.OwnerName(path)
		require.NotEqual(t, path, known, "the control: the tree knows the path")
		return s, known
	}
	// committed checks, outside every transaction, that the redirect row and the tree still hold the path.
	committed := func(t *testing.T, known, when string) {
		t.Helper()
		exists, err := db.GetEngine(context.WithoutCancel(t.Context())).Exist(&slithub_group_model.GroupPathRedirect{LowerOldPath: path})
		require.NoError(t, err)
		assert.True(t, exists, "the redirect row %s", when)
		assert.Equal(t, known, grouptree.OwnerName(path), "the cache still knows the path %s", when)
	}

	// A refused change: the conflicting address ends the transaction inside ReplacePrimaryEmailAddress, whose nested
	// db.WithTx closes the session on its error (models/db/context.go), so the row is back before f returns.
	t.Run("refused", func(t *testing.T) {
		s, known := prepare(t)
		swapTx(t, func(ctx context.Context, f func(ctx context.Context) error) error {
			err := db.WithTx(ctx, func(ctx context.Context) error {
				exists, qerr := db.GetEngine(ctx).Exist(&slithub_group_model.GroupPathRedirect{LowerOldPath: path})
				require.NoError(t, qerr)
				assert.True(t, exists, "the control: the redirect row before the change")
				return f(ctx)
			})
			committed(t, known, "after the rollback, before the settlement")
			return err
		})
		s.refused(t, newErr(http.StatusConflict, scimTypeUnique, "emails: rule unique: the e-mail is already used by another account"),
			func() (*structs.SlithubSCIMUser, error) { return s.patch(s.u.ID, newUserName, otherEmail, newExternal) })
		assert.Equal(t, known, grouptree.OwnerName(path), "the tree after the refused change")
		unittest.AssertExistsAndLoadBean(t, &slithub_group_model.GroupPathRedirect{LowerOldPath: path, OrgID: 3})
		s.asBefore(t)
	})

	// A valid change whose commit fails: inside the still open transaction the rename has removed the row and the
	// cache still holds the committed tree; the rollback restores the row and the settlement the directory.
	t.Run("removed in the open transaction", func(t *testing.T) {
		s, known := prepare(t)
		swapTx(t, func(ctx context.Context, f func(ctx context.Context) error) error {
			err := db.WithTx(ctx, func(ctx context.Context) error {
				if err := f(ctx); err != nil {
					return err
				}
				exists, qerr := db.GetEngine(ctx).Exist(&slithub_group_model.GroupPathRedirect{LowerOldPath: path})
				require.NoError(t, qerr)
				assert.False(t, exists, "the redirect row is removed inside the open transaction")
				assert.Equal(t, known, grouptree.OwnerName(path), "the cache still knows the path inside the transaction")
				return errCommit
			})
			committed(t, known, "after the rollback, before the settlement")
			sameFiles(t, s.files, oldDir, newDir, "the control: the directory has moved")
			return err
		})
		s.refused(t, errChange, s.change,
			s.renamed(slithub_userrename.CodeSettlementStarted), s.renamed(slithub_userrename.CodeSettled), s.failed(stepCommit, "other"))
		assert.Equal(t, known, grouptree.OwnerName(path), "the tree after the rolled back change")
		unittest.AssertExistsAndLoadBean(t, &slithub_group_model.GroupPathRedirect{LowerOldPath: path, OrgID: 3})
		s.asBefore(t)
	})
}

// TestSCIMRenameMoveFailure: the move itself fails.
func TestSCIMRenameMoveFailure(t *testing.T) {
	require.NotZero(t, os.Getuid(), "this test needs an account without the rights of root")
	s := newScene(t)
	root := setting.RepoRootPath
	info, err := os.Stat(root)
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Chmod(root, info.Mode().Perm()) })
	require.NoError(t, os.Chmod(root, 0o500))
	s.refused(t, errChange, s.change, s.renamed(slithub_userrename.CodeMoveFailed),
		s.renamed(slithub_userrename.CodeSettlementStarted), s.renamed(slithub_userrename.CodeSettled), s.failed(stepFiles, "other"))
	require.NoError(t, os.Chmod(root, info.Mode().Perm()))
	s.asBefore(t)
	s.succeeds(t)
}

// openTx is a transaction of applyChange that reports a failed commit while it is still open.
type openTx struct {
	left  chan time.Time // when applyChange got the error
	end   chan error     // commits with nil, else rolls back
	ended chan error     // the result of the transaction
}

func leaveOpen(t *testing.T) *openTx {
	t.Helper()
	o := &openTx{left: make(chan time.Time, 1), end: make(chan error, 2), ended: make(chan error, 1)}
	began := make(chan struct{})
	swapTx(t, func(ctx context.Context, f func(ctx context.Context) error) error {
		close(began)
		written := make(chan error, 2)
		go func() {
			err := db.WithTx(ctx, func(ctx context.Context) error {
				err := f(ctx)
				written <- err
				if err != nil {
					return err
				}
				return <-o.end
			})
			written <- err // read only when the transaction did not begin
			o.ended <- err
			close(o.ended)
		}()
		if err := <-written; err != nil {
			return err
		}
		o.left <- time.Now()
		return errCommit
	})
	t.Cleanup(func() { // a failed test must not leave the transaction behind
		select {
		case <-began:
			select {
			case o.end <- errCommit:
			default:
			}
			select {
			case <-o.ended: // it has a value or is closed
			case <-time.After(adminflagtest.Bound):
				assert.Fail(t, "the open transaction did not end")
			}
		default:
		}
	})
	return o
}

// TestSCIMRenameOpenTransaction: the first transaction is still open when the settlement starts.
func TestSCIMRenameOpenTransaction(t *testing.T) {
	for _, c := range []struct {
		name   string
		result error
	}{{"it commits", nil}, {"it rolls back", errCommit}} {
		t.Run(c.name, func(t *testing.T) {
			s := newScene(t)
			t.Run("the call", func(t *testing.T) {
				open := leaveOpen(t)
				s.refused(t, errChange, func() (*structs.SlithubSCIMUser, error) {
					done := adminflagtest.Go(func() error {
						_, err := s.change()
						return err
					})
					adminflagtest.Wait(t, open.left, "the change before its commit")
					adminflagtest.Waiting(t, done)
					open.end <- c.result
					return nil, adminflagtest.Wait(t, done, "the settlement")
				}, s.renamed(slithub_userrename.CodeSettlementStarted), s.renamed(slithub_userrename.CodeSettled), s.failed(stepCommit, "other"))
				assert.Equal(t, c.result, adminflagtest.Wait(t, open.ended, "the open transaction"))
			})
			if c.result == nil {
				s.isNew(t)
			} else {
				s.asBefore(t)
			}
			s.succeeds(t)
		})
	}

	if !setting.Database.Type.IsPostgreSQL() {
		return // SQLite has one writer, its wait is SQLITE_TIMEOUT
	}
	t.Run("it stays open", func(t *testing.T) {
		const wait = time.Second
		s := newScene(t)
		t.Cleanup(test.MockVariableValue(&settleWait, wait))
		open := leaveOpen(t)
		s.refused(t, errChange, s.change,
			s.renamed(slithub_userrename.CodeSettlementStarted), s.renamed(slithub_userrename.CodeManualRepair), s.failed(stepCommit, "other"))
		assert.Less(t, time.Since(adminflagtest.Wait(t, open.left, "the change before its commit")), 3*wait)
		open.end <- errCommit
		assert.Equal(t, errCommit, adminflagtest.Wait(t, open.ended, "the open transaction"))
		sameFiles(t, s.files, oldDir, newDir, "the settlement moved something")
		s.rowsAsBefore(t)
	})
}

// TestSCIMRenameInterrupted: the process stopped between the move and the commit. No later change makes it worse.
func TestSCIMRenameInterrupted(t *testing.T) {
	s := newScene(t)
	require.NoError(t, os.Rename(gitrepo.UserLocalPath(oldName), gitrepo.UserLocalPath(newName)))
	s.files = storedFiles(t)
	s.refused(t, errOccupied, s.change, s.renamed(slithub_userrename.CodeTargetOccupied))
	s.asBefore(t)
	s.private = append(s.private, "Ren.Third", "Ren-Third", "ren-third")
	s.refused(t, errUnclear, func() (*structs.SlithubSCIMUser, error) { return s.patch(s.u.ID, "Ren.Third", newEmail, newExternal) },
		s.renamed(slithub_userrename.CodeFilesUnclear))
	s.asBefore(t)
}

// TestSCIMRenameContest: calls that meet.
func TestSCIMRenameContest(t *testing.T) {
	// marker names the account whose repository is under the stored name of id
	marker := func(t *testing.T, id int64) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(gitrepo.UserLocalPath(adminflagtest.Reload(t, id).Name), "kept.git", "x17g-marker"))
		require.NoError(t, err)
		return string(data)
	}
	directories := func(t *testing.T) (names []string) {
		t.Helper()
		entries, err := os.ReadDir(setting.RepoRootPath)
		require.NoError(t, err)
		for _, e := range entries {
			names = append(names, e.Name())
		}
		return names // sorted by ReadDir
	}
	userName := func(s *scene, id int64, name string) func() error {
		return func() error {
			_, err := s.patch(id, name, "", "")
			return err
		}
	}

	t.Run("two accounts, one userName", func(t *testing.T) {
		s := newScene(t)
		for _, err := range adminflagtest.Together(t, userName(s, s.u.ID, newUserName), userName(s, s.other.ID, newUserName)) {
			assert.NoError(t, err)
		}
		names := []string{adminflagtest.Reload(t, s.u.ID).LowerName, adminflagtest.Reload(t, s.other.ID).LowerName}
		assert.ElementsMatch(t, []string{newDir, newDir + "-1"}, names)
		assert.Equal(t, oldDir, marker(t, s.u.ID))
		assert.Equal(t, "ren-other", marker(t, s.other.ID))
		assert.Equal(t, []string{newDir, newDir + "-1"}, directories(t))
	})
	t.Run("two names, one account", func(t *testing.T) {
		s := newScene(t)
		for _, err := range adminflagtest.Together(t, userName(s, s.u.ID, newUserName), userName(s, s.u.ID, "Ren.Third")) {
			assert.NoError(t, err)
		}
		name := adminflagtest.Reload(t, s.u.ID).LowerName
		assert.Contains(t, []string{newDir, "ren-third"}, name)
		assert.Equal(t, oldDir, marker(t, s.u.ID))
		want := []string{name, "ren-other"}
		slices.Sort(want)
		assert.Equal(t, want, directories(t))
		assert.Len(t, adminflagtest.EventsOf(t, audit_model.UserName), 2)
	})
	t.Run("an administrator since the wait", func(t *testing.T) {
		s := newScene(t)
		events := len(adminflagtest.AllEvents(t))
		s.refused(t, mayManage(&user_model.User{IsAdmin: true}), func() (*structs.SlithubSCIMUser, error) {
			return nil, adminflagtest.Behind(t, func(ctx context.Context) error {
				_, err := db.GetEngine(ctx).ID(s.u.ID).Cols("is_admin").Update(&user_model.User{IsAdmin: true})
				return err
			}, func() error {
				_, err := s.change()
				return err
			})
		})
		u := adminflagtest.Reload(t, s.u.ID)
		assert.True(t, u.IsAdmin, "the control: the other change was stored")
		assert.Equal(t, oldName, u.Name)
		assert.Len(t, adminflagtest.EventsOf(t, ActionUserReject), 1)
		assert.Len(t, adminflagtest.AllEvents(t), events+1, "and no other event")
		sameFiles(t, s.files, oldDir, oldDir, "a refused change")
	})

	if !setting.Database.Type.IsPostgreSQL() {
		return // on SQLite no second transaction can be open
	}
	for _, c := range []struct {
		name   string
		result error
	}{{"an uncommitted account that stays", nil}, {"an uncommitted account that goes", errCommit}} {
		t.Run(c.name, func(t *testing.T) {
			s := newScene(t)
			require.NoError(t, os.MkdirAll(filepath.Join(gitrepo.UserLocalPath(newName), "foreign.git"), 0o755))
			s.files = storedFiles(t)

			written, end := make(chan struct{}), make(chan error, 2)
			t.Cleanup(func() { end <- errCommit }) // a failed test must not leave the transaction behind
			holder := adminflagtest.Go(func() error {
				return db.WithTx(s.ctx, func(ctx context.Context) error {
					u := &user_model.User{Name: newName, Email: "ren.foreign@example.org", Passwd: util.CryptoRandomString(24)}
					if err := user_model.CreateUser(ctx, u, &user_model.Meta{}); err != nil {
						return err
					}
					close(written)
					return <-end
				})
			})
			adminflagtest.Wait(t, written, "the uncommitted account")

			want, line := errChange, s.failed(stepName, "sqlstate_23505")
			if c.result != nil { // the name is free again, its directory is not
				want, line = errOccupied, s.renamed(slithub_userrename.CodeTargetOccupied)
			}
			s.refused(t, want, func() (*structs.SlithubSCIMUser, error) {
				done := adminflagtest.Go(func() error {
					_, err := s.change()
					return err
				})
				adminflagtest.Waiting(t, done)
				end <- c.result
				assert.Equal(t, c.result, adminflagtest.Wait(t, holder, "the other account"))
				return nil, adminflagtest.Wait(t, done, "the change")
			}, line)
			s.asBefore(t)
		})
	}
}

// TestSCIMRenameEndedRequest: the client went away.
func TestSCIMRenameEndedRequest(t *testing.T) {
	t.Run("before the call", func(t *testing.T) {
		s := newScene(t)
		ctx, cancel := context.WithCancel(s.ctx)
		cancel()
		ended := *s
		ended.ctx = ctx
		s.refused(t, errChange, ended.change, s.failed(stepLock, "other"))
		s.asBefore(t)
	})
	t.Run("before a failed commit", func(t *testing.T) {
		s := newScene(t)
		ctx, cancel := context.WithCancel(s.ctx)
		defer cancel()
		ended := *s
		ended.ctx = ctx
		t.Run("the call", func(t *testing.T) {
			swapTx(t, func(ctx context.Context, f func(ctx context.Context) error) error {
				return db.WithTx(ctx, func(ctx context.Context) error {
					if err := f(ctx); err != nil {
						return err
					}
					cancel()
					return errCommit
				})
			})
			s.refused(t, errChange, ended.change,
				s.renamed(slithub_userrename.CodeSettlementStarted), s.renamed(slithub_userrename.CodeSettled), s.failed(stepCommit, "other"))
		})
		s.asBefore(t)
		s.succeeds(t)
	})
}

// TestSCIMRenameDatabaseErrors: the database refuses one write of the change.
func TestSCIMRenameDatabaseErrors(t *testing.T) {
	for _, c := range []struct {
		step string
		w    write
	}{
		{stepName, write{`UPDATE ON "user"`, "NEW.lower_name = '" + newDir + "'"}},
		{stepAddress, write{"INSERT ON email_address", "NEW.lower_email = '" + newEmail + "'"}},
		{stepMapping, write{"UPDATE ON slithub_scim_mapping", "NEW.user_name = '" + newUserName + "'"}},
		{stepEvent, eventOf(ActionUserUpdate)}, // not best-effort, so it is not counted
	} {
		t.Run(c.step, func(t *testing.T) {
			s := newScene(t)
			allow := s.refuseWrite(t, c.w)
			s.refused(t, errChange, s.change, s.failed(c.step, faultClass()))
			s.asBefore(t)
			allow()
			s.succeeds(t)
		})
	}
}

// TestSCIMRenameLostEvents: a lost best-effort event ends the SCIM change and is logged without raw data. Every other
// caller keeps the present line, which also proves that the log checker sees the mark of the fault.
func TestSCIMRenameLostEvents(t *testing.T) {
	for _, c := range []struct {
		action audit_model.Action
		step   string
		other  func(s *scene) error
	}{
		{audit_model.UserName, stepName, func(s *scene) error { return user_service.RenameUser(s.ctx, s.u, newName, s.doer) }},
		{audit_model.UserEmailPrimaryChange, stepAddress, func(s *scene) error {
			return user_service.ReplacePrimaryEmailAddress(s.ctx, s.u, newEmail)
		}},
	} {
		t.Run(string(c.action)+" of a SCIM change", func(t *testing.T) {
			s := newScene(t)
			allow := s.refuseWrite(t, eventOf(c.action))
			s.refused(t, errChange, s.change, s.lost(c.action), s.failed(c.step, "other"))
			s.asBefore(t)
			allow()
			s.succeeds(t)
		})
		t.Run(string(c.action)+" of another caller", func(t *testing.T) {
			s := newScene(t)
			allow := s.refuseWrite(t, eventOf(c.action))
			present := fmt.Sprintf("%s%s actor=%s scope=user/%d to database: ", lostEvent, c.action, s.doer.Name, s.u.ID)
			lost := testutil.ToFloat64(slithub_audit_model.WriteFailures)
			var err error
			held := logged(t, func() { err = c.other(s) }, []string{present, faultMark, s.lost(c.action)})
			allow()
			assert.NoError(t, err, "a best-effort event after the commit")
			assert.Equal(t, 1, int(testutil.ToFloat64(slithub_audit_model.WriteFailures)-lost), "lost events")
			assert.True(t, held[present], "the present line with the actor")
			assert.True(t, held[faultMark], "the raw error")
			assert.False(t, held[s.lost(c.action)], "the line of a SCIM change")
		})
	}
}

// TestSCIMRenameTexts: the answers and log lines that no test above reaches. refused checks every one of them: the
// whole answer, which respondErr shows, and a log without a private value.
func TestSCIMRenameTexts(t *testing.T) {
	t.Run("a taken address", func(t *testing.T) {
		s := newScene(t)
		s.private = append(s.private, otherEmail)
		s.refused(t, newErr(http.StatusConflict, scimTypeUnique, "emails: rule unique: the e-mail is already used by another account"),
			func() (*structs.SlithubSCIMUser, error) { return s.patch(s.u.ID, newUserName, otherEmail, newExternal) })
		s.asBefore(t)
	})
	t.Run("a taken externalId", func(t *testing.T) {
		s := newScene(t)
		s.refused(t, newErr(http.StatusConflict, scimTypeUnique, "externalId: rule unique: the externalId is mapped to another user"),
			func() (*structs.SlithubSCIMUser, error) { return s.patch(s.u.ID, newUserName, newEmail, otherExternal) })
		s.asBefore(t)
	})
	t.Run("no free name", func(t *testing.T) {
		const userName = "a!!!!!!"
		s := newScene(t)
		adminflagtest.Account(t, "a", false)
		s.remember(t)
		t.Cleanup(func() { registry.Replace(nil) })
		registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeySCIMUsernameMaxLength, Value: int64(1)}})
		s.private = []string{userName} // the taken name is one letter, which every line holds (judgment N3)
		s.refused(t, newErr(http.StatusConflict, scimTypeUnique, "userName: rule unique: no free username can be derived"),
			func() (*structs.SlithubSCIMUser, error) { return s.patch(s.u.ID, userName, "", "") })
		registry.Replace(nil)
		s.asBefore(t)
	})
	t.Run("an unknown account", func(t *testing.T) {
		s := newScene(t)
		s.refused(t, errNotFound(), func() (*structs.SlithubSCIMUser, error) { return s.patch(unittest.NonexistentID, newUserName, "", "") })
		s.asBefore(t)
	})
	t.Run("a refusal that cannot be recorded", func(t *testing.T) {
		s := newScene(t)
		adminflagtest.SetCols(t, s.u.ID, &user_model.User{IsAdmin: true}, "is_admin")
		s.remember(t)
		allow := s.refuseWrite(t, eventOf(ActionUserReject))
		s.refused(t, mayManage(&user_model.User{IsAdmin: true}), s.change,
			fmt.Sprintf("scim: recording a refusal of account %d: %s", s.u.ID, faultClass()))
		allow()
		s.asBefore(t)
	})
	t.Run("a block that cannot be recorded", func(t *testing.T) {
		s := newScene(t)
		allow := s.refuseWrite(t, eventOf(ActionUserDeprovision))
		off := false
		s.refused(t, errChange, func() (*structs.SlithubSCIMUser, error) {
			return applyChange(s.ctx, s.doer, s.u.ID, &change{active: &off})
		}, s.failed(stepActive, faultClass()))
		allow()
		s.asBefore(t)
	})

	// the answers of respondErr for the upstream errors that it knows, here with a private value in each of them
	s := newScene(t)
	for _, c := range []struct {
		name string
		err  error
		want *Error
	}{
		{"no permission", util.NewPermissionDeniedErrorf("%s", faultMark), newErr(http.StatusForbidden, "", "doer: rule site_admin: SCIM needs a site administrator")},
		{"not found", user_model.ErrUserNotExist{Name: newName}, newErr(http.StatusNotFound, "", "id: rule exists: resource not found")},
		{"a taken name", user_model.ErrUserAlreadyExist{Name: newName}, newErr(http.StatusConflict, "uniqueness", "userName: rule unique: the derived username is taken")},
		{"a reserved name", db.ErrNameReserved{Name: newName}, newErr(http.StatusBadRequest, "invalidValue", "userName: rule valid: the derived username is not allowed")},
		{"a reserved pattern", db.ErrNamePatternNotAllowed{Pattern: newName}, newErr(http.StatusBadRequest, "invalidValue", "userName: rule valid: the derived username is not allowed")},
		{"a character", db.ErrNameCharsNotAllowed{Name: newName}, newErr(http.StatusBadRequest, "invalidValue", "userName: rule valid: the derived username is not allowed")},
		{"an existing value", util.NewAlreadyExistErrorf("%s", faultMark), newErr(http.StatusConflict, "uniqueness", "id: rule unique: the resource already exists")},
		{"a wrong value", util.NewInvalidArgumentErrorf("%s", faultMark), newErr(http.StatusBadRequest, "invalidValue", "value: rule valid: the value is not accepted")},
		{"a refused value", fmt.Errorf("%s: %w", faultMark, util.ErrUnprocessableContent), newErr(http.StatusBadRequest, "invalidValue", "value: rule valid: the value is not accepted")},
	} {
		t.Run("upstream: "+c.name, func(t *testing.T) {
			s.refused(t, c.want, func() (*structs.SlithubSCIMUser, error) { return nil, changeAnswer(s.u.ID, stepName, c.err) },
				fmt.Sprintf("scim: change of account %d refused: %s", s.u.ID, stepName))
		})
	}
	t.Run("upstream: every other error", func(t *testing.T) {
		s.refused(t, errChange, func() (*structs.SlithubSCIMUser, error) { return nil, changeAnswer(s.u.ID, stepRead, errCommit) }, s.failed(stepRead, "other"))
	})
	t.Run("a wrapped answer", func(t *testing.T) {
		s.refused(t, errUnclear, func() (*structs.SlithubSCIMUser, error) {
			return nil, changeAnswer(s.u.ID, stepName, fmt.Errorf("%s: %w", faultMark, errUnclear))
		})
	})
}
