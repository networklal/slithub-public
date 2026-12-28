// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package user_test // slithub: BR-IAM-06-013

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_erasure_model "gitea.dev/models/slithub/erasure"
	slithub_recovery_model "gitea.dev/models/slithub/recovery"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/audit"
	repo_service "gitea.dev/services/repository"
	"gitea.dev/services/slithub/adminflag"
	"gitea.dev/services/slithub/adminflag/adminflagtest"
	slithub_apps "gitea.dev/services/slithub/apps"
	user_service "gitea.dev/services/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestPurgeUserRefusesLastOwnerApps (X15-18, D-158): a purge of the only owner of an organisation that owns an app is
// refused before the account is disabled or anything is deleted; after the app is deleted the purge passes.
func TestPurgeUserRefusesLastOwnerApps(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	defer test.MockVariableValue(&setting.Service.NoReplyAddress, "noreply.example.org")()
	ctx := t.Context()
	u2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	org3 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	app, err := slithub_apps.Create(ctx, u2, org3, structs.CreateSlithubAppOption{
		Name: "x16e-user-purge-app", Visibility: "public",
		RedirectURIs: []string{"http://localhost:9/cb"}, DefaultPermissions: map[string]string{"contents": "read"},
	})
	require.NoError(t, err)
	repos, err := db.GetEngine(ctx).Where("owner_id = ?", u2.ID).Count(new(repo_model.Repository))
	require.NoError(t, err)
	require.Positive(t, repos)

	err = user_service.DeleteUser(ctx, u2, true)
	require.Error(t, err)
	assert.ErrorIs(t, err, util.ErrAlreadyExist)
	assert.Contains(t, err.Error(), "group: rule apps: org3 owns apps x16e-user-purge-app; delete them first")
	after := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	assert.True(t, after.IsActive)
	assert.False(t, after.ProhibitLogin)
	n, err := db.GetEngine(ctx).Where("owner_id = ?", u2.ID).Count(new(repo_model.Repository))
	require.NoError(t, err)
	assert.Equal(t, repos, n)

	require.NoError(t, slithub_apps.Delete(ctx, u2, app.ID))
	require.NoError(t, user_service.DeleteUser(ctx, after, true))
	unittest.AssertNotExistsBean(t, &user_model.User{ID: 2})
}

// lastAdminAccounts empties the audit chain and the recovery tables, takes the flag from the fixture administrators and
// creates two administrators: a regular one and the setup account with its setup row and one recovery code.
func lastAdminAccounts(t *testing.T, regularName string) (regular, setup *user_model.User) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	ctx := t.Context()
	for _, bean := range []any{
		new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor),
		new(slithub_recovery_model.Setup), new(slithub_recovery_model.Code),
	} {
		_, err := db.GetEngine(ctx).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(ctx, &slithub_audit_model.ChainHead{ID: 1}))
	_, err := db.GetEngine(ctx).Where("is_admin = ?", true).Cols("is_admin").Update(&user_model.User{IsAdmin: false})
	require.NoError(t, err)

	create := func(name string) *user_model.User {
		u := &user_model.User{Name: name, Email: name + "@example.com", IsAdmin: true}
		require.NoError(t, user_model.CreateUser(ctx, u, &user_model.Meta{}, &user_model.CreateUserOverwriteOptions{
			IsActive: optional.Some(true), IsRestricted: optional.Some(false), AllowCreateOrganization: optional.Some(true),
		}))
		return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: u.ID})
	}
	regular, setup = create(regularName), create("acme_admin")
	require.NoError(t, slithub_recovery_model.InsertSetup(ctx, &slithub_recovery_model.Setup{Shortcode: "acme", UserID: setup.ID}))
	// the fixtures do not cover the recovery tables: a row left behind would name a later test's user
	t.Cleanup(func() {
		for _, bean := range []any{new(slithub_recovery_model.Setup), new(slithub_recovery_model.Code)} {
			_, err := db.GetEngine(context.WithoutCancel(ctx)).Where("1=1").Delete(bean)
			assert.NoError(t, err)
		}
	})
	require.NoError(t, slithub_recovery_model.ReplaceCodes(ctx, setup.ID, []string{"aaaaaaaaaaaaaaaa"}))
	return regular, setup
}

// lastAdminRows reads from the database what a refused removal of uid leaves alone.
func lastAdminRows(t *testing.T, uid int64) map[string]any {
	var users []*user_model.User
	var repos []*repo_model.Repository
	var memberships []*organization.OrgUser
	var setups []*slithub_recovery_model.Setup
	var codes []*slithub_recovery_model.Code
	sess := db.GetEngine(t.Context())
	require.NoError(t, sess.Where("id = ?", uid).Find(&users))
	require.NoError(t, sess.Where("owner_id = ?", uid).OrderBy("id").Find(&repos))
	require.NoError(t, sess.Where("uid = ?", uid).OrderBy("id").Find(&memberships))
	require.NoError(t, sess.OrderBy("id").Find(&setups))
	require.NoError(t, sess.OrderBy("id").Find(&codes))
	events, err := sess.Count(new(audit_model.Event))
	require.NoError(t, err)
	return map[string]any{
		"account": users, "repositories": repos, "memberships": memberships,
		"setup row": setups, "recovery codes": codes, "audit events": events,
	}
}

// assertLastAdminRefused wants the bare last-administrator error for uid and the rows of before. A difference is
// reported by name only, so no salt or hash reaches the test output.
func assertLastAdminRefused(t *testing.T, err error, uid int64, before map[string]any) {
	t.Helper()
	assert.Equal(t, user_model.ErrDeleteLastAdminUser{UID: uid}, err, "the removal of the last administrator must be refused")
	for name, now := range lastAdminRows(t, uid) {
		assert.True(t, reflect.DeepEqual(before[name], now), "a refused removal changed: %s", name)
	}
}

// TestDeleteUserRefusesLastRegularAdmin (X17f, BR-ORG-02-001): the setup account does not count as a remaining
// administrator, so the last regular one is refused, active or not, deleted or purged; the setup account alone is refused too.
func TestDeleteUserRefusesLastRegularAdmin(t *testing.T) {
	for _, purge := range []bool{false, true} {
		mode := "delete"
		if purge {
			mode = "purge"
		}
		for _, active := range []bool{true, false} {
			name := mode + "-active"
			if !active {
				name = mode + "-inactive"
			}
			t.Run(name, func(t *testing.T) {
				ctx := t.Context()
				regular, _ := lastAdminAccounts(t, "lastadmin-"+name)
				if purge { // a plain deletion owns nothing, so no other rule can refuse it
					_, err := repo_service.CreateRepositoryDirectly(ctx, regular, regular, repo_service.CreateRepoOptions{Name: "kept"}, true)
					require.NoError(t, err)
					require.NoError(t, organization.CreateOrganization(ctx, &organization.Organization{Name: "org-" + name}, regular))
				}
				_, err := db.GetEngine(ctx).ID(regular.ID).Cols("is_active").Update(&user_model.User{IsActive: active})
				require.NoError(t, err)
				regular = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: regular.ID})
				require.Equal(t, active, regular.IsActive)
				before := lastAdminRows(t, regular.ID)

				assertLastAdminRefused(t, user_service.DeleteUser(ctx, regular, purge), regular.ID, before)
			})
		}
		t.Run(mode+"-setup-account-alone", func(t *testing.T) {
			regular, setup := lastAdminAccounts(t, "former-admin")
			_, err := db.GetEngine(t.Context()).ID(regular.ID).Cols("is_admin").Update(&user_model.User{IsAdmin: false})
			require.NoError(t, err)
			before := lastAdminRows(t, setup.ID)

			assertLastAdminRefused(t, user_service.DeleteUser(t.Context(), setup, purge), setup.ID, before)
		})
	}
}

// cleanerErr is what the cleaner of this test package returns: a failure inside the last transaction of a deletion.
var cleanerErr error

func init() {
	slithub_erasure_model.RegisterCleaner("x17f_test", func(context.Context, int64) (int64, error) { return 0, cleanerErr })
}

// TestDeleteUserAllowed (X17f 4.3): a deletion that leaves a regular administrator passes once, and a failed one
// leaves everything.
func TestDeleteUserAllowed(t *testing.T) {
	ctx := t.Context()
	adminflagtest.Reset(t)
	one, two := adminflagtest.Account(t, "regular-one", true), adminflagtest.Account(t, "regular-two", true)
	setup := adminflagtest.Setup(t)

	before := adminflagtest.Read(t, one.ID)
	cleanerErr = errors.New("x17f cleaner stop")
	err := user_service.DeleteUser(ctx, one, false)
	cleanerErr = nil
	require.ErrorContains(t, err, "x17f cleaner stop")
	adminflagtest.Unchanged(t, one.ID, before, "a deletion that failed after the administrator check")
	adminflagtest.Events(t, nil)

	require.NoError(t, user_service.DeleteUser(ctx, one, false))
	assert.True(t, adminflagtest.Gone(t, one.ID))
	adminflagtest.Events(t, map[string]int64{"user:delete": 1})
	before = adminflagtest.Read(t, two.ID)
	for _, purge := range []bool{false, true} {
		err := user_service.DeleteUser(ctx, one, purge)
		assert.True(t, user_model.IsErrUserNotExist(err), "the second call, purge %v: %v", purge, err)
	}
	adminflagtest.Unchanged(t, two.ID, before, "a second deletion of another account")
	adminflagtest.Events(t, map[string]int64{"user:delete": 1})

	bot := &user_model.User{Name: "x17f-bot", LowerName: "x17f-bot", Email: "x17f-bot@noreply.example.org", Type: user_model.UserTypeBot, IsActive: true}
	require.NoError(t, db.Insert(ctx, bot))
	require.NoError(t, user_service.DeleteUser(ctx, bot, false), "a bot beside the last regular administrator")
	assert.True(t, adminflagtest.Gone(t, bot.ID))

	require.NoError(t, user_service.DeleteUser(ctx, setup, false), "the setup account beside a regular administrator")
	assert.True(t, adminflagtest.Gone(t, setup.ID))
	row, err := slithub_recovery_model.GetSetup(ctx)
	require.NoError(t, err)
	require.NotNil(t, row)
	assert.Zero(t, row.UserID)
	codes, err := db.GetEngine(ctx).Count(new(slithub_recovery_model.Code))
	require.NoError(t, err)
	assert.Zero(t, codes)
	adminflagtest.Events(t, map[string]int64{"user:delete": 3})
	adminflagtest.RefusesAll(t, two.ID)
	adminflagtest.Events(t, map[string]int64{"user:delete": 3})
}

// TestDeleteVersusPromotion (X17f 4.3): the flag that decides is the committed one, whatever the caller loaded.
func TestDeleteVersusPromotion(t *testing.T) {
	ctx := t.Context()
	plain := func(u *user_model.User) func() error {
		return func() error { return user_service.DeleteUser(ctx, u, false) }
	}

	t.Run("promoted while the deletion waits", func(t *testing.T) {
		adminflagtest.Reset(t)
		r, u := adminflagtest.Account(t, "regular", true), adminflagtest.Account(t, "target", false)
		adminflagtest.Setup(t)
		fresh := adminflagtest.Reload(t, u.ID)
		require.NoError(t, adminflagtest.Behind(t, func(ctx context.Context) error { return adminflagtest.Promote(ctx, fresh) }, plain(u)))
		assert.True(t, adminflagtest.Gone(t, u.ID))
		assert.True(t, adminflagtest.Reload(t, r.ID).IsAdmin)
	})

	t.Run("promoted as the only one while the deletion waits", func(t *testing.T) {
		adminflagtest.Reset(t)
		r, u := adminflagtest.Account(t, "regular", true), adminflagtest.Account(t, "target", false)
		adminflagtest.Setup(t)
		fresh := adminflagtest.Reload(t, u.ID)
		err := adminflagtest.Behind(t, func(ctx context.Context) error {
			if err := adminflagtest.Promote(ctx, fresh); err != nil {
				return err
			}
			return adminflagtest.Demote(ctx, r)
		}, plain(u))
		adminflagtest.Refused(t, err, u.ID, "the deletion of the administrator who took over")
		assert.True(t, adminflagtest.Reload(t, u.ID).IsAdmin)
	})

	t.Run("deleted while the promotion waits", func(t *testing.T) {
		adminflagtest.Reset(t)
		r, u := adminflagtest.Account(t, "regular", true), adminflagtest.Account(t, "target", false)
		adminflagtest.Setup(t)
		err := adminflagtest.Behind(t, func(ctx context.Context) error { return user_service.DeleteUser(ctx, adminflagtest.Copy(u), false) },
			func() error { return adminflagtest.Promote(ctx, u) })
		assert.True(t, user_model.IsErrUserNotExist(err), "%v", err)
		assert.True(t, adminflagtest.Reload(t, r.ID).IsAdmin)
		adminflagtest.Events(t, map[string]int64{"user:delete": 1})
	})

	t.Run("promotion of one against the deletion of the other", func(t *testing.T) {
		adminflagtest.Reset(t)
		r, u := adminflagtest.Account(t, "regular", true), adminflagtest.Account(t, "target", false)
		adminflagtest.Setup(t)
		errs := adminflagtest.Together(t, func() error { return adminflagtest.Promote(ctx, u) }, plain(r))
		require.NoError(t, errs[0])
		assert.True(t, adminflagtest.Reload(t, u.ID).IsAdmin)
		if adminflagtest.Gone(t, r.ID) {
			require.NoError(t, errs[1])
		} else { // the deletion came first
			adminflagtest.Refused(t, errs[1], r.ID, "the deletion of the only regular administrator")
		}
	})
}

// TestPurgeHold (X17f 2, 4.3): from the disabling commit of a purge until its end the account does not count as a
// remaining administrator, whatever somebody writes to it in between.
func TestPurgeHold(t *testing.T) {
	const stop = "x17f purge stop"
	// before is the start of every case: two regular administrators, the setup account and a hold of another account
	before := func(t *testing.T) (r1, r2, other *user_model.User) {
		adminflagtest.Reset(t)
		r1, r2, other = adminflagtest.Account(t, "regular-one", true), adminflagtest.Account(t, "regular-two", true), adminflagtest.Account(t, "other", false)
		adminflagtest.Setup(t)
		require.NoError(t, slithub_erasure_model.HoldPurge(t.Context(), other.ID))
		return r1, r2, other
	}

	t.Run("while it runs", func(t *testing.T) {
		ctx := t.Context()
		r1, r2, other := before(t)
		reached, goOn := make(chan struct{}, 1), make(chan struct{})
		deleteRepos := *user_service.DeleteOwnerRepos
		defer test.MockVariableValue(user_service.DeleteOwnerRepos, func(ctx context.Context, owner *user_model.User) error {
			reached <- struct{}{}
			select {
			case <-goOn:
				return deleteRepos(ctx, owner)
			case <-ctx.Done(): // the test failed before it released the purge
				return ctx.Err()
			case <-time.After(2 * adminflagtest.Bound):
				return errors.New("the test did not release the purge")
			}
		})()
		done := adminflagtest.Go(func() error { return user_service.DeleteUser(ctx, r2, true) })
		adminflagtest.Wait(t, reached, "the disabling commit of the purge")

		u := adminflagtest.Reload(t, r2.ID)
		assert.False(t, u.IsAdmin)
		assert.True(t, u.ProhibitLogin)
		assert.EqualValues(t, 1, adminflagtest.Holds(t, r2.ID))
		require.NoError(t, adminflagtest.Promote(ctx, u))
		require.NoError(t, user_service.UpdateUser(ctx, u, &user_service.UpdateOptions{MaxRepoCreation: optional.Some(10), FullName: optional.Some("Back again")}))
		require.NoError(t, user_service.UpdateAuth(ctx, u, &user_service.UpdateAuthOptions{Password: optional.Some(util.CryptoRandomString(24)), ProhibitLogin: optional.Some(false)}))
		adminflagtest.RefusesAll(t, r1.ID)

		close(goOn)
		require.NoError(t, adminflagtest.Wait(t, done, "the purge"))
		assert.True(t, adminflagtest.Gone(t, r2.ID))
		assert.Zero(t, adminflagtest.Holds(t, r2.ID))
		assert.EqualValues(t, 1, adminflagtest.Holds(t, other.ID))
		adminflagtest.Events(t, map[string]int64{"user_promote": 1, "user:status:admin": 1, "user:delete": 1})
	})

	for _, c := range []struct {
		name  string
		purge func(ctx context.Context, u *user_model.User) error // ends without the last transaction
	}{
		{"an error", func(ctx context.Context, u *user_model.User) error {
			defer test.MockVariableValue(user_service.DeleteOwnerRepos, func(context.Context, *user_model.User) error { return errors.New(stop) })()
			return user_service.DeleteUser(ctx, u, true)
		}},
		{"a panic", func(ctx context.Context, u *user_model.User) (err error) {
			defer test.MockVariableValue(user_service.DeleteOwnerRepos, func(context.Context, *user_model.User) error { panic(stop) })()
			defer func() { err = fmt.Errorf("%v", recover()) }()
			return user_service.DeleteUser(ctx, u, true)
		}},
		{"the end of the process", func(ctx context.Context, u *user_model.User) error { // the rows of the first commit, and nobody who goes on
			if err := slithub_erasure_model.HoldPurge(ctx, u.ID); err != nil {
				return err
			}
			if err := user_model.UpdateUserCols(ctx, &user_model.User{ID: u.ID, IsRestricted: true, ProhibitLogin: true},
				"is_active", "is_restricted", "is_admin", "prohibit_login", "max_repo_creation", "passwd", "salt", "passwd_hash_algo"); err != nil {
				return err
			}
			return errors.New(stop)
		}},
	} {
		for _, requestID := range []int64{0, 77} {
			name := c.name + " of a direct purge"
			if requestID != 0 {
				name = c.name + " of a purge of a request"
			}
			t.Run(name, func(t *testing.T) {
				r1, r2, other := before(t)
				ctx := t.Context()
				if requestID != 0 {
					ctx = slithub_erasure_model.WithRequest(ctx, requestID)
				}
				require.EqualError(t, c.purge(ctx, r2), stop)
				hold := &slithub_erasure_model.PurgeHold{}
				has, err := db.GetEngine(t.Context()).Where("user_id = ?", r2.ID).Get(hold)
				require.NoError(t, err)
				require.True(t, has, "the hold stays")
				assert.Equal(t, requestID, hold.ErasureID)

				require.NoError(t, adminflagtest.Promote(t.Context(), adminflagtest.Reload(t, r2.ID)))
				adminflagtest.RefusesAll(t, r1.ID)

				require.NoError(t, user_service.DeleteUser(t.Context(), adminflagtest.Reload(t, r2.ID), true), "R1 is the spare administrator")
				assert.True(t, adminflagtest.Gone(t, r2.ID))
				assert.Zero(t, adminflagtest.Holds(t, r2.ID))
				assert.EqualValues(t, 1, adminflagtest.Holds(t, other.ID))
				adminflagtest.Events(t, map[string]int64{"user_promote": 1, "user:status:admin": 1, "user:delete": 1})
			})
		}
	}
}

// purgeShown is what user_purge_start shows for the stored rows of the account, in the form of a decoded event.
func purgeShown(t *testing.T, id int64) map[string]any {
	t.Helper()
	u := adminflagtest.Reload(t, id)
	var rows []*slithub_erasure_model.PurgeHold
	require.NoError(t, db.GetEngine(t.Context()).Where("user_id = ?", id).Find(&rows))
	holds := map[string]any{}
	for _, r := range rows {
		holds[strconv.FormatInt(r.ID, 10)] = float64(r.ErasureID)
	}
	return map[string]any{
		"is_active": u.IsActive, "is_restricted": u.IsRestricted, "is_admin": u.IsAdmin, "prohibit_login": u.ProhibitLogin,
		"max_repo_creation": float64(u.MaxRepoCreation), "purge_holds": holds,
	}
}

// purgeSides returns before and after of an event of user_purge_start.
func purgeSides(e *audit_model.Event) (before, after map[string]any) {
	shown := audit_model.DecodeMetadata(e.Metadata)
	before, _ = shown["before"].(map[string]any)
	after, _ = shown["after"].(map[string]any)
	return before, after
}

// assertShown compares the fields that an event shows. A difference is reported by name only, so no hash reaches the output.
func assertShown(t *testing.T, want, got map[string]any, what string) {
	t.Helper()
	for name, value := range want {
		assert.True(t, reflect.DeepEqual(value, got[name]), "%s shows another %s", what, name)
	}
	for name := range got {
		_, known := want[name]
		assert.True(t, known, "%s shows %s", what, name)
	}
}

func allEvents(t *testing.T) (list []*audit_model.Event) {
	t.Helper()
	require.NoError(t, db.GetEngine(t.Context()).Asc("id").Find(&list))
	return list
}

// TestPurgeAudit (X17f 4.3, A-249): the disabling write of a purge and its event commit together, whoever runs the
// purge and whatever happens to the deletion after it.
func TestPurgeAudit(t *testing.T) {
	const stop = "x17f purge stop"
	// start returns the account as a caller loaded it: without the administrator flag, the repository limit and the
	// password that it has now
	start := func(t *testing.T) (doer, requester, loaded *user_model.User, secrets map[string]string) {
		t.Helper()
		adminflagtest.Reset(t)
		doer, requester, loaded = adminflagtest.Account(t, "doer", true), adminflagtest.Account(t, "requester", true), adminflagtest.Account(t, "target", false)
		_, err := repo_service.CreateRepositoryDirectly(t.Context(), loaded, loaded, repo_service.CreateRepoOptions{Name: "kept"}, true)
		require.NoError(t, err)
		adminflagtest.SetCols(t, loaded.ID, &user_model.User{}, "passwd", "salt", "passwd_hash_algo")
		loaded = adminflagtest.Reload(t, loaded.ID)

		password, stored := util.CryptoRandomString(24), adminflagtest.Copy(loaded)
		require.NoError(t, stored.SetPassword(password))
		stored.IsAdmin, stored.MaxRepoCreation = true, 7
		adminflagtest.SetCols(t, loaded.ID, stored, "is_admin", "max_repo_creation", "passwd", "salt", "passwd_hash_algo")
		return doer, requester, loaded, map[string]string{"password": password, "hash": stored.Passwd, "salt": stored.Salt}
	}

	for _, c := range []struct {
		name      string
		origin    audit_model.Origin
		requestID int64
		in        func(t *testing.T, doer, requester *user_model.User) (ctx context.Context, actor *user_model.User)
	}{
		{"shell", audit_model.OriginCLI, 0, func(t *testing.T, _, _ *user_model.User) (context.Context, *user_model.User) {
			cli := user_model.NewCliUser()
			return audit.WithDoer(audit.WithOrigin(t.Context(), audit_model.OriginCLI), cli), cli
		}},
		{"signed-in administrator", audit_model.OriginUI, 0, func(t *testing.T, doer, _ *user_model.User) (context.Context, *user_model.User) {
			ctx := reqctx.NewRequestContextForTest(t)
			ctx.GetData()[middleware.ContextDataKeySignedUser] = doer
			audit.SetRequestInfo(ctx, audit_model.OriginUI, "192.0.2.1")
			return ctx, doer
		}},
		// the runner of the request wins over the actor of the context
		{"request", audit_model.OriginSystem, 77, func(t *testing.T, doer, requester *user_model.User) (context.Context, *user_model.User) {
			ctx := slithub_erasure_model.WithRequest(audit.WithDoer(t.Context(), requester), 77)
			return adminflag.WithPurgeActor(ctx, doer, requester.ID), doer
		}},
	} {
		t.Run(c.name+", the deletion fails later", func(t *testing.T) {
			doer, requester, loaded, secrets := start(t)
			ctx, actor := c.in(t, doer, requester)
			extra := map[string]any{} // the fields that only after has
			if c.requestID != 0 {
				extra["requested_by"] = float64(requester.ID)
			}

			before := purgeShown(t, loaded.ID)
			require.Equal(t, true, before["is_admin"])
			require.Empty(t, before["purge_holds"])
			restore := test.MockVariableValue(user_service.DeleteOwnerRepos, func(context.Context, *user_model.User) error { return errors.New(stop) })
			err := user_service.DeleteUser(ctx, loaded, true)
			restore()
			require.EqualError(t, err, stop)
			adminflagtest.Events(t, nil)

			disabled := purgeShown(t, loaded.ID)
			holds, _ := disabled["purge_holds"].(map[string]any)
			require.Len(t, holds, 1, "the hold is committed")
			for _, requestID := range holds {
				assert.EqualValues(t, c.requestID, requestID)
			}
			assertShown(t, map[string]any{
				"is_active": false, "is_restricted": true, "is_admin": false, "prohibit_login": true, "max_repo_creation": float64(0), "purge_holds": holds,
			}, disabled, "the disabled account")

			list := adminflagtest.EventsOf(t, adminflag.ActionPurgeStart)
			require.Len(t, list, 1)
			shownBefore, shownAfter := purgeSides(list[0])
			want := maps.Clone(disabled)
			maps.Copy(want, extra)
			want["password"] = "changed"
			assertShown(t, before, shownBefore, "before")
			assertShown(t, want, shownAfter, "after")

			require.NoError(t, user_service.DeleteUser(ctx, adminflagtest.Reload(t, loaded.ID), true))
			assert.True(t, adminflagtest.Gone(t, loaded.ID))
			assert.Zero(t, adminflagtest.Holds(t, loaded.ID))
			adminflagtest.Events(t, map[string]int64{"user:delete": 1})

			first := list[0].ID
			list = adminflagtest.EventsOf(t, adminflag.ActionPurgeStart)
			require.Len(t, list, 2)
			assert.Equal(t, first, list[0].ID)
			shownBefore, shownAfter = purgeSides(list[1])
			assertShown(t, disabled, shownBefore, "before of the repeated purge")
			both, _ := shownAfter["purge_holds"].(map[string]any)
			require.Len(t, both, 2, "the hold of each purge")
			for id := range holds {
				assert.Contains(t, both, id)
			}
			for _, requestID := range both {
				assert.EqualValues(t, c.requestID, requestID)
			}
			want = maps.Clone(disabled) // without password: the first purge removed it
			maps.Copy(want, extra)
			want["purge_holds"] = both
			assertShown(t, want, shownAfter, "after of the repeated purge")

			for _, e := range list {
				assert.Equal(t, actor.ID, e.ActorID)
				assert.Equal(t, actor.Name, e.ActorName)
				assert.Equal(t, c.origin, e.Origin)
				assert.Equal(t, audit_model.EntityRef{Type: audit_model.ScopeUser, ID: loaded.ID, Name: loaded.Name}, e.Scope())
				assert.Equal(t, "Disabled user target for deletion.", e.Message)
			}
			for _, e := range allEvents(t) {
				text := fmt.Sprintf("%+v", *e)
				for name, value := range secrets {
					if strings.Contains(text, value) {
						t.Errorf("the event %s holds the %s", e.Action, name)
					}
				}
			}
		})

		t.Run(c.name+", the event cannot be written", func(t *testing.T) {
			doer, requester, loaded, _ := start(t)
			ctx, _ := c.in(t, doer, requester)
			before, events := adminflagtest.Read(t, loaded.ID), len(allEvents(t))

			called := false
			restore := test.MockVariableValue(user_service.DeleteOwnerRepos, func(context.Context, *user_model.User) error {
				called = true
				return errors.New(stop)
			})
			repair := adminflagtest.BreakAudit(t)
			err := user_service.DeleteUser(ctx, loaded, true)
			repair()
			restore()
			require.Error(t, err)
			assert.False(t, called, "the purge went on without its event: %v", err)
			adminflagtest.Unchanged(t, loaded.ID, before, "a purge without its event")
			assert.Len(t, allEvents(t), events)

			require.NoError(t, user_service.DeleteUser(ctx, loaded, true))
			assert.True(t, adminflagtest.Gone(t, loaded.ID))
			assert.Len(t, adminflagtest.EventsOf(t, adminflag.ActionPurgeStart), 1)
			adminflagtest.Events(t, map[string]int64{"user:delete": 1})
		})
	}

	t.Run("no purge starts", func(t *testing.T) {
		ctx := t.Context()
		adminflagtest.Reset(t)
		regular, plain := adminflagtest.Account(t, "regular", true), adminflagtest.Account(t, "plain", false)
		adminflagtest.Setup(t)
		adminflagtest.Refused(t, user_service.DeleteUser(ctx, regular, true), regular.ID, "the purge")

		owner := adminflagtest.Reload(t, 2)
		_, err := slithub_apps.Create(ctx, owner, adminflagtest.Reload(t, 3), structs.CreateSlithubAppOption{
			Name: "x17f-purge-app", Visibility: "public",
			RedirectURIs: []string{"http://localhost:9/cb"}, DefaultPermissions: map[string]string{"contents": "read"},
		})
		require.NoError(t, err)
		require.ErrorIs(t, user_service.DeleteUser(ctx, owner, true), util.ErrAlreadyExist, "the last owner of an app")

		require.NoError(t, user_service.DeleteUser(ctx, plain, false))
		assert.Empty(t, adminflagtest.EventsOf(t, adminflag.ActionPurgeStart))
		adminflagtest.Events(t, map[string]int64{"user:delete": 1})
	})
}

// TestDeleteInactiveUsersSkipsLastAdmin (X17f 4.3): the cleanup keeps the last regular administrator and goes on.
func TestDeleteInactiveUsersSkipsLastAdmin(t *testing.T) {
	ctx := t.Context()
	adminflagtest.Reset(t)
	_, err := db.GetEngine(ctx).Where("is_active = ?", false).Cols("is_active").Update(&user_model.User{IsActive: true}) // the fixture accounts are no subject
	require.NoError(t, err)
	r := adminflagtest.Account(t, "regular", true)
	adminflagtest.Setup(t)
	adminflagtest.SetCols(t, r.ID, &user_model.User{IsActive: false}, "is_active")
	before := adminflagtest.Read(t, r.ID)

	require.NoError(t, user_service.DeleteInactiveUsers(ctx, 0), "only the protected account")
	adminflagtest.Unchanged(t, r.ID, before, "a skipped deletion")
	adminflagtest.Events(t, nil)

	other := adminflagtest.Account(t, "ordinary", false)
	adminflagtest.SetCols(t, other.ID, &user_model.User{IsActive: false}, "is_active")
	require.NoError(t, user_service.DeleteInactiveUsers(ctx, 0), "with an ordinary account beside it")
	assert.True(t, adminflagtest.Gone(t, other.ID))
	adminflagtest.Unchanged(t, r.ID, before, "a skipped deletion")
	adminflagtest.Events(t, map[string]int64{"user:delete": 1})

	ended, cancel := context.WithCancel(ctx)
	cancel()
	err = user_service.DeleteInactiveUsers(ended, 0)
	require.Error(t, err)
	assert.False(t, user_model.IsErrDeleteLastAdminUser(err), "%v", err)
}
