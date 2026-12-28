// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package user_test // slithub: BR-ADMIN-01-030

import (
	"context"
	"reflect"
	"strings"
	"testing"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_erasure_model "gitea.dev/models/slithub/erasure"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/test"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web/middleware"
	_ "gitea.dev/services/auth/source/db"   // registers the local source of GetSourceByID(0)
	_ "gitea.dev/services/auth/source/ldap" // registers the configuration type of the directory source
	"gitea.dev/services/contexttest"
	"gitea.dev/services/slithub/adminflag"
	"gitea.dev/services/slithub/adminflag/adminflagtest"
	slithub_erasure "gitea.dev/services/slithub/erasure"
	user_service "gitea.dev/services/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAdminEditPromoteAudited (X4-41, A-52 b): the admin user edit records user_promote and user_demote with the
// signed-in administrator as actor; demoting the last administrator is refused with no event.
func TestAdminEditPromoteAudited(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	defer test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase)()
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	ctx, _ := contexttest.MockContext(t, "/-/admin/users/2/edit")
	ctx.Data[middleware.ContextDataKeySignedUser] = admin
	events := func(action audit_model.Action) []*audit_model.Event {
		var es []*audit_model.Event
		require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", string(action)).Find(&es))
		return es
	}

	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	require.NoError(t, user_service.UpdateUser(ctx, u, &user_service.UpdateOptions{IsAdmin: user_service.UpdateOptionFieldFromValue(true)}))
	assert.True(t, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}).IsAdmin)
	require.NoError(t, user_service.UpdateUser(ctx, u, &user_service.UpdateOptions{IsAdmin: user_service.UpdateOptionFieldFromValue(false)}))
	assert.False(t, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}).IsAdmin)
	for _, a := range []audit_model.Action{adminflag.ActionUserPromote, adminflag.ActionUserDemote} {
		es := events(a)
		require.Len(t, es, 1, a)
		assert.Equal(t, admin.ID, es[0].ActorID, a)
	}

	_, err := db.GetEngine(t.Context()).Where("id <> ?", admin.ID).Cols("is_admin").Update(&user_model.User{IsAdmin: false})
	require.NoError(t, err)
	err = user_service.UpdateUser(ctx, admin, &user_service.UpdateOptions{IsAdmin: user_service.UpdateOptionFieldFromValue(false)})
	assert.True(t, user_model.IsErrDeleteLastAdminUser(err), err)
	assert.Len(t, events(adminflag.ActionUserDemote), 1, "no event for the refused demotion")
	assert.True(t, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1}).IsAdmin)
}

// TestUpdateUserRefusesLastRegularAdmin (X17f, BR-ORG-02-001): the last regular administrator beside the setup account
// cannot be demoted; the account keeps the flag and there is no event.
func TestUpdateUserRefusesLastRegularAdmin(t *testing.T) {
	regular, _ := lastAdminAccounts(t, "lastadmin-demote")
	before := lastAdminRows(t, regular.ID)

	err := user_service.UpdateUser(t.Context(), regular, &user_service.UpdateOptions{IsAdmin: user_service.UpdateOptionFieldFromValue(false)})
	assertLastAdminRefused(t, err, regular.ID, before)
	assert.True(t, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: regular.ID}).IsAdmin)
}

// signedIn gives u an access token and a remembered sign-in, which a refused edit must not end.
func signedIn(t *testing.T, u *user_model.User) {
	t.Helper()
	require.NoError(t, auth_model.NewAccessToken(t.Context(), &auth_model.AccessToken{UID: u.ID, Name: "x17f"}))
	require.NoError(t, db.Insert(t.Context(), &auth_model.AuthToken{ID: util.CryptoRandomString(10), TokenHash: util.CryptoRandomString(64), UserID: u.ID, ExpiresUnix: timeutil.TimeStampNow() + 3600}))
}

// TestAdminEditContest (X17f 4.2): an administrator's edit is stored completely or not at all, judged by what other
// transactions committed while it waited.
func TestAdminEditContest(t *testing.T) {
	ctx := t.Context()
	const newAddress = "new-address@example.com"
	// start makes R1, R2 and S; edit is S's edit of R1 with every kind of change
	start := func(t *testing.T) (r1, r2, s *user_model.User) {
		adminflagtest.Reset(t)
		r1, r2 = adminflagtest.Account(t, "regular-one", true), adminflagtest.Account(t, "regular-two", true)
		signedIn(t, r1)
		return r1, r2, adminflagtest.Setup(t)
	}
	password := util.CryptoRandomString(24)
	edit := func(ctx context.Context, doer, u *user_model.User) (user_service.AdminEditStage, error) {
		return user_service.AdminEdit(ctx, doer, u,
			&user_service.UpdateAuthOptions{Password: optional.Some(password), MustChangePassword: optional.Some(true), ProhibitLogin: optional.Some(true)},
			optional.Some(newAddress),
			&user_service.UpdateOptions{IsAdmin: user_service.UpdateOptionFieldFromValue(false), FullName: optional.Some("Edited")})
	}

	for _, c := range []struct {
		name   string
		remove func(ctx context.Context, r2, s *user_model.User) error
		events map[string]int64
	}{
		{"demoted", func(ctx context.Context, r2, _ *user_model.User) error { return adminflagtest.Demote(ctx, r2) }, map[string]int64{"user_demote": 1, "user:status:admin": 1}},
		{"admitted for deletion", func(ctx context.Context, r2, s *user_model.User) error {
			_, err := slithub_erasure.Submit(ctx, s, slithub_erasure.SubmitOptions{Kind: slithub_erasure_model.KindDelete, UserID: r2.ID})
			return err
		}, map[string]int64{"erasure_submit": 1}},
		{"purged", func(ctx context.Context, r2, _ *user_model.User) error { return user_service.DeleteUser(ctx, r2, true) }, map[string]int64{"user:delete": 1}},
	} {
		t.Run("the other administrator is "+c.name, func(t *testing.T) {
			r1, r2, s := start(t)
			before, loaded := adminflagtest.Read(t, r1.ID), *r1
			var stage user_service.AdminEditStage
			err := adminflagtest.Behind(t, func(ctx context.Context) error { return c.remove(ctx, r2, s) },
				func() (err error) { stage, err = edit(ctx, s, r1); return err })
			adminflagtest.Refused(t, err, r1.ID, "the edit")
			assert.Equal(t, user_service.AdminEditUser, stage)
			adminflagtest.Unchanged(t, r1.ID, before, "a refused edit")
			assert.True(t, reflect.DeepEqual(&loaded, r1), "the account of the caller is as loaded")
			adminflagtest.Events(t, c.events)
		})
	}

	t.Run("the edit comes first", func(t *testing.T) {
		r1, r2, s := start(t)
		err := adminflagtest.Behind(t, func(ctx context.Context) error { _, err := edit(ctx, s, r1); return err }, // the whole edit is the holding transaction
			func() error { return adminflagtest.Demote(ctx, r2) })
		adminflagtest.Refused(t, err, r2.ID, "the demotion behind the edit")
		got := adminflagtest.Reload(t, r1.ID)
		assert.False(t, got.IsAdmin)
		assert.True(t, got.ProhibitLogin)
		assert.True(t, got.MustChangePassword)
		assert.Equal(t, "Edited", got.FullName)
		assert.Equal(t, newAddress, got.Email)
		assert.True(t, got.ValidatePassword(password), "the new password")
		unittest.AssertNotExistsBean(t, &auth_model.AuthToken{UserID: r1.ID})
		unittest.AssertExistsAndLoadBean(t, &user_model.EmailAddress{UID: r1.ID, Email: newAddress, IsPrimary: true})
		assert.Equal(t, got.FullName, r1.FullName, "the caller holds the stored account")
		adminflagtest.Events(t, map[string]int64{"user_demote": 1, "user:status:admin": 1})
	})

	for _, c := range []struct {
		name string
		end  func(ctx context.Context, r2, s *user_model.User) error
	}{
		{"demoted", func(ctx context.Context, r2, _ *user_model.User) error { return adminflagtest.Demote(ctx, r2) }},
		{"blocked by a deletion request", func(ctx context.Context, r2, s *user_model.User) error {
			_, err := slithub_erasure.Submit(ctx, s, slithub_erasure.SubmitOptions{Kind: slithub_erasure_model.KindDelete, UserID: r2.ID})
			return err
		}},
		{"made inactive", func(ctx context.Context, r2, _ *user_model.User) error { return adminflagtest.Deactivate(ctx, r2) }},
	} {
		for what, options := range map[string]struct {
			auth *user_service.UpdateAuthOptions
			user *user_service.UpdateOptions
		}{
			"a block":     {&user_service.UpdateAuthOptions{ProhibitLogin: optional.Some(true)}, &user_service.UpdateOptions{}},
			"a promotion": {&user_service.UpdateAuthOptions{}, &user_service.UpdateOptions{IsAdmin: user_service.UpdateOptionFieldFromValue(true)}},
		} {
			t.Run("the waiting actor is "+c.name+" before "+what, func(t *testing.T) {
				_, r2, s := start(t)
				u := adminflagtest.Account(t, "plain", false)
				before := adminflagtest.Read(t, u.ID)
				var stage user_service.AdminEditStage
				err := adminflagtest.Behind(t, func(ctx context.Context) error { return c.end(ctx, adminflagtest.Copy(r2), s) }, func() (err error) {
					stage, err = user_service.AdminEdit(ctx, r2, u, options.auth, optional.None[string](), options.user)
					return err
				})
				require.ErrorIs(t, err, adminflag.ErrActor)
				assert.Equal(t, user_service.AdminEditActor, stage)
				adminflagtest.Unchanged(t, u.ID, before, "an edit of a former administrator")
			})
		}
	}

	t.Run("the provider controls the flag", func(t *testing.T) {
		adminflagtest.Reset(t)
		r, s := adminflagtest.Account(t, "regular", true), adminflagtest.Setup(t)
		source := adminflagtest.DirectorySource(t, "x17f-ldap")
		adminflagtest.SetCols(t, r.ID, &user_model.User{LoginType: auth_model.LDAP, LoginSource: source}, "login_type", "login_source")
		before := adminflagtest.Read(t, r.ID)
		stage, err := edit(ctx, s, r)
		require.ErrorIs(t, err, util.ErrPermissionDenied, "before the last-administrator refusal")
		assert.False(t, user_model.IsErrDeleteLastAdminUser(err))
		assert.Equal(t, user_service.AdminEditUser, stage)
		adminflagtest.Unchanged(t, r.ID, before, "a refused edit")
	})

	t.Run("a block or a deactivation alone", func(t *testing.T) {
		adminflagtest.Reset(t)
		r, s := adminflagtest.Account(t, "regular", true), adminflagtest.Setup(t)
		_, err := user_service.AdminEdit(ctx, s, r, &user_service.UpdateAuthOptions{ProhibitLogin: optional.Some(true)}, optional.None[string](), &user_service.UpdateOptions{})
		require.NoError(t, err)
		_, err = user_service.AdminEdit(ctx, s, r, &user_service.UpdateAuthOptions{}, optional.None[string](), &user_service.UpdateOptions{IsActive: optional.Some(false)})
		require.NoError(t, err)
		got := adminflagtest.Reload(t, r.ID)
		assert.True(t, got.ProhibitLogin)
		assert.False(t, got.IsActive)
		assert.True(t, got.IsAdmin)
	})
}

// TestUpdateAuthIntent (X17f 4.2): UpdateAuth writes the present options only, so an account that was loaded before an
// admission cannot open the sign-in; a present block option is a decision even when the value does not change.
func TestUpdateAuthIntent(t *testing.T) {
	ctx := t.Context()
	adminflagtest.Reset(t)
	doer := adminflagtest.Account(t, "doer", true)
	source := adminflagtest.DirectorySource(t, "x17f-ldap")
	for _, c := range []struct {
		name    string
		opts    *user_service.UpdateAuthOptions
		blocked bool
		hold    string
	}{
		{"nothing", &user_service.UpdateAuthOptions{}, true, slithub_erasure_model.HoldHeld},
		{"a password", &user_service.UpdateAuthOptions{Password: optional.Some(util.CryptoRandomString(24))}, true, slithub_erasure_model.HoldHeld},
		{"a source", &user_service.UpdateAuthOptions{LoginSource: optional.Some(source), LoginName: optional.Some("x17f")}, true, slithub_erasure_model.HoldHeld},
		{"the same block", &user_service.UpdateAuthOptions{ProhibitLogin: optional.Some(true)}, true, slithub_erasure_model.HoldIndependent},
		{"no block", &user_service.UpdateAuthOptions{ProhibitLogin: optional.Some(false)}, false, slithub_erasure_model.HoldEnded},
	} {
		u := adminflagtest.Account(t, "u-"+strings.ReplaceAll(c.name, " ", "-"), false)
		_, err := slithub_erasure.Submit(ctx, doer, slithub_erasure.SubmitOptions{Kind: slithub_erasure_model.KindDelete, UserID: u.ID})
		require.NoError(t, err)
		adminflagtest.SetCols(t, u.ID, &user_model.User{MustChangePassword: true, FullName: "Meanwhile"}, "must_change_password", "full_name")

		require.False(t, u.ProhibitLogin, "loaded before the admission")
		require.NoError(t, user_service.UpdateAuth(ctx, u, c.opts), c.name)
		got := adminflagtest.Reload(t, u.ID)
		assert.Equal(t, c.blocked, got.ProhibitLogin, c.name)
		assert.True(t, got.MustChangePassword, "%s: a value that somebody else wrote", c.name)
		assert.Equal(t, "Meanwhile", got.FullName, c.name)
		assert.Equal(t, c.opts.LoginSource.Value(), got.LoginSource, c.name)
		if c.opts.Password.Has() {
			assert.True(t, got.ValidatePassword(c.opts.Password.Value()), c.name)
		}
		list := adminflagtest.Requests(t, u.ID)
		require.Len(t, list, 1, c.name)
		assert.Equal(t, c.hold, list[0].LoginHold, c.name)
	}
}

// TestAdminEditAuditFailure (X17f 4.2): when an event of the edit cannot be written, also one that reports no error to
// its caller, nothing of the edit is stored.
func TestAdminEditAuditFailure(t *testing.T) {
	ctx := t.Context()
	adminflagtest.Reset(t)
	doer, u := adminflagtest.Account(t, "doer", true), adminflagtest.Account(t, "target", false)
	signedIn(t, u)
	_, err := slithub_erasure.Submit(ctx, doer, slithub_erasure.SubmitOptions{Kind: slithub_erasure_model.KindDelete, UserID: u.ID})
	require.NoError(t, err) // a held request, so the decision about the block also changes a hold

	const newAddress = "new-address@example.com"
	password := util.CryptoRandomString(24)
	name := func() *user_service.UpdateOptions {
		return &user_service.UpdateOptions{FullName: optional.Some("Edited")}
	}
	all := func() (*user_service.UpdateAuthOptions, optional.Option[string], *user_service.UpdateOptions) {
		return &user_service.UpdateAuthOptions{Password: optional.Some(password), ProhibitLogin: optional.Some(true)}, optional.Some(newAddress), name()
	}
	before := adminflagtest.Read(t, u.ID)
	repair := adminflagtest.BreakAudit(t)
	for _, c := range []struct {
		name  string
		stage user_service.AdminEditStage
		opts  func() (*user_service.UpdateAuthOptions, optional.Option[string], *user_service.UpdateOptions)
	}{
		{"a block, a password, an address and a name", user_service.AdminEditAuth, all},
		{"a password, an address and a name", user_service.AdminEditAuth, func() (*user_service.UpdateAuthOptions, optional.Option[string], *user_service.UpdateOptions) {
			return &user_service.UpdateAuthOptions{Password: optional.Some(password)}, optional.Some(newAddress), name()
		}},
		{"an address and a name", user_service.AdminEditEmail, func() (*user_service.UpdateAuthOptions, optional.Option[string], *user_service.UpdateOptions) {
			return &user_service.UpdateAuthOptions{}, optional.Some(newAddress), name()
		}},
		{"a deactivation and a name", user_service.AdminEditUser, func() (*user_service.UpdateAuthOptions, optional.Option[string], *user_service.UpdateOptions) {
			return &user_service.UpdateAuthOptions{}, optional.None[string](), &user_service.UpdateOptions{IsActive: optional.Some(false), FullName: optional.Some("Edited")}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			target := adminflagtest.Reload(t, u.ID)
			loaded := *target
			auth, email, opts := c.opts()
			stage, err := user_service.AdminEdit(ctx, doer, target, auth, email, opts)
			require.Error(t, err)
			assert.Equal(t, c.stage, stage)
			adminflagtest.Unchanged(t, u.ID, before, "an edit without its event")
			assert.True(t, reflect.DeepEqual(&loaded, target), "the account of the caller is as loaded")
		})
	}

	repair()
	auth, email, opts := all()
	_, err = user_service.AdminEdit(ctx, doer, adminflagtest.Reload(t, u.ID), auth, email, opts)
	require.NoError(t, err)
	got := adminflagtest.Reload(t, u.ID)
	assert.True(t, got.ProhibitLogin)
	assert.True(t, got.ValidatePassword(password), "the new password")
	assert.Equal(t, newAddress, got.Email)
	assert.Equal(t, "Edited", got.FullName)
	unittest.AssertNotExistsBean(t, &auth_model.AuthToken{UserID: u.ID})
	assert.Equal(t, slithub_erasure_model.HoldIndependent, adminflagtest.Requests(t, u.ID)[0].LoginHold)
	assert.Len(t, adminflagtest.EventsOf(t, adminflag.ActionProhibitLoginSet), 1)
}

// TestUpdateAuthAuditFailure (X17f 4.6, T14): a direct UpdateAuth whose event cannot be written returns an error and
// stores nothing, also no other event of the call. A second try works on the account that is loaded again.
func TestUpdateAuthAuditFailure(t *testing.T) {
	ctx := t.Context()
	oldPassword, newPassword := util.CryptoRandomString(24), util.CryptoRandomString(24)
	// start makes a target with the old password, two remembered sign-ins and a deletion request that holds its block
	start := func(t *testing.T, directory bool) *user_model.User {
		t.Helper()
		adminflagtest.Reset(t)
		doer, u := adminflagtest.Account(t, "doer", true), adminflagtest.Account(t, "target", false)
		_, err := slithub_erasure.Submit(ctx, doer, slithub_erasure.SubmitOptions{Kind: slithub_erasure_model.KindDelete, UserID: u.ID})
		require.NoError(t, err)
		require.NoError(t, u.SetPassword(oldPassword))
		u.MustChangePassword = true
		cols := []string{"passwd", "passwd_hash_algo", "salt", "must_change_password"}
		if directory {
			u.LoginType, u.LoginSource, u.LoginName = auth_model.LDAP, adminflagtest.DirectorySource(t, "x17f-ldap"), "target"
			cols = append(cols, "login_type", "login_source", "login_name")
		}
		adminflagtest.SetCols(t, u.ID, u, cols...)
		signedIn(t, u)
		signedIn(t, u)
		return adminflagtest.Reload(t, u.ID)
	}

	for _, c := range []struct {
		name      string
		directory bool // a directory account gets the local source with the password, else must_change_password ends
		fault     func(t *testing.T) (repair func())
	}{
		{"no event can be written", false, adminflagtest.BreakAudit},
		{"only the password event is refused", true, func(t *testing.T) func() {
			return adminflagtest.RefuseEvent(t, audit_model.UserPassword, "")
		}},
		{"only the source event is refused", true, func(t *testing.T) func() {
			return adminflagtest.RefuseEvent(t, audit_model.UserAuthenticationSource, "")
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			u := start(t, c.directory)
			opts, actions := &user_service.UpdateAuthOptions{Password: optional.Some(newPassword)}, []audit_model.Action{audit_model.UserPassword}
			if c.directory {
				opts.LoginSource = optional.Some(int64(0))
				actions = append(actions, audit_model.UserAuthenticationSource)
			} else {
				opts.MustChangePassword = optional.Some(false)
			}
			before, all := adminflagtest.Read(t, u.ID), adminflagtest.AllEvents(t)
			require.Len(t, *before["sign-in tokens"].(*[]*auth_model.AuthToken), 2)

			repair := c.fault(t)
			err := user_service.UpdateAuth(ctx, u, opts)
			repair()
			assert.Error(t, err, "a change without its event reports success")
			adminflagtest.Unchanged(t, u.ID, before, "a change without its event")
			got := adminflagtest.Reload(t, u.ID)
			assert.True(t, got.ValidatePassword(oldPassword), "the old password is valid")
			assert.False(t, got.ValidatePassword(newPassword), "the new password is valid")
			assert.True(t, reflect.DeepEqual(all, adminflagtest.AllEvents(t)), "another event of the call is stored")

			require.NoError(t, user_service.UpdateAuth(ctx, adminflagtest.Reload(t, u.ID), opts), "the second try")
			got = adminflagtest.Reload(t, u.ID)
			assert.True(t, got.ValidatePassword(newPassword), "the new password is valid")
			assert.False(t, got.ValidatePassword(oldPassword), "the old password is valid")
			assert.Equal(t, c.directory, got.MustChangePassword)
			assert.True(t, got.IsLocal())
			assert.Zero(t, got.LoginSource)
			unittest.AssertNotExistsBean(t, &auth_model.AuthToken{UserID: u.ID})
			for _, action := range actions {
				assert.Len(t, adminflagtest.EventsOf(t, action), 1, action)
			}
		})
	}
}

// TestUpdateUserAuditFailure (X17f 4.2, T15): the first lost event ends an UpdateUser with an error, so no later event
// of the call is stored for a change that was rolled back.
func TestUpdateUserAuditFailure(t *testing.T) {
	ctx := t.Context()
	const newAddress = "new-address@example.com"
	password := util.CryptoRandomString(24)
	options := func() *user_service.UpdateOptions {
		return &user_service.UpdateOptions{
			IsActive: optional.Some(false), IsRestricted: optional.Some(true), Visibility: optional.Some(structs.VisibleTypePrivate), FullName: optional.Some("Edited"),
		}
	}

	for _, c := range []struct {
		name  string
		every bool // the audit chain is down, so an edit with a password or an address would fail at that stage
		fault func(t *testing.T) (repair func())
	}{
		{"only the first event is refused", false, func(t *testing.T) func() {
			return adminflagtest.RefuseEvent(t, audit_model.UserActive, "")
		}},
		{"only the last event is refused", false, func(t *testing.T) func() {
			return adminflagtest.RefuseEvent(t, audit_model.UserVisibility, "")
		}},
		{"no event can be written", true, adminflagtest.BreakAudit},
	} {
		for _, edit := range []bool{false, true} {
			name := "UpdateUser, " + c.name
			if edit {
				name = "AdminEdit, " + c.name
			}
			t.Run(name, func(t *testing.T) {
				adminflagtest.Reset(t)
				doer, u := adminflagtest.Account(t, "doer", true), adminflagtest.Account(t, "target", false)
				signedIn(t, u)
				actions := []audit_model.Action{audit_model.UserActive, audit_model.UserRestricted, audit_model.UserVisibility}
				call := func(u *user_model.User) (user_service.AdminEditStage, error) {
					return "", user_service.UpdateUser(ctx, u, options())
				}
				var failed user_service.AdminEditStage
				if edit {
					failed = user_service.AdminEditUser
					auth, email := &user_service.UpdateAuthOptions{}, optional.None[string]()
					if !c.every {
						auth.Password, email = optional.Some(password), optional.Some(newAddress)
						actions = append(actions, audit_model.UserPassword, audit_model.UserEmailPrimaryChange)
					}
					call = func(u *user_model.User) (user_service.AdminEditStage, error) {
						return user_service.AdminEdit(ctx, doer, u, auth, email, options())
					}
				}
				before, all := adminflagtest.Read(t, u.ID), adminflagtest.AllEvents(t)

				repair := c.fault(t)
				stage, err := call(u)
				repair()
				assert.Error(t, err, "a change without its event reports success")
				assert.Equal(t, failed, stage)
				adminflagtest.Unchanged(t, u.ID, before, "a change without its event")
				assert.True(t, reflect.DeepEqual(all, adminflagtest.AllEvents(t)), "another event of the call is stored")

				_, err = call(adminflagtest.Reload(t, u.ID))
				require.NoError(t, err, "the second try")
				got := adminflagtest.Reload(t, u.ID)
				assert.False(t, got.IsActive)
				assert.True(t, got.IsRestricted)
				assert.Equal(t, structs.VisibleTypePrivate, got.Visibility)
				assert.Equal(t, "Edited", got.FullName)
				if edit && !c.every {
					assert.True(t, got.ValidatePassword(password), "the new password is valid")
					assert.Equal(t, newAddress, got.Email)
				}
				for _, action := range actions {
					assert.Len(t, adminflagtest.EventsOf(t, action), 1, action)
				}
			})
		}
	}

	t.Run("a call that writes no event", func(t *testing.T) {
		adminflagtest.Reset(t)
		u := adminflagtest.Account(t, "target", false)
		repair := adminflagtest.BreakAudit(t)
		err := user_service.UpdateUser(ctx, u, &user_service.UpdateOptions{FullName: optional.Some("Edited"), SetLastLogin: true})
		repair()
		require.NoError(t, err)
		got := adminflagtest.Reload(t, u.ID)
		assert.Equal(t, "Edited", got.FullName)
		assert.NotZero(t, got.LastLoginUnix)
		assert.Empty(t, adminflagtest.AllEvents(t))
	})
}
