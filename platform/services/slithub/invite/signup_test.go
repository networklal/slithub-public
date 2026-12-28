// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package invite

import (
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/repodeletion"
	slithub_share "gitea.dev/models/slithub/share"
	"gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/base"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const signUpToken = "w19signuptoken0123456789a"

// closedSignUp is the state the rule is for: sign-up closed, mail on, no invitation or enforcement of another test.
func closedSignUp(t *testing.T) {
	prepare(t)
	mailOn(t)
	t.Cleanup(test.MockVariableValue(&setting.Service.DisableRegistration, true))
	t.Cleanup(test.MockVariableValue(&setting.Service.EnablePasswordSignInForm, true)) // the default of auth.password_signin_enabled
	t.Cleanup(test.MockVariableValue(&setting.Service.AllowOnlyExternalRegistration, false))
	clean := func() {
		for _, bean := range []any{new(slithub_share.Invitation), new(organization.TeamInvite), new(ssoenforce.Enforcement), new(repodeletion.RepoDeletion)} {
			_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
			require.NoError(t, err)
		}
		registry.Replace(nil)
		grouptree.SetPending(nil)
	}
	clean()
}

// signUpInvite invites by e-mail with signUpToken as its token and returns the accept path.
func signUpInvite(t *testing.T, doer int64, target Target, email string) (string, *slithub_share.Invitation) {
	role := ""
	if target.Repo != nil {
		role = "developer"
	}
	res, err := Invite(t.Context(), usr(t, doer), target, email, role, time.Time{})
	require.NoError(t, err)
	inv, err := slithub_share.GetInvitationByID(t.Context(), res.ID)
	require.NoError(t, err)
	if target.Repo != nil {
		set(t, "UPDATE slithub_invitation SET token_hash = ? WHERE id = ?", slithub_share.HashToken(signUpToken), inv.ID)
		return "/repo/invite/" + signUpToken, inv
	}
	set(t, "UPDATE team_invite SET token = ? WHERE id = ?", base.EncodeSha256(signUpToken), inv.TeamInviteID)
	return "/org/invite/" + signUpToken, inv
}

func set(t *testing.T, sql string, args ...any) {
	_, err := db.Exec(t.Context(), append([]any{sql}, args...)...)
	require.NoError(t, err)
}

func projectTarget(t *testing.T, repoID int64) Target {
	return Target{Repo: unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: repoID}), SignUp: true}
}

func signUpTeam(t *testing.T) Target {
	tt := teamTarget(t)
	tt.SignUp = true
	return tt
}

func found(t *testing.T, path string) bool {
	inv, err := SignUpInvitation(t.Context(), path)
	require.NoError(t, err)
	return inv != nil
}

func TestInviteStoresSignUp(t *testing.T) {
	closedSignUp(t)
	plainTeam, plainRepo := teamTarget(t), projectTarget(t, 3)
	plainRepo.SignUp = false
	_, a := signUpInvite(t, 1, signUpTeam(t), "a@example.com")
	res, err := Invite(t.Context(), usr(t, 1), plainTeam, "b@example.com", "", time.Time{})
	require.NoError(t, err)
	b, err := slithub_share.GetInvitationByID(t.Context(), res.ID)
	require.NoError(t, err)
	res, err = Invite(t.Context(), usr(t, 1), plainRepo, "c@example.com", "developer", time.Time{})
	require.NoError(t, err)
	c, err := slithub_share.GetInvitationByID(t.Context(), res.ID)
	require.NoError(t, err)
	_, d := signUpInvite(t, 1, projectTarget(t, 3), "d@example.com")
	assert.Equal(t, []int{1, 0, 0, 1}, []int{a.Signup, b.Signup, c.Signup, d.Signup})

	set(t, "UPDATE slithub_invitation SET created_unix = created_unix - ?", 10*daySecs)
	require.NoError(t, RunDue(t.Context(), usr(t, 1)))
	got, err := slithub_share.GetInvitationByID(t.Context(), d.ID)
	require.NoError(t, err)
	require.Positive(t, got.RemindersSent)
	assert.Equal(t, 1, got.Signup, "a reminder keeps the value")
}

func TestSignUpInvitation(t *testing.T) {
	team := func(t *testing.T) (string, *slithub_share.Invitation) {
		return signUpInvite(t, 1, signUpTeam(t), "invitee@example.com")
	}
	project := func(repoID int64) func(t *testing.T) (string, *slithub_share.Invitation) {
		return func(t *testing.T) (string, *slithub_share.Invitation) {
			return signUpInvite(t, 1, projectTarget(t, repoID), "invitee@example.com")
		}
	}
	age := func(seconds int64) func(t *testing.T, inv *slithub_share.Invitation) {
		return func(t *testing.T, inv *slithub_share.Invitation) {
			set(t, "UPDATE slithub_invitation SET created_unix = ? WHERE id = ?", time.Now().Unix()-seconds, inv.ID)
		}
	}
	column := func(sql string, args ...any) func(t *testing.T, inv *slithub_share.Invitation) {
		return func(t *testing.T, inv *slithub_share.Invitation) {
			set(t, "UPDATE slithub_invitation SET "+sql+" WHERE id = ?", append(args, inv.ID)...)
		}
	}
	inviter := func(sql string) func(t *testing.T, inv *slithub_share.Invitation) {
		return func(t *testing.T, _ *slithub_share.Invitation) {
			set(t, "UPDATE `user` SET "+sql+" WHERE id = ?", false, 1)
		}
	}

	t.Run("counts", func(t *testing.T) {
		for _, mk := range []func(t *testing.T) (string, *slithub_share.Invitation){team, project(3)} {
			closedSignUp(t)
			path, inv := mk(t)
			got, err := SignUpInvitation(t.Context(), path)
			require.NoError(t, err)
			require.NotNil(t, got)
			assert.Equal(t, inv.ID, got.ID)
		}
		closedSignUp(t)
		path, inv := project(3)(t)
		age(90*daySecs-30)(t, inv)
		assert.True(t, found(t, path), "just younger than 90 days")
	})

	for _, c := range []struct {
		name   string
		mk     func(t *testing.T) (string, *slithub_share.Invitation)
		change func(t *testing.T, inv *slithub_share.Invitation)
	}{
		{"sign-up open", team, func(t *testing.T, _ *slithub_share.Invitation) {
			t.Cleanup(test.MockVariableValue(&setting.Service.DisableRegistration, false))
		}},
		{"external registration only", team, func(t *testing.T, _ *slithub_share.Invitation) {
			t.Cleanup(test.MockVariableValue(&setting.Service.AllowOnlyExternalRegistration, true))
		}},
		{"password sign-in off", team, func(t *testing.T, _ *slithub_share.Invitation) {
			registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyAuthPasswordSigninEnabled, Value: false}})
			t.Cleanup(func() { registry.Replace(nil) })
		}},
		{"instance single sign-on enforcement", team, func(t *testing.T, _ *slithub_share.Invitation) {
			require.NoError(t, ssoenforce.InsertEnforcement(t.Context(), 0, 1))
		}},
		{"team invitation without side row", team, func(t *testing.T, inv *slithub_share.Invitation) {
			require.NoError(t, slithub_share.DeleteInvitation(t.Context(), inv.ID))
		}},
		{"signup 0", team, column("signup = ?", 0)},
		{"signup 2", team, column("signup = ?", 2)},
		{"90 days old", project(3), age(90 * daySecs)},
		{"access date passed", project(3), column("access_expires_unix = ?", 1)},
		{"project pending deletion", project(3), func(t *testing.T, _ *slithub_share.Invitation) {
			require.NoError(t, repodeletion.Insert(t.Context(), &repodeletion.RepoDeletion{RepoID: 3, DeletedBy: 1, DeletedUnix: 1, DueUnix: 2}))
		}},
		{"organisation pending deletion", team, func(t *testing.T, _ *slithub_share.Invitation) {
			grouptree.SetPending([]int64{3})
			t.Cleanup(func() { grouptree.SetPending(nil) })
		}},
		{"project moved into an organisation pending deletion", project(1), func(t *testing.T, _ *slithub_share.Invitation) {
			set(t, "UPDATE repository SET owner_id = ? WHERE id = ?", 3, 1)
			grouptree.SetPending([]int64{3})
			t.Cleanup(func() { grouptree.SetPending(nil) })
		}},
		{"cancelled", project(3), func(t *testing.T, inv *slithub_share.Invitation) {
			require.NoError(t, DeleteInvitation(t.Context(), usr(t, 1), projectTarget(t, 3), inv.ID))
		}},
		{"address in use", team, column("email = ?", "user4@example.com")},
		{"inviter is an owner, not a site administrator", team, column("inviter_id = ?", 2)},
		{"inviter deleted", team, column("inviter_id = ?", 999999)},
		{"inviter demoted", team, inviter("is_admin = ?")},
		{"inviter inactive", team, inviter("is_active = ?")},
		{"inviter prohibited", team, func(t *testing.T, _ *slithub_share.Invitation) {
			set(t, "UPDATE `user` SET prohibit_login = ? WHERE id = ?", true, 1)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			closedSignUp(t)
			path, inv := c.mk(t)
			require.True(t, found(t, path), "counts before the change")
			c.change(t, inv)
			assert.False(t, found(t, path))
		})
	}

	t.Run("invented token and other path", func(t *testing.T) {
		closedSignUp(t)
		path, _ := team(t)
		require.True(t, found(t, path))
		for _, p := range []string{"/org/invite/invented", "/repo/invite/invented", "/repo/invite/" + signUpToken, "/user/settings", path + "/x", ""} {
			assert.False(t, found(t, p), p)
		}
		assert.False(t, signUpPath.MatchString("/org/invite/\x00"), "a NUL must reach no query: PostgreSQL refuses it")
	})
}

func TestCreateInvitedUser(t *testing.T) {
	const password = "w19-Passw0rd!" // secret-scan:fixture test-only value
	create := func(t *testing.T, path, name, email string, overwrites *user_model.CreateUserOverwriteOptions) (*user_model.User, error) {
		u := &user_model.User{Name: name, Email: email, Passwd: password}
		return u, CreateInvitedUser(t.Context(), path, u, &user_model.Meta{}, overwrites)
	}
	signupOf := func(t *testing.T, id int64) int {
		inv, err := slithub_share.GetInvitationByID(t.Context(), id)
		require.NoError(t, err)
		require.NotNil(t, inv, "the invitation stays pending")
		return inv.Signup
	}

	closedSignUp(t)
	path, inv := signUpInvite(t, 1, projectTarget(t, 3), "invitee@example.com")
	sent := unittest.AssertExistsAndLoadBean(t, &audit_model.Event{Action: ActionInvitationCreate}, unittest.OrderBy("id DESC"))
	assert.Contains(t, sent.Metadata, `"signup":true`)

	_, err := create(t, path, "w19other", "other@example.com", nil)
	assert.Equal(t, http.StatusUnprocessableEntity, status(err))
	assert.NotContains(t, err.Error(), "invitee@example.com")
	_, err = create(t, path, "user2", "invitee@example.com", nil)
	assert.True(t, user_model.IsErrUserAlreadyExist(err), "%v", err)
	unittest.AssertNotExistsBean(t, &user_model.User{LowerName: "w19other"})
	assert.Equal(t, slithub_share.SignupOpen, signupOf(t, inv.ID), "a refused attempt leaves no mark")
	assert.Zero(t, events(t, "user:create"))

	u, err := create(t, path, "w19new", "Invitee@Example.com", nil)
	require.NoError(t, err)
	assert.Equal(t, "invitee@example.com", u.Email)
	assert.Equal(t, slithub_share.SignupUsed, signupOf(t, inv.ID))
	rows := make([]*audit_model.Event, 0)
	require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", "user:create").Find(&rows))
	require.Len(t, rows, 1)
	assert.Equal(t, u.ID, rows[0].ActorID)
	assert.Contains(t, rows[0].Metadata, fmt.Sprintf(`"invitation_id":%d`, inv.ID))
	assert.NotContains(t, rows[0].Metadata+rows[0].Message, signUpToken)

	// the address is free again (services/user imports this package, so the rows are changed directly)
	set(t, "UPDATE email_address SET email = ?, lower_email = ? WHERE uid = ?", "moved@example.com", "moved@example.com", u.ID)
	_, err = create(t, path, "w19again", "invitee@example.com", nil)
	assert.Equal(t, http.StatusForbidden, status(err), "one invitation, one account")

	closedSignUp(t)
	path, _ = signUpInvite(t, 1, signUpTeam(t), "held@example.com")
	u, err = create(t, path, "w19held", "held@example.com", &user_model.CreateUserOverwriteOptions{IsActive: optional.Some(false)})
	require.NoError(t, err)
	assert.False(t, u.IsActive)
}

// Five calls on one invitation make one account (PostgreSQL only).
func TestCreateInvitedUserParallel(t *testing.T) {
	if setting.Database.Type.IsSQLite3() {
		t.Skip("SQLite has one writer per database; TestClaimSignup proves the statement (A-57)")
	}
	closedSignUp(t)
	path, _ := signUpInvite(t, 1, projectTarget(t, 3), "par@example.com")
	errs := make([]error, 5)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			u := &user_model.User{Name: fmt.Sprintf("w19par%d", i), Email: "par@example.com", Passwd: "w19-Passw0rd!"} // secret-scan:fixture test-only value
			errs[i] = CreateInvitedUser(t.Context(), path, u, &user_model.Meta{}, nil)
		}(i)
	}
	wg.Wait()
	ok, refused := 0, 0
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case status(err) == http.StatusForbidden:
			refused++
		default:
			t.Fatalf("unexpected error: %v", err)
		}
	}
	assert.Equal(t, 1, ok)
	assert.Equal(t, 4, refused)
}
