// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package token

import (
	"errors"
	"testing"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_credential_model "gitea.dev/models/slithub/credential"
	"gitea.dev/models/slithub/serviceaccount"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

func prepare(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	t.Cleanup(test.MockVariableValue(&setting.Service.NoReplyAddress, "noreply.example.org"))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor),
		new(slithub_credential_model.TokenRecord), new(slithub_credential_model.TokenExpiry), new(serviceaccount.ServiceAccount)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	t.Cleanup(func() { registry.Replace(nil) })
}

func loadUser(t *testing.T, id int64) *user_model.User {
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id})
}

func lastEvent(t *testing.T, action audit_model.Action) (*audit_model.Event, map[string]any) {
	e := &audit_model.Event{}
	has, err := db.GetEngine(t.Context()).Where("action = ?", string(action)).Desc("id").Get(e)
	require.NoError(t, err)
	require.True(t, has, string(action))
	return e, audit_model.DecodeMetadata(e.Metadata)
}

func newToken(t *testing.T, uid int64, name string) *auth_model.AccessToken {
	tok := &auth_model.AccessToken{UID: uid, Name: name, Scope: "read:user"}
	require.NoError(t, auth_model.NewAccessToken(t.Context(), tok))
	return tok
}

func TestRotate(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	tok := newToken(t, 2, "rot")
	oldEight := tok.TokenLastEight

	_, err := Rotate(ctx, loadUser(t, 4), 2, tok.ID)
	assert.True(t, errors.Is(err, util.ErrPermissionDenied), "other user")
	_, err = Rotate(ctx, loadUser(t, 2), 2, 999999)
	assert.True(t, errors.Is(err, util.ErrNotExist))

	nt, err := Rotate(ctx, loadUser(t, 2), 2, tok.ID)
	require.NoError(t, err)
	assert.Equal(t, tok.ID, nt.ID)
	assert.NotEqual(t, oldEight, nt.TokenLastEight)
	assert.Equal(t, auth_model.AccessTokenScope("read:user"), nt.Scope)
	e, md := lastEvent(t, ActionTokenRotate)
	assert.Equal(t, "rot", md["token"])
	assert.Equal(t, oldEight, md["before"].(map[string]any)["token_last_eight"])
	assert.Contains(t, e.Message, "Rotated access token rot")

	_, err = Rotate(ctx, loadUser(t, 1), 2, tok.ID)
	require.NoError(t, err, "administrator")

	require.NoError(t, Revoke(ctx, loadUser(t, 2), tok))
	_, err = Rotate(ctx, loadUser(t, 2), 2, tok.ID)
	assert.True(t, errors.Is(err, util.ErrUnprocessableContent))
	assert.ErrorContains(t, err, "token: rule revoked: a revoked token cannot be rotated")
}

func TestRevoke(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	tok := newToken(t, 2, "rev")
	assert.True(t, errors.Is(Revoke(ctx, loadUser(t, 4), tok), util.ErrPermissionDenied))
	require.NoError(t, Revoke(ctx, loadUser(t, 2), tok))
	unittest.AssertExistsAndLoadBean(t, &auth_model.AccessToken{ID: tok.ID})
	rec, err := slithub_credential_model.GetTokenRecord(ctx, tok.ID)
	require.NoError(t, err)
	assert.Equal(t, slithub_credential_model.RevokeReasonOwner, rec.RevokeReason)
	assert.Equal(t, int64(2), rec.RevokedBy)
	assert.False(t, slithub_credential_model.TokenUsable(ctx, tok.ID))
	err = Revoke(ctx, loadUser(t, 1), tok)
	assert.ErrorContains(t, err, "token: rule revoked: the token is already revoked")
	e, md := lastEvent(t, ActionTokenRevoke)
	assert.Equal(t, "rev", md["token"])
	assert.Contains(t, e.Message, "Revoked access token rev")

	tok2 := newToken(t, 2, "rev2")
	require.NoError(t, Revoke(ctx, loadUser(t, 1), tok2))
	rec, err = slithub_credential_model.GetTokenRecord(ctx, tok2.ID)
	require.NoError(t, err)
	assert.Equal(t, slithub_credential_model.RevokeReasonAdmin, rec.RevokeReason)
}

func TestCreateServiceAccount(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
	admin := loadUser(t, 1)

	sa, err := CreateServiceAccount(ctx, admin, CreateServiceAccountOptions{Name: "sa-instance", Level: "instance"})
	require.NoError(t, err)
	assert.True(t, sa.IsTypeBot())
	row, err := serviceaccount.Get(ctx, sa.ID)
	require.NoError(t, err)
	assert.Equal(t, serviceaccount.LevelInstance, row.Level)
	_, md := lastEvent(t, ActionServiceAccountCreate)
	assert.Equal(t, "sa-instance", md["account"])

	_, err = CreateServiceAccount(ctx, admin, CreateServiceAccountOptions{Name: "sa-org", Level: "org", Org: "org3"})
	require.NoError(t, err)
	_, err = CreateServiceAccount(ctx, admin, CreateServiceAccountOptions{Name: "sa-repo", Level: "repo", Repo: "user2/repo1"})
	require.NoError(t, err)
	_, err = CreateServiceAccount(ctx, admin, CreateServiceAccountOptions{Name: "sa-bad", Level: "group"})
	assert.ErrorContains(t, err, "level: rule enum")

	// organisation owner (user 2 owns org3): switch off, then on; a member (user 4) is refused
	_, err = CreateServiceAccount(ctx, loadUser(t, 2), CreateServiceAccountOptions{Name: "sa-own1", Level: "org", Org: "org3"})
	assert.True(t, errors.Is(err, util.ErrPermissionDenied))
	assert.ErrorContains(t, err, "service_account.owner_create: rule disabled")
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyServiceAccountOwnerCreate, Value: true}})
	_, err = CreateServiceAccount(ctx, loadUser(t, 2), CreateServiceAccountOptions{Name: "sa-own2", Level: "org", Org: "org3"})
	require.NoError(t, err)
	_, err = CreateServiceAccount(ctx, loadUser(t, 4), CreateServiceAccountOptions{Name: "sa-own3", Level: "org", Org: "org3"})
	assert.True(t, errors.Is(err, util.ErrPermissionDenied))
	_, err = CreateServiceAccount(ctx, loadUser(t, 2), CreateServiceAccountOptions{Name: "sa-own4", Level: "instance"})
	assert.True(t, errors.Is(err, util.ErrPermissionDenied))
	// a subgroup is refused even with the switch on
	grouptree.Replace([]grouptree.Node{{OrgID: 3, ParentID: 6, Segment: "org3", Depth: 2}}, map[int64]string{6: "org6"}, nil)
	_, err = CreateServiceAccount(ctx, loadUser(t, 2), CreateServiceAccountOptions{Name: "sa-own5", Level: "org", Org: "org3"})
	assert.ErrorContains(t, err, "org: rule top_level")
}

func TestManages(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	admin := loadUser(t, 1)
	orgSA, err := CreateServiceAccount(ctx, admin, CreateServiceAccountOptions{Name: "m-org", Level: "org", Org: "org3"})
	require.NoError(t, err)
	instSA, err := CreateServiceAccount(ctx, admin, CreateServiceAccountOptions{Name: "m-inst", Level: "instance"})
	require.NoError(t, err)
	repoSA, err := CreateServiceAccount(ctx, admin, CreateServiceAccountOptions{Name: "m-repo", Level: "repo", Repo: "org3/repo3"})
	require.NoError(t, err)
	check := func(doer, account int64, want bool) {
		ok, err := Manages(ctx, loadUser(t, doer), account)
		require.NoError(t, err)
		assert.Equal(t, want, ok, "doer %d account %d", doer, account)
	}
	check(2, orgSA.ID, true)
	check(4, orgSA.ID, false)
	check(2, instSA.ID, false)
	check(2, repoSA.ID, false)
	check(2, 5, false)
}

func TestDeleteServiceAccountContributions(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	admin := loadUser(t, 1)
	sa, err := CreateServiceAccount(ctx, admin, CreateServiceAccountOptions{Name: "d-sa", Level: "instance"})
	require.NoError(t, err)
	assert.True(t, errors.Is(DeleteServiceAccount(ctx, loadUser(t, 2), sa, true), util.ErrPermissionDenied))
	issue := &issues_model.Issue{RepoID: 1, Index: 9001, PosterID: sa.ID, Title: "by service account"}
	require.NoError(t, db.Insert(ctx, issue))
	require.NoError(t, DeleteServiceAccount(ctx, admin, sa, true))
	unittest.AssertNotExistsBean(t, &user_model.User{ID: sa.ID})
	unittest.AssertNotExistsBean(t, &issues_model.Issue{ID: issue.ID})
	row, err := serviceaccount.Get(ctx, sa.ID)
	require.NoError(t, err)
	assert.Nil(t, row)
	_, md := lastEvent(t, ActionServiceAccountDelete)
	assert.Equal(t, "d-sa", md["account"])
}

func countEvents(t *testing.T, action audit_model.Action) int64 {
	n, err := db.GetEngine(t.Context()).Where("action = ?", string(action)).Count(new(audit_model.Event))
	require.NoError(t, err)
	return n
}

// TestRevokeForTwiceRecordsOneEvent: the second revoke answers the rule text and records nothing (X10-19).
func TestRevokeForTwiceRecordsOneEvent(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	tok := newToken(t, 2, "twice")
	require.NoError(t, RevokeFor(ctx, loadUser(t, 2), tok, slithub_credential_model.RevokeReasonOwner))
	err := RevokeFor(ctx, loadUser(t, 2), tok, slithub_credential_model.RevokeReasonOwner)
	assert.True(t, errors.Is(err, util.ErrUnprocessableContent))
	assert.Equal(t, int64(1), countEvents(t, ActionTokenRevoke))
}

// TestRevokeForConcurrent: two concurrent revokes of one token give one success and one event (X10-19, row lock).
func TestRevokeForConcurrent(t *testing.T) {
	prepare(t)
	tok := newToken(t, 2, "race")
	doer := loadUser(t, 2)
	errs := make(chan error, 2)
	for range 2 {
		go func() { errs <- RevokeFor(t.Context(), doer, tok, slithub_credential_model.RevokeReasonOwner) }()
	}
	ok := 0
	for range 2 {
		if <-errs == nil {
			ok++
		}
	}
	assert.Equal(t, 1, ok)
	assert.Equal(t, int64(1), countEvents(t, ActionTokenRevoke))
}
