// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package runner

import (
	"strings"
	"testing"

	runnerv1 "gitea.dev/actionslib/runner/v1"
	actions_model "gitea.dev/models/actions"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_runner_model "gitea.dev/models/slithub/runner"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func authOn(on bool) registry.Value {
	return registry.Value{ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsRunnerAuthTokens, Value: on}
}

func tokenOK(r *actions_model.ActionRunner, token string) bool {
	return util.CryptoConstTimeEqual(r.TokenHash, auth_model.HashToken(token, r.TokenSalt))
}

func createAuthRunner(t *testing.T, doer *user_model.User, ownerID, repoID int64) *actions_model.ActionRunner {
	r, err := CreateRunner(t.Context(), doer, ownerID, repoID, CreateOptions{Name: "s39-runner", Labels: []string{"ubuntu-latest"}})
	require.NoError(t, err)
	return r
}

func TestCreateRunnerToken(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})

	registry.Replace(nil)
	_, err := CreateRunner(ctx, admin, 0, 0, CreateOptions{Name: "x"})
	assert.ErrorIs(t, err, ErrRegistrationDisabled)

	registry.Replace([]registry.Value{regOn(registry.ScopeInstance, 0, true)})
	_, err = CreateRunner(ctx, admin, 0, 0, CreateOptions{Name: "  "})
	assert.ErrorIs(t, err, util.ErrUnprocessableContent)
	no := false
	_, err = CreateRunner(ctx, admin, 0, 0, CreateOptions{Name: "p", Ephemeral: &no})
	assert.ErrorIs(t, err, ErrPersistentRefused)

	before := countEvents(t, ActionRunnerCreate)
	r := createAuthRunner(t, admin, 0, 0)
	assert.True(t, strings.HasPrefix(r.Token, "slrt_"))
	assert.True(t, r.Ephemeral)
	stored := unittest.AssertExistsAndLoadBean(t, &actions_model.ActionRunner{ID: r.ID})
	assert.True(t, tokenOK(stored, r.Token))
	a, err := slithub_runner_model.GetAuth(ctx, r.ID)
	require.NoError(t, err)
	assert.Equal(t, r.Token[len(r.Token)-8:], a.TokenLastEight)
	assert.Equal(t, before+1, countEvents(t, ActionRunnerCreate))
	assert.NotContains(t, lastEvent(t, ActionRunnerCreate)["after"], "token\"")

	// a user who is no administrator may create runners only for themselves
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	_, err = CreateRunner(ctx, u, 0, 0, CreateOptions{Name: "x"})
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	own := createAuthRunner(t, u, u.ID, 0)
	assert.Equal(t, u.ID, own.OwnerID)
	_, err = CreateRunner(ctx, u, 1, 0, CreateOptions{Name: "x"})
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
}

func TestRotateRunnerToken(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace([]registry.Value{regOn(registry.ScopeInstance, 0, true)})
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	r := createAuthRunner(t, admin, 0, 0)
	old := r.Token

	before := countEvents(t, ActionRunnerTokenRotate)
	rot, err := RotateToken(t.Context(), admin, unittest.AssertExistsAndLoadBean(t, &actions_model.ActionRunner{ID: r.ID}))
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(rot.Token, "slrt_"))
	assert.NotEqual(t, old, rot.Token)
	stored := unittest.AssertExistsAndLoadBean(t, &actions_model.ActionRunner{ID: r.ID})
	assert.False(t, tokenOK(stored, old))
	assert.True(t, tokenOK(stored, rot.Token))
	assert.Equal(t, r.OwnerID, stored.OwnerID)
	assert.Equal(t, r.RepoID, stored.RepoID)
	assert.Equal(t, before+1, countEvents(t, ActionRunnerTokenRotate))

	// a runner registered with a shared token gets its row at the first rotation
	shared := &actions_model.ActionRunner{UUID: "s39-shared", Name: "shared"}
	shared.GenerateAndFillToken()
	require.NoError(t, db.Insert(t.Context(), shared))
	_, err = RotateToken(t.Context(), admin, shared)
	require.NoError(t, err)
	a, err := slithub_runner_model.GetAuth(t.Context(), shared.ID)
	require.NoError(t, err)
	require.NotNil(t, a)
	assert.Equal(t, shared.Token[len(shared.Token)-8:], a.TokenLastEight)
}

func TestRevokeRunnerToken(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace([]registry.Value{regOn(registry.ScopeInstance, 0, true)})
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	r := createAuthRunner(t, admin, 0, 0)

	before := countEvents(t, ActionRunnerTokenRevoke)
	require.NoError(t, RevokeToken(t.Context(), admin, unittest.AssertExistsAndLoadBean(t, &actions_model.ActionRunner{ID: r.ID})))
	stored := unittest.AssertExistsAndLoadBean(t, &actions_model.ActionRunner{ID: r.ID})
	assert.False(t, tokenOK(stored, r.Token))
	require.NoError(t, RevokeToken(t.Context(), admin, stored)) // a second revoke records again
	assert.Equal(t, before+2, countEvents(t, ActionRunnerTokenRevoke))

	_, handled, err := RegisterWithAuthToken(t.Context(), &runnerv1.RegisterRequest{Name: "x", Token: r.Token})
	assert.True(t, handled)
	assert.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))

	require.NoError(t, Delete(t.Context(), admin, stored))
	a, err := slithub_runner_model.GetAuth(t.Context(), r.ID)
	require.NoError(t, err)
	assert.Nil(t, a)
}

func TestRegisterWithAuthToken(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace([]registry.Value{regOn(registry.ScopeInstance, 0, true)})
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	r := createAuthRunner(t, admin, 0, 0)

	res, handled, err := RegisterWithAuthToken(t.Context(), &runnerv1.RegisterRequest{Name: "n", Token: r.Token, Version: "v9", Labels: []string{"linux"}})
	require.NoError(t, err)
	assert.True(t, handled)
	assert.Equal(t, r.UUID, res.Msg.Runner.Uuid)
	assert.Equal(t, r.Token, res.Msg.Runner.Token)
	stored := unittest.AssertExistsAndLoadBean(t, &actions_model.ActionRunner{ID: r.ID})
	assert.Equal(t, "v9", stored.Version)
	assert.Equal(t, []string{"linux"}, stored.AgentLabels)

	_, handled, err = RegisterWithAuthToken(t.Context(), &runnerv1.RegisterRequest{Name: "n", Token: "slrt_" + strings.Repeat("ab", 20)})
	assert.True(t, handled)
	assert.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))

	// a shared registration token is left to the upstream path while the switch is off
	_, handled, err = RegisterWithAuthToken(t.Context(), &runnerv1.RegisterRequest{Name: "n", Token: "slrrt_x"})
	assert.False(t, handled)
	assert.NoError(t, err)

	registry.Replace(nil)
	_, handled, err = RegisterWithAuthToken(t.Context(), &runnerv1.RegisterRequest{Name: "n", Token: r.Token})
	assert.True(t, handled)
	assert.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err))
}

func TestSharedTokensOff(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	registry.Replace([]registry.Value{regOn(registry.ScopeInstance, 0, true), authOn(true)})

	_, err := IssueToken(t.Context(), admin, 0, 0)
	assert.ErrorIs(t, err, ErrSharedTokensOff)
	_, err = ResetToken(t.Context(), admin, 0, 0)
	assert.ErrorIs(t, err, ErrSharedTokensOff)
	_, handled, err := RegisterWithAuthToken(t.Context(), &runnerv1.RegisterRequest{Name: "n", Token: "slrrt_" + strings.Repeat("a", 40)})
	assert.True(t, handled)
	assert.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err))
	assert.Contains(t, err.Error(), "actions.runner_auth_tokens")

	// runner authentication tokens still register
	r := createAuthRunner(t, admin, 0, 0)
	_, handled, err = RegisterWithAuthToken(t.Context(), &runnerv1.RegisterRequest{Name: "n", Token: r.Token})
	assert.True(t, handled)
	assert.NoError(t, err)

	registry.Replace([]registry.Value{regOn(registry.ScopeInstance, 0, true)})
	tok, err := ResetToken(t.Context(), admin, 0, 0) // IssueToken may return an active fixture token
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(tok.Token, "slrrt_"))
}

func TestRunnerTokenAuditorRefused(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace([]registry.Value{regOn(registry.ScopeInstance, 0, true)})
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	r := createAuthRunner(t, admin, 0, 0)

	auditor := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	require.NoError(t, slithub_userclass_model.SetAuditorRow(t.Context(), auditor.ID, true))
	auditor.IsAdmin = true // even a site administrator of the auditor class is refused
	_, err := CreateRunner(t.Context(), auditor, auditor.ID, 0, CreateOptions{Name: "x"})
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.Contains(t, err.Error(), "Auditors have read-only access.")
	_, err = RotateToken(t.Context(), auditor, r)
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.ErrorIs(t, RevokeToken(t.Context(), auditor, r), util.ErrPermissionDenied)
}
