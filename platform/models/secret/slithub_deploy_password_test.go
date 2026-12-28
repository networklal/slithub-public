// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package secret

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	actions_model "gitea.dev/models/actions"
	"gitea.dev/models/db"
	deploykey_model "gitea.dev/models/deploykey"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	slithub_deploytoken_model "gitea.dev/models/slithub/deploytoken"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTaskSecretsCarryDeployPassword(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	defer test.MockVariableValue(&setting.SecretKey, "s43-test-key")()
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	key, err := deploykey_model.AddDeployKeyToken(ctx, repo.ID, slithub_deploytoken_model.ReservedName, perm.AccessModeRead)
	require.NoError(t, err)
	side := &slithub_deploytoken_model.Side{KeyID: key.ID, Username: "ci-deployer"}
	require.NoError(t, side.Seal(key.Name, key.Token))
	require.NoError(t, slithub_deploytoken_model.Insert(ctx, side))

	task := func(fork bool) *actions_model.ActionTask {
		run := &actions_model.ActionRun{ID: 1, RepoID: repo.ID, OwnerID: repo.OwnerID, Repo: repo, Ref: "refs/heads/feature", IsForkPullRequest: fork}
		return &actions_model.ActionTask{Token: "job", Job: &actions_model.ActionRunJob{RunID: 1, RepoID: repo.ID, Run: run}}
	}

	// the ref is not protected and actions.secrets_unprotected_refs is off: SecretsAllowed is false
	got, err := GetSecretsOfTask(ctx, task(false))
	require.NoError(t, err)
	_, has := got["CI_DEPLOY_PASSWORD"]
	assert.False(t, has, "no secret right")

	// the setting turned on and restored (A-88)
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsSecretsUnprotectedRefs, Value: true}})
	t.Cleanup(func() { registry.Replace(nil) })
	got, err = GetSecretsOfTask(ctx, task(false))
	require.NoError(t, err)
	assert.True(t, key.Token == got["CI_DEPLOY_PASSWORD"], "the deploy password matches the working fixture")

	got, err = GetSecretsOfTask(ctx, task(true))
	require.NoError(t, err)
	_, has = got["CI_DEPLOY_PASSWORD"]
	assert.False(t, has, "fork pull request")
}

type deployPasswordLogCounter struct {
	*log.EventWriterBaseImpl
	want  string
	count atomic.Int64
	bad   atomic.Bool
}

func (w *deployPasswordLogCounter) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case event, ok := <-w.Queue:
			if !ok {
				return
			}
			message := event.Origin.MsgSimpleText
			if strings.HasPrefix(message, "slithub deploy token ") || strings.Contains(message, "cannot be decrypted") {
				w.count.Add(1)
				if message != w.want || event.Origin.Level != log.ERROR {
					w.bad.Store(true)
				}
			}
		}
	}
}

func TestTaskSecretsSkipUndecryptableDeployPassword(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.SecretKey, "x17m-local-fixture"))
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsSecretsUnprotectedRefs, Value: true}})
	t.Cleanup(func() { registry.Replace(nil) })

	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	// Seed only the lookup columns. This fixture cannot authenticate.
	key := &deploykey_model.DeployKey{RepoID: repo.ID, KeyType: deploykey_model.KeyTypeToken, Name: slithub_deploytoken_model.ReservedName}
	side := &slithub_deploytoken_model.Side{Username: "fixture-user", SecretEnc: "not-hex"}
	var unrelated *Secret
	t.Cleanup(func() {
		ctx := context.WithoutCancel(ctx)
		if unrelated != nil && unrelated.ID > 0 {
			_, err := db.DeleteByID[Secret](ctx, unrelated.ID)
			assert.True(t, err == nil, "remove the synthetic Actions secret")
		}
		if side.ID > 0 {
			_, err := db.DeleteByID[slithub_deploytoken_model.Side](ctx, side.ID)
			assert.True(t, err == nil, "remove the malformed side row")
		}
		if key.ID > 0 {
			_, err := db.DeleteByID[deploykey_model.DeployKey](ctx, key.ID)
			assert.True(t, err == nil, "remove the synthetic lookup row")
		}
	})
	require.True(t, db.Insert(ctx, key) == nil, "insert the synthetic lookup row")
	side.KeyID = key.ID
	require.True(t, db.Insert(ctx, side) == nil, "insert the malformed side row")
	const unrelatedValue = "synthetic-actions-value"
	unrelated, err := InsertEncryptedSecret(ctx, 0, repo.ID, "X17M_FIXTURE", unrelatedValue, "")
	require.True(t, err == nil, "insert the unrelated synthetic secret")

	const jobValue = "synthetic-job-entry"
	run := &actions_model.ActionRun{ID: 1, RepoID: repo.ID, OwnerID: repo.OwnerID, Repo: repo, Ref: "refs/tags/v1"}
	task := &actions_model.ActionTask{Token: jobValue, Job: &actions_model.ActionRunJob{RunID: run.ID, RepoID: repo.ID, Run: run}}
	read := func(ctx context.Context, wantLogs int64) (map[string]string, error) {
		t.Helper()
		const writerName = "x17m-deploy-password-check"
		w := &deployPasswordLogCounter{
			EventWriterBaseImpl: log.NewEventWriterBase(writerName, "test", log.WriterMode{Level: log.TRACE}),
			want:                fmt.Sprintf("slithub deploy token %d: the reserved value cannot be decrypted", key.ID),
		}
		logger := log.GetManager().GetLogger(log.DEFAULT)
		logger.AddWriters(w)
		defer func() { _ = logger.RemoveWriter(writerName) }()
		got, err := GetSecretsOfTask(ctx, task)
		// Removing the writer drains its queue before checking the count.
		require.True(t, logger.RemoveWriter(writerName) == nil, "restore the logger")
		assert.Equal(t, wantLogs, w.count.Load())
		assert.False(t, w.bad.Load(), "the decryption log must be a fixed error")
		return got, err
	}

	got, err := read(ctx, 1)
	require.True(t, err == nil, "a malformed reserved value does not fail the job")
	_, hasPassword := got["CI_DEPLOY_PASSWORD"]
	assert.False(t, hasPassword)
	assert.True(t, got["X17M_FIXTURE"] == unrelatedValue, "the unrelated Actions secret is preserved")
	assert.True(t, got["GITEA_TOKEN"] == jobValue, "the standard job entry is preserved")

	// A tag avoids a branch-protection query before Reserved, making its database lookup the first one.
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	got, err = read(cancelled, 0)
	assert.True(t, err != nil, "a failed database lookup still fails the job")
	assert.True(t, got == nil, "no values are returned on database failure")
}
