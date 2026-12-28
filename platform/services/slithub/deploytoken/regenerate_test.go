// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package deploytoken

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	deploykey_model "gitea.dev/models/deploykey"
	"gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	deploytoken_model "gitea.dev/models/slithub/deploytoken"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRegenerateReservedTokenRenewsSecret(t *testing.T) {
	engine := unittest.GetXORMEngine()
	showSQL := engine.Logger().IsShowSQL()
	engine.ShowSQL(false)
	t.Cleanup(func() { engine.ShowSQL(showSQL) })
	require.True(t, unittest.PrepareTestDatabase() == nil, "load disposable fixtures")
	t.Cleanup(test.MockVariableValue(&setting.SecretKey, "x17o-regenerate-test-fixture"))
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	ctx := t.Context()
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(ctx).Where("1=1").Delete(bean)
		require.True(t, err == nil, "reset the audit fixture")
	}
	require.True(t, db.Insert(ctx, &slithub_audit_model.ChainHead{ID: 1}) == nil, "initialize the audit chain")
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 4})
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	writer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})

	assertReserved := func(expected *deploykey_model.DeployKey) {
		t.Helper()
		_, password, ok, err := deploytoken_model.Reserved(ctx, repo)
		assert.True(t, err == nil && ok && password == expected.Token, "the reserved value matches the expected fixture")
		verified, err := deploykey_model.VerifyDeployKeyToken(ctx, expected.Token)
		assert.True(t, err == nil && verified != nil && verified.ID == expected.ID, "the expected fixture still verifies")
	}
	auditEvents := func() []*audit_model.Event {
		t.Helper()
		var events []*audit_model.Event
		err := db.GetEngine(ctx).Where("action = ? AND scope_id = ?", string(ActionDeployTokenRegenerate), repo.ID).Find(&events)
		require.True(t, err == nil, "read rotation audit events")
		return events
	}

	created, err := CreateForRepo(ctx, owner, repo, Options{Name: deploytoken_model.ReservedName, Username: "fixture-user", Scopes: []string{"read_repository"}})
	require.True(t, err == nil && created != nil && created.Key != nil && created.Side != nil, "create the reserved fixture")
	old := created.Key
	assertReserved(old)

	denied, err := Regenerate(ctx, writer, repo, old.ID)
	refusal, ok := AsError(err)
	assert.True(t, denied == nil && ok && refusal == errNotManager && refusal.Status == http.StatusForbidden, "a non-manager is refused")
	assertReserved(old)
	sshKey := &deploykey_model.DeployKey{RepoID: repo.ID, KeyType: deploykey_model.KeyTypeSSH, Name: "fixture-ssh-row"}
	require.True(t, db.Insert(ctx, sshKey) == nil, "seed an inert non-token row")
	denied, err = Regenerate(ctx, owner, repo, sshKey.ID)
	assert.True(t, denied == nil && deploykey_model.IsErrDeployKeyNotExist(err), "rotation refuses a non-token row as not found")
	assert.Zero(t, len(auditEvents()), "denial writes no rotation event")

	rotated, err := Regenerate(ctx, owner, repo, old.ID)
	require.True(t, err == nil && rotated != nil && rotated.Token != "" && rotated.Token != old.Token, "rotation returns a distinct value")
	assert.Equal(t, old.ID, rotated.ID)
	assert.Equal(t, old.Mode, rotated.Mode)
	assertReserved(rotated)
	_, err = deploykey_model.VerifyDeployKeyToken(ctx, old.Token)
	assert.True(t, deploykey_model.IsErrDeployKeyNotExist(err), "the previous value no longer verifies")
	side, err := deploytoken_model.GetByKey(ctx, rotated.ID)
	require.True(t, err == nil && side != nil && side.SecretEnc != "", "the existing side row remains sealed")
	assert.Equal(t, created.Side.ID, side.ID)
	assert.True(t, side.Username == "fixture-user" && side.Scopes == "read_repository", "rotation preserves the side-row metadata")

	events := auditEvents()
	require.Equal(t, 1, len(events))
	event := events[0]
	assert.Equal(t, audit_model.ScopeRepository, event.ScopeType)
	assert.Equal(t, owner.ID, event.ActorID)
	assert.False(t, strings.Contains(event.Metadata, deploykey_model.DeployTokenPrefix), "audit metadata contains no deploy value")
	for _, protected := range []string{old.Token, rotated.Token, old.TokenHash, rotated.TokenHash, created.Side.SecretEnc, side.SecretEnc} {
		if protected != "" {
			assert.False(t, strings.Contains(event.Metadata, protected), "audit metadata contains no protected fixture field")
		}
	}
	var metadata map[string]struct {
		Name     string   `json:"name"`
		Username string   `json:"username"`
		Scopes   []string `json:"scopes"`
	}
	require.True(t, json.Unmarshal([]byte(event.Metadata), &metadata) == nil, "audit metadata is readable")
	for _, phase := range []string{"before", "after"} {
		entry := metadata[phase]
		assert.True(t, entry.Name == deploytoken_model.ReservedName && entry.Username == "fixture-user" && len(entry.Scopes) == 1 && entry.Scopes[0] == "read_repository", "audit metadata records safe fields for %s", phase)
	}

	// Removing the audit head makes RecordTx fail after the key and side writes.
	head := &slithub_audit_model.ChainHead{ID: 1}
	found, err := db.GetEngine(ctx).ID(head.ID).Get(head)
	require.True(t, err == nil && found, "read the audit head")
	deleted, err := db.DeleteByID[slithub_audit_model.ChainHead](ctx, head.ID)
	require.True(t, err == nil && deleted == 1, "remove the audit head for the rollback check")
	denied, err = Regenerate(ctx, owner, repo, rotated.ID)
	require.True(t, db.Insert(ctx, head) == nil, "restore the audit head")
	require.True(t, denied == nil && err != nil && strings.Contains(err.Error(), "audit chain head row 1 is missing"), "rotation reaches the injected audit failure")
	assertReserved(rotated)
	restored, err := deploytoken_model.GetByKey(ctx, rotated.ID)
	assert.True(t, err == nil && restored != nil && restored.ID == side.ID && restored.SecretEnc == side.SecretEnc, "rollback preserves the sealed side row")
	assert.Equal(t, 1, len(auditEvents()), "the failed rotation writes no event")

	deleted, err = db.DeleteByID[deploytoken_model.Side](ctx, side.ID)
	require.True(t, err == nil && deleted == 1, "remove the side fixture")
	deleted, err = db.DeleteByID[deploykey_model.DeployKey](ctx, rotated.ID)
	require.True(t, err == nil && deleted == 1, "remove the rotated key fixture")
	legacy, err := deploykey_model.AddDeployKeyToken(ctx, repo.ID, deploytoken_model.ReservedName, perm.AccessModeRead)
	require.True(t, err == nil && legacy != nil, "seed a legacy fixture")
	missing, err := deploytoken_model.GetByKey(ctx, legacy.ID)
	require.True(t, err == nil && missing == nil, "the legacy fixture has no side row")
	updated, err := Regenerate(ctx, owner, repo, legacy.ID)
	require.True(t, err == nil && updated != nil, "rotate the legacy fixture")
	legacySide, err := deploytoken_model.GetByKey(ctx, legacy.ID)
	require.True(t, err == nil && legacySide != nil && legacySide.SecretEnc != "", "rotation backfills the sealed side row")
	assert.True(t, legacySide.Scopes == "read_repository", "legacy backfill preserves the read mode")
	assertReserved(updated)
}

func TestUpdateRegeneratedSecretRejectsMissingSideRow(t *testing.T) {
	require.True(t, unittest.PrepareTestDatabase() == nil, "load disposable fixtures")
	ctx := t.Context()
	side := &deploytoken_model.Side{KeyID: 999999, SecretEnc: "inert-fixture"}
	require.True(t, deploytoken_model.Insert(ctx, side) == nil, "seed a disposable side row")
	deleted, err := db.DeleteByID[deploytoken_model.Side](ctx, side.ID)
	require.True(t, err == nil && deleted == 1, "remove the side row before updating")
	assert.True(t, deploytoken_model.UpdateSecret(ctx, side) != nil, "updating zero side rows fails")
}

// TestRegenerateStoresTime: X18a 4.1. Regenerate stores the regeneration second in the transaction of the new value;
// a legacy token gets it on the side row Regenerate creates; a refused Regenerate changes neither.
func TestRegenerateStoresTime(t *testing.T) {
	repo, owner := prepareRefusalFixture(t)
	ctx := t.Context()
	between := func(side *deploytoken_model.Side, before, after int64) {
		t.Helper()
		require.NotNil(t, side)
		assert.GreaterOrEqual(t, side.RegeneratedUnix, before)
		assert.LessOrEqual(t, side.RegeneratedUnix, after)
	}

	created, err := CreateForRepo(ctx, owner, repo, Options{Name: "time-i", Scopes: []string{"read_repository"}})
	require.NoError(t, err)
	assert.Zero(t, created.Side.RegeneratedUnix, "a new token was never regenerated")
	before := time.Now().Unix()
	_, err = Regenerate(ctx, owner, repo, created.Key.ID)
	require.NoError(t, err)
	side, err := deploytoken_model.GetByKey(ctx, created.Key.ID)
	require.NoError(t, err)
	between(side, before, time.Now().Unix())

	legacy, err := deploykey_model.AddDeployKeyToken(ctx, repo.ID, "time-ii", perm.AccessModeRead)
	require.NoError(t, err)
	before = time.Now().Unix()
	_, err = Regenerate(ctx, owner, repo, legacy.ID)
	require.NoError(t, err)
	side, err = deploytoken_model.GetByKey(ctx, legacy.ID)
	require.NoError(t, err)
	between(side, before, time.Now().Unix())

	outsider := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 10})
	require.NoError(t, db.Insert(ctx, &repo_model.Collaboration{RepoID: repo.ID, UserID: outsider.ID, Mode: perm.AccessModeAdmin}))
	require.NoError(t, access_model.RecalculateUserAccess(ctx, repo, outsider.ID))
	reg, err := CreateForRepo(ctx, owner, repo, Options{Name: "time-iii", Scopes: []string{"write_package_registry"}})
	require.NoError(t, err)
	keyBefore, sideBefore := tokenRows(t, reg.Key.ID)
	_, err = Regenerate(ctx, outsider, repo, reg.Key.ID)
	_, refused := AsError(err)
	require.True(t, refused, "the registry refusal of refusal_test.go")
	keyAfter, sideAfter := tokenRows(t, reg.Key.ID)
	assert.Zero(t, sideAfter.RegeneratedUnix)
	assert.Equal(t, keyBefore.TokenHash, keyAfter.TokenHash, "the token hash is unchanged")
	assert.Equal(t, sideBefore, sideAfter)
}

func TestMarkRegeneratedRejectsMissingSideRow(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	side := &deploytoken_model.Side{ID: 999999, RegeneratedUnix: 5}
	assert.Error(t, deploytoken_model.MarkRegenerated(t.Context(), side), "updating zero side rows fails")
}
