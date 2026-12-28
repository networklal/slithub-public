// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package setting

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	deploykey_model "gitea.dev/models/deploykey"
	"gitea.dev/models/perm"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	deploytoken_model "gitea.dev/models/slithub/deploytoken"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/services/context"
	"gitea.dev/services/contexttest"
	deploytoken_service "gitea.dev/services/slithub/deploytoken"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func prepareWebDeployTokenFixture(t *testing.T) {
	t.Helper()
	engine := unittest.GetXORMEngine()
	showSQL := engine.Logger().IsShowSQL()
	engine.ShowSQL(false)
	t.Cleanup(func() { engine.ShowSQL(showSQL) })
	unittest.PrepareTestEnv(t)
	t.Cleanup(test.MockVariableValue(&setting.SecretKey, "x17o-web-test-fixture"))
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.True(t, err == nil, "reset the audit fixture")
	}
	require.True(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}) == nil, "initialize the audit chain")
}

func webDeployTokenContext(t *testing.T, action string, form url.Values) (*context.Context, *httptest.ResponseRecorder) {
	t.Helper()
	ctx, resp := contexttest.MockContext(t, "POST /user2/repo1/settings/keys/"+action)
	contexttest.MockRequestPostForm(ctx.Req, form)
	contexttest.LoadUser(t, ctx, 2)
	contexttest.LoadRepo(t, ctx, 1)
	return ctx, resp
}

func assertWebDeployTokenAudit(t *testing.T, action audit_model.Action, protected ...string) {
	t.Helper()
	var events []*audit_model.Event
	err := db.GetEngine(t.Context()).Where("action = ?", string(action)).Find(&events)
	require.True(t, err == nil, "read fixture audit events")
	require.Equal(t, 1, len(events), "exactly one event for %s", action)
	event := events[0]
	assert.Equal(t, audit_model.ScopeRepository, event.ScopeType)
	assert.EqualValues(t, 1, event.ScopeID)
	assert.EqualValues(t, 2, event.ActorID)
	assert.False(t, strings.Contains(event.Metadata, deploykey_model.DeployTokenPrefix), "audit metadata contains no deploy value")
	for _, value := range protected {
		if value != "" {
			assert.False(t, strings.Contains(event.Metadata, value), "audit metadata contains no protected fixture field")
		}
	}
}

func createWebReservedDeployToken(t *testing.T) (*deploykey_model.DeployKey, *deploytoken_model.Side, string) {
	t.Helper()
	ctx, _ := webDeployTokenContext(t, "generate-token", url.Values{"title": {deploytoken_model.ReservedName}})
	DeployKeyGenerateToken(ctx)
	require.Equal(t, http.StatusOK, ctx.Resp.WrittenStatus())
	key := &deploykey_model.DeployKey{RepoID: 1, Name: deploytoken_model.ReservedName}
	found, err := db.GetEngine(ctx).Get(key)
	require.True(t, err == nil && found, "find the project key fixture")
	assert.Equal(t, deploykey_model.KeyTypeToken, key.KeyType)
	assert.Equal(t, perm.AccessModeRead, key.Mode)
	side, err := deploytoken_model.GetByKey(ctx, key.ID)
	require.True(t, err == nil && side != nil && side.SecretEnc != "", "creation stores the sealed side row")
	assert.True(t, side.Scopes == "read_repository", "creation stores the expected scopes")
	_, value, ok, err := deploytoken_model.Reserved(ctx, ctx.Repo.Repository)
	require.True(t, err == nil && ok && value != "", "the reserved fixture resolves")
	return key, side, value
}

func TestDeployKeyGenerateTokenGoesThroughService(t *testing.T) {
	prepareWebDeployTokenFixture(t)
	key, side, value := createWebReservedDeployToken(t)

	ctx, resp := webDeployTokenContext(t, "generate-token", url.Values{"title": {deploytoken_model.ReservedName}})
	DeployKeyGenerateToken(ctx)
	require.Equal(t, http.StatusBadRequest, ctx.Resp.WrittenStatus())
	var response struct {
		Message string   `json:"errorMessage"`
		Fields  []string `json:"errorFields"`
	}
	require.True(t, json.Unmarshal(resp.Body.Bytes(), &response) == nil, "duplicate response is valid JSON")
	assert.True(t, response.Message == string(ctx.Tr("repo.settings.key_name_used")), "duplicate name keeps its existing message")
	assert.True(t, len(response.Fields) == 1 && response.Fields[0] == "title", "duplicate name marks the title field")
	_, current, ok, err := deploytoken_model.Reserved(ctx, ctx.Repo.Repository)
	assert.True(t, err == nil && ok && current == value, "duplicate name preserves the reserved value")
	assertWebDeployTokenAudit(t, deploytoken_service.ActionDeployTokenCreate, value, key.TokenHash, side.SecretEnc)
}

func TestDeployKeyRegenerateTokenGoesThroughService(t *testing.T) {
	prepareWebDeployTokenFixture(t)
	key, side, old := createWebReservedDeployToken(t)

	ctx, _ := webDeployTokenContext(t, "regenerate-token", url.Values{"id": {strconv.FormatInt(key.ID, 10)}})
	DeployKeyRegenerateToken(ctx)
	require.Equal(t, http.StatusOK, ctx.Resp.WrittenStatus())
	_, current, ok, err := deploytoken_model.Reserved(ctx, ctx.Repo.Repository)
	require.True(t, err == nil && ok && current != "" && current != old, "the reserved value changes on rotation")
	verified, err := deploykey_model.VerifyDeployKeyToken(ctx, current)
	require.True(t, err == nil && verified != nil && verified.ID == key.ID, "the current reserved value verifies for the original key")
	_, err = deploykey_model.VerifyDeployKeyToken(ctx, old)
	assert.True(t, deploykey_model.IsErrDeployKeyNotExist(err), "the previous value no longer verifies")
	updatedSide, err := deploytoken_model.GetByKey(ctx, key.ID)
	require.True(t, err == nil && updatedSide != nil && updatedSide.ID == side.ID && updatedSide.SecretEnc != "", "rotation updates the existing side row")

	missing, _ := webDeployTokenContext(t, "regenerate-token", url.Values{"id": {"999999"}})
	DeployKeyRegenerateToken(missing)
	assert.Equal(t, http.StatusNotFound, missing.Resp.WrittenStatus())
	assertWebDeployTokenAudit(t, deploytoken_service.ActionDeployTokenRegenerate, old, current, key.TokenHash, verified.TokenHash, side.SecretEnc, updatedSide.SecretEnc)
}
