// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo // slithub: BR-IAM-04-013

import (
	"net/http"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_role_model "gitea.dev/models/slithub/role"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/test"
	"gitea.dev/modules/web"
	"gitea.dev/services/contexttest"
	slithub_role "gitea.dev/services/slithub/role"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestKeysTokensAboveDoerIs403: a reporter with manage_deploy_tokens who asks POST keys/tokens for the default
// (write) token gets 403 no_grant_above_doer, not 500; a read-only token is served (contract X16h 4.2).
func TestKeysTokensAboveDoerIs403(t *testing.T) {
	unittest.PrepareTestEnv(t)
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 8})
	s := slithub_role.RepoScope(repo)
	r, err := slithub_role.CreateRole(t.Context(), admin, s, slithub_role.CreateOptions{Name: "rep-tokens", BaseRole: "reporter", Permissions: []string{slithub_role_model.PermManageDeployTokens}})
	require.NoError(t, err)
	require.NoError(t, slithub_role.Assign(t.Context(), admin, s, slithub_role.Principal{Type: slithub_role_model.PrincipalUser, Name: doer.Name}, slithub_role.RoleRef{ID: r.ID}))

	post := func(form *api.CreateDeployKeyTokenOption) (int, string) {
		ctx, resp := contexttest.MockAPIContext(t, "repos/org3/repo3/keys/tokens")
		contexttest.LoadUser(t, ctx, doer.ID)
		contexttest.LoadRepo(t, ctx, repo.ID)
		web.SetForm(ctx, form)
		CreateDeployToken(ctx)
		return resp.Code, resp.Body.String()
	}

	code, body := post(&api.CreateDeployKeyTokenOption{Title: "w"})
	assert.Equal(t, http.StatusForbidden, code)
	assert.Contains(t, body, "no_grant_above_doer")
	code, _ = post(&api.CreateDeployKeyTokenOption{Title: "r", ReadOnly: true})
	assert.Equal(t, http.StatusCreated, code)
}
