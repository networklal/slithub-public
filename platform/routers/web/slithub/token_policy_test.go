// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"net/url"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_setting_model "gitea.dev/models/slithub/setting"
	"gitea.dev/models/slithub/tokenscope"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/context"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSaveTokenPolicyAllOrNothing (X11-06): one refused value saves none of the organisation's token policies.
func TestSaveTokenPolicyAllOrNothing(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	t.Cleanup(func() { registry.Replace(nil) })
	org := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})

	post := func(project string) *context.Context {
		ctx, _ := contexttest.MockContext(t, "POST /org/org3/settings")
		contexttest.LoadUser(t, ctx, 2)
		ctx.Org = &context.Organization{Organization: org, OrgLink: "/org/org3"}
		ctx.Req.Form = url.Values{"slithub_token_policy_personal": {registry.TokenPolicyBlocked}, "slithub_token_policy_project": {project}}
		return ctx
	}
	ctx := post("bogus")
	assert.True(t, SaveTokenPolicy(ctx))
	assert.NotEmpty(t, ctx.Flash.ErrorMsg)
	assert.Nil(t, tokenscope.OwnValue(registry.KeyTokenPolicyPersonal, 3), "nothing saved")

	ctx = post(registry.TokenPolicyAllowed)
	assert.False(t, SaveTokenPolicy(ctx))
	assert.Equal(t, registry.TokenPolicyBlocked, tokenscope.OwnValue(registry.KeyTokenPolicyPersonal, 3))
	assert.Equal(t, registry.TokenPolicyAllowed, tokenscope.OwnValue(registry.KeyTokenPolicyProject, 3))
}

// TestSaveTokenPolicyLockedKey (X12-08, BR-IAM-05-008 #1): a key locked at the organisation gives a flash with the
// rule, not an error page, and nothing is saved.
func TestSaveTokenPolicyLockedKey(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	t.Cleanup(func() { registry.Replace(nil) })
	org := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})
	// the token-policy entries are not Lockable, so Lock refuses them ("rule lockable"); a locked row written earlier
	// (for example while the entry was lockable) is the state SetManyAs refuses with ErrAlreadyExist (setting.go:529)
	require.NoError(t, db.Insert(t.Context(), &slithub_setting_model.Setting{ScopeKind: string(registry.ScopeOrg), ScopeID: 3,
		SettingKey: registry.KeyTokenPolicyPersonal, Value: `"lower_decides"`, Locked: true, UpdatedBy: 1}))

	ctx, resp := contexttest.MockContext(t, "POST /org/org3/settings")
	contexttest.LoadUser(t, ctx, 2)
	ctx.Org = &context.Organization{Organization: org, OrgLink: "/org/org3"}
	ctx.Req.Form = url.Values{"slithub_token_policy_personal": {registry.TokenPolicyBlocked}, "slithub_token_policy_project": {registry.TokenPolicyAllowed}}
	assert.True(t, SaveTokenPolicy(ctx))
	assert.NotEqual(t, http.StatusInternalServerError, resp.Code)
	assert.Contains(t, ctx.Flash.ErrorMsg, "rule locked")
	assert.Nil(t, tokenscope.OwnValue(registry.KeyTokenPolicyProject, 3), "nothing saved")
}

// TestRefuseGitTokenUploadPackIsRead (X11-16): a fetch over HTTPS keeps the public-read exemption; a push does not.
func TestRefuseGitTokenUploadPackIsRead(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyTokenPolicyPersonal, Value: registry.TokenPolicyBlocked}})
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	git := func(service string) (bool, int) {
		ctx, resp := contexttest.MockContext(t, "POST /user2/repo1.git/"+service)
		contexttest.LoadUser(t, ctx, 2)
		ctx.Data[middleware.ContextDataKeyAuthCredential] = "access-token:3"
		refused := RefuseGitToken(ctx, owner, repo, service == "git-upload-pack")
		return refused, resp.Code
	}
	refused, _ := git("git-upload-pack")
	assert.False(t, refused)
	refused, code := git("git-receive-pack")
	assert.True(t, refused)
	assert.Equal(t, http.StatusUnauthorized, code)
}

// TestTokenRestrictionFormCap (X11-18): the web form checks the repository cap before reading the selection.
func TestTokenRestrictionFormCap(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyTokenRestrictionRepos, Value: int64(2)}})
	ctx, resp := contexttest.MockContext(t, "POST /user/settings/applications")
	contexttest.LoadUser(t, ctx, 2)
	ctx.Req.Form = url.Values{"slithub_repo_access": {"selected"}, "slithub_repo": {"1", "2", "3"}}
	_, _, ok := TokenRestrictionForm(ctx, ctx.Doer, []string{"read:repository"})
	assert.False(t, ok)
	assert.Contains(t, resp.Body.String(), "rule max")
}
