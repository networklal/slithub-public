// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"net/url"
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	slithub_serviceaccount_model "gitea.dev/models/slithub/serviceaccount"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/timeutil"
	"gitea.dev/services/context"
	"gitea.dev/services/contexttest"
	slithub_signin "gitea.dev/services/slithub/signin"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestConfirmOrgTwoFactorRemoval (contract X16c 6(b), BR-GOV-02-004): a save in remove mode with a member to remove
// renders the confirmation and stores nothing; the confirmed post, mode block, no requirement and zero candidates
// pass through; a re-save with remove already stored asks again.
func TestConfirmOrgTwoFactorRemoval(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace(nil)
	org := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3}) // owner 2, members 4 and 28
	require.NoError(t, db.Insert(t.Context(), &slithub_serviceaccount_model.ServiceAccount{UserID: 28, Level: "org", OrgID: 3, CreatedBy: 2, CreatedUnix: timeutil.TimeStampNow()}))

	post := func(form url.Values) (bool, *context.Context, int) {
		ctx, resp := contexttest.MockContext(t, "POST /org/org3/settings")
		contexttest.LoadUser(t, ctx, 2)
		ctx.Org = &context.Organization{Organization: org, OrgLink: "/org/org3"}
		contexttest.MockRequestPostForm(ctx.Req, form)
		return ConfirmOrgTwoFactorRemoval(ctx), ctx, resp.Code
	}
	remove := url.Values{"slithub_twofactor_required": {"on"}, "slithub_twofactor_noncompliance": {registry.NoncomplianceRemove}, "full_name": {"Org Three"}, "_csrf": {"x"}}

	asked, ctx, code := post(remove)
	require.True(t, asked)
	assert.Equal(t, http.StatusOK, code)
	assert.Equal(t, 1, ctx.Data["SlithubRemovalCount"])
	assert.Equal(t, []repostField{{"full_name", "Org Three"}, {"slithub_twofactor_noncompliance", "remove"}, {"slithub_twofactor_required", "on"}}, ctx.Data["SlithubRepost"], "sorted, _csrf left out")
	assert.Equal(t, registry.NoncomplianceBlock, slithub_signin.OrgTwoFactorNoncompliance(org.ID), "nothing stored")
	assert.False(t, registry.Bool(registry.KeyAuthOrgTwofactorRequired, registry.Scope{Kind: registry.ScopeOrg, ID: org.ID, OrgID: org.ID}))

	confirmed := url.Values{"slithub_twofactor_confirm": {"1"}}
	for k, v := range remove {
		confirmed[k] = v
	}
	asked, _, _ = post(confirmed)
	assert.False(t, asked, "confirmed post")
	asked, _, _ = post(url.Values{"slithub_twofactor_required": {"on"}, "slithub_twofactor_noncompliance": {registry.NoncomplianceBlock}})
	assert.False(t, asked, "mode block")
	asked, _, _ = post(url.Values{"slithub_twofactor_noncompliance": {registry.NoncomplianceRemove}})
	assert.False(t, asked, "no requirement")

	// remove already stored: an unchanged re-save asks again
	s := registry.Scope{Kind: registry.ScopeOrg, ID: org.ID, OrgID: org.ID}
	registry.Replace([]registry.Value{
		{ScopeKind: s.Kind, ScopeID: s.ID, Key: registry.KeyAuthOrgTwofactorRequired, Value: true},
		{ScopeKind: s.Kind, ScopeID: s.ID, Key: registry.KeyAuthOrgTwofactorNoncompliance, Value: registry.NoncomplianceRemove},
	})
	asked, _, _ = post(url.Values{"slithub_twofactor_required": {"on"}})
	assert.True(t, asked, "re-save with remove stored")

	_, err := db.GetEngine(t.Context()).Where("org_id = ? AND uid = ?", org.ID, 4).Delete(new(organization.OrgUser))
	require.NoError(t, err)
	asked, _, _ = post(remove)
	assert.False(t, asked, "zero candidates")
}
