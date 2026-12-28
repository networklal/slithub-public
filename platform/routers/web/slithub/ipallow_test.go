// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"testing"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_ipallow_model "gitea.dev/models/slithub/ipallow"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	gitea_context "gitea.dev/services/context"
	"gitea.dev/services/contexttest"
	slithub_ipallow "gitea.dev/services/slithub/ipallow"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestOrgIPAllowForms (contract S47 4.6 to 4.8): the add, check and delete forms of the organisation page.
func TestOrgIPAllowForms(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	slithub_ipallow.ResetCache()
	t.Cleanup(func() {
		_, _ = db.GetEngine(context.Background()).Where("1=1").Delete(new(slithub_ipallow_model.Entry))
		slithub_ipallow.ResetCache()
	})
	org := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3}) // owner 2, members 4 and 28

	post := func(uid int64, path string, form url.Values, h func(*gitea_context.Context)) (*gitea_context.Context, int) {
		ctx, resp := contexttest.MockContext(t, "POST /org/org3/settings/ip_allowlist"+path)
		contexttest.LoadUser(t, ctx, uid)
		ctx.Org = &gitea_context.Organization{Organization: org, OrgLink: "/org/org3"}
		contexttest.MockRequestPostForm(ctx.Req, form)
		h(ctx)
		return ctx, resp.Code
	}

	_, code := post(2, "", url.Values{"cidr": {"0.0.0.0/0"}}, OrgIPAllowPost)
	assert.Equal(t, http.StatusSeeOther, code, "#5 a flash and a redirect")
	list, err := slithub_ipallow_model.List(t.Context(), 3)
	require.NoError(t, err)
	assert.Empty(t, list, "#5 no row is added")

	_, code = post(2, "", url.Values{"cidr": {"192.0.2.0/24"}, "description": {"office"}}, OrgIPAllowPost)
	assert.Equal(t, http.StatusSeeOther, code)
	list, err = slithub_ipallow_model.List(t.Context(), 3)
	require.NoError(t, err)
	require.Len(t, list, 1)

	ctx, code := post(2, "/check", url.Values{"address": {"192.0.2.7"}}, OrgIPAllowCheck)
	assert.Equal(t, http.StatusOK, code)
	assert.Equal(t, "slithub.ipallow.result_allowed:192.0.2.7", ctx.Data["SlithubIPAllowResult"], "#4 (mock locale answers the key)")
	ctx, _ = post(2, "/check", url.Values{"address": {"198.51.100.7"}}, OrgIPAllowCheck)
	assert.Equal(t, "slithub.ipallow.result_not_allowed:198.51.100.7", ctx.Data["SlithubIPAllowResult"])
	ctx, _ = post(2, "/check", url.Values{"address": {"nope"}}, OrgIPAllowCheck)
	assert.Equal(t, "slithub.ipallow.check_invalid:nope", ctx.Data["SlithubIPAllowResult"])
	assert.Equal(t, true, ctx.Data["SlithubIPAllowSelfOutside"], "the mock request has no address: the page warns")

	_, code = post(4, "", url.Values{"cidr": {"192.0.2.0/25"}}, OrgIPAllowPost)
	assert.Equal(t, http.StatusNotFound, code, "a member: 404")
	_, code = post(2, "/delete", url.Values{"id": {"999999"}}, OrgIPAllowDelete)
	assert.Equal(t, http.StatusNotFound, code)
	_, code = post(2, "/delete", url.Values{"id": {strconv.FormatInt(list[0].ID, 10)}}, OrgIPAllowDelete)
	assert.Equal(t, http.StatusSeeOther, code)
}

// TestGitRefusalConcealsPrivateOrg (contract S47 Reading (p)): over Git, an outsider gets for an existing and a
// missing repository of a private organisation the answer of an unknown owner; a member keeps the 403.
func TestGitRefusalConcealsPrivateOrg(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, slithub_ipallow_model.Insert(t.Context(), &slithub_ipallow_model.Entry{OwnerID: 23, CIDR: "192.0.2.0/24", CreatedBy: 1}))
	slithub_ipallow.ResetCache()
	t.Cleanup(func() {
		_, _ = db.GetEngine(context.Background()).Where("1=1").Delete(new(slithub_ipallow_model.Entry))
		slithub_ipallow.ResetCache()
	})
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 23})
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 41})

	refuse := func(uid int64, repo *repo_model.Repository) (int, string) {
		ctx, resp := contexttest.MockContext(t, "GET /privated_org/x.git/info/refs")
		contexttest.LoadUser(t, ctx, uid)
		require.True(t, RefuseGitSSO(ctx, owner, repo), "refused from outside in every case")
		return resp.Code, resp.Body.String()
	}
	ctx, resp := contexttest.MockContext(t, "GET /no-such-owner/x.git/info/refs")
	contexttest.LoadUser(t, ctx, 8)
	ctx.SetPathParam("username", "no-such-owner")
	GitOwner(ctx)
	require.Equal(t, http.StatusNotFound, resp.Code)
	unknown := resp.Body.String()

	for name, r := range map[string]*repo_model.Repository{"existing repository": repo, "missing repository": nil} {
		code, body := refuse(8, r)
		assert.Equal(t, http.StatusNotFound, code, name)
		assert.Equal(t, unknown, body, name)
	}
	code, body := refuse(5, repo)
	assert.Equal(t, http.StatusForbidden, code, "a member")
	assert.Contains(t, body, "privated_org")

	// amendment r7: a public-only token of a member learns nothing about a missing repository of the private owner
	code, body = refuse(5, nil)
	assert.Equal(t, http.StatusForbidden, code, "a member, missing repository")
	assert.Contains(t, body, "privated_org")
	scoped, scopedResp := contexttest.MockContext(t, "GET /privated_org/x.git/info/refs")
	contexttest.LoadUser(t, scoped, 5)
	scoped.Data["ApiTokenScope"] = auth_model.AccessTokenScope("public-only,read:repository")
	require.True(t, RefuseGitSSO(scoped, owner, nil), "refused from outside")
	assert.Equal(t, http.StatusNotFound, scopedResp.Code, "a member with a public-only token")
	assert.Equal(t, unknown, scopedResp.Body.String(), "the answer of an unknown owner")
}

// TestOrgRefusalConcealsPrivateOrg (contract S47 Reading (p)): on the organisation pages an outsider gets the
// answer of an unknown owner; a member keeps the 403.
func TestOrgRefusalConcealsPrivateOrg(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, slithub_ipallow_model.Insert(t.Context(), &slithub_ipallow_model.Entry{OwnerID: 23, CIDR: "192.0.2.0/24", CreatedBy: 1}))
	slithub_ipallow.ResetCache()
	t.Cleanup(func() {
		_, _ = db.GetEngine(context.Background()).Where("1=1").Delete(new(slithub_ipallow_model.Entry))
		slithub_ipallow.ResetCache()
	})
	open := func(uid int64, name string, h func(*gitea_context.Context)) (int, string) {
		ctx, resp := contexttest.MockContext(t, "GET /"+name)
		contexttest.LoadUser(t, ctx, uid)
		ctx.SetPathParam("username", name)
		ctx.SetPathParam("org", name)
		h(ctx)
		return resp.Code, resp.Body.String()
	}
	org := gitea_context.OrgAssignment(gitea_context.OrgAssignmentOptions{})

	code, unknown := open(8, "no-such-owner", gitea_context.UserAssignmentWeb())
	require.Equal(t, http.StatusNotFound, code)
	code, body := open(8, "privated_org", org)
	assert.Equal(t, http.StatusNotFound, code)
	assert.Equal(t, unknown, body)
	code, _ = open(5, "privated_org", org)
	assert.Equal(t, http.StatusForbidden, code, "a member")
}
