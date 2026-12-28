// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo // slithub: BR-ORG-04-018

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"gitea.dev/models/db"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	slithub_ipallow_model "gitea.dev/models/slithub/ipallow"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/test"
	"gitea.dev/modules/translation"
	gitea_context "gitea.dev/services/context"
	"gitea.dev/services/contexttest"
	slithub_ipallow "gitea.dev/services/slithub/ipallow"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// gitGet runs handler on owner/repo from addr ("" none) as doerID (0 unsigned).
func gitGet(t *testing.T, handler func(*gitea_context.Context), ownerID, doerID int64, repo, query, addr string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/o/"+repo+".git/x"+query, nil)
	req = req.WithContext(slithub_ipallow.WithAddr(reqctx.NewRequestContextForTest(t), addr))
	resp := httptest.NewRecorder()
	base := gitea_context.NewBaseContext(resp, req)
	base.Locale = &translation.MockLocale{}
	ctx := gitea_context.NewWebContext(base, &contexttest.MockRender{}, nil)
	ctx.SetContextValue(chi.RouteCtxKey, chi.NewRouteContext())
	ctx.SetPathParam("reponame", repo+".git")
	ctx.ContextUser = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: ownerID})
	if doerID != 0 {
		contexttest.LoadUser(t, ctx, doerID)
	}
	handler(ctx)
	return resp
}

func listRange(t *testing.T, ownerID int64, cidr string) {
	require.NoError(t, slithub_ipallow_model.Insert(t.Context(), &slithub_ipallow_model.Entry{OwnerID: ownerID, CIDR: cidr, CreatedBy: 1}))
	slithub_ipallow.ResetCache()
}

func clearRanges(t *testing.T) {
	_, err := db.GetEngine(context.Background()).Where("1=1").Delete(new(slithub_ipallow_model.Entry))
	require.NoError(t, err)
	slithub_ipallow.ResetCache()
}

const (
	pullIn  = "192.0.2.7"
	pullOut = "198.51.100.7"
)

// publicRepo3 opens repository 3 of organisation 3, which has its Git data on disk.
func publicRepo3(t *testing.T) {
	_, err := db.GetEngine(t.Context()).ID(3).Cols("is_private").Update(&repo_model.Repository{IsPrivate: false})
	require.NoError(t, err)
}

// TestPublicPullFollowsAllowList (contract S47 4.13): a pull that is open without sign-in passes the address
// decision of the owner; repository 3 of the public organisation 3 is made public, repository 5 stays private.
func TestPublicPullFollowsAllowList(t *testing.T) {
	unittest.PrepareTestEnv(t)
	t.Cleanup(test.MockVariableValue(&setting.Service.RequireSignInViewStrict, false))
	t.Cleanup(func() { clearRanges(t) })
	publicRepo3(t)
	handlers := map[string]func(*gitea_context.Context){"info/refs": GetInfoRefs, "HEAD": GetTextFile("HEAD")}
	check := func(msg string, want int, doer int64, addr string) {
		for name, h := range handlers {
			resp := gitGet(t, h, 3, doer, "repo3", "?service=git-upload-pack", addr)
			assert.Equal(t, want, resp.Code, "%s: %s", msg, name)
		}
	}
	check("no list", http.StatusOK, 0, pullOut)
	listRange(t, 3, "192.0.2.0/24")
	check("from an allowed address", http.StatusOK, 0, pullIn)
	check("from outside", http.StatusForbidden, 0, pullOut)
	check("without an address", http.StatusForbidden, 0, "")
	check("the organisation owner from outside", http.StatusForbidden, 2, pullOut)
	check("a site administrator from outside", http.StatusForbidden, 1, pullOut)
	check("a member from inside", http.StatusOK, 4, pullIn)

	// the same member without an SSO session under enforcement: the open pull is as before, the private one is refused
	require.NoError(t, db.Insert(t.Context(), &slithub_ssoenforce_model.Enforcement{OwnerID: 3, EnforcedUnix: time.Now().Unix()}))
	slithub_ssoenforce_model.ResetCache()
	check("a member without an SSO session", http.StatusOK, 4, pullIn)
	control := gitGet(t, GetInfoRefs, 3, 4, "repo5", "?service=git-upload-pack", pullIn)
	assert.Equal(t, http.StatusForbidden, control.Code, "control: the enforcement is active for this member")
	_, err := db.GetEngine(t.Context()).Where("1=1").Delete(new(slithub_ssoenforce_model.Enforcement))
	require.NoError(t, err)
	slithub_ssoenforce_model.ResetCache()
	listRange(t, 0, "198.51.100.0/24")
	check("from an instance range", http.StatusOK, 0, pullOut)

	clearRanges(t)
	grouptree.Replace([]grouptree.Node{{OrgID: 3, ParentID: 17, Segment: "org3", Depth: 2}}, map[int64]string{17: "org17"}, nil)
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
	listRange(t, 17, "192.0.2.0/24")
	check("only an ancestor's list refuses", http.StatusForbidden, 0, pullOut)

	for _, addr := range []string{pullIn, pullOut} {
		for service, repo := range map[string]string{"git-upload-pack": "repo5", "git-receive-pack": "repo3"} {
			resp := gitGet(t, GetInfoRefs, 3, 0, repo, "?service="+service, addr)
			assert.Equal(t, http.StatusUnauthorized, resp.Code, "unsigned %s of %s from %s", service, repo, addr)
			assert.NotContains(t, resp.Body.String(), "ip_allow_list")
		}
	}

	// a unit opened to anonymous readers in a private repository follows the same rule
	_, err = db.GetEngine(t.Context()).Where("repo_id = ? AND type = ?", 5, unit.TypeCode).
		Cols("anonymous_access_mode").Update(&repo_model.RepoUnit{AnonymousAccessMode: perm.AccessModeRead})
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, gitGet(t, GetInfoRefs, 3, 0, "repo5", "?service=git-upload-pack", pullIn).Code)
	assert.Equal(t, http.StatusForbidden, gitGet(t, GetInfoRefs, 3, 0, "repo5", "?service=git-upload-pack", pullOut).Code)
}

// TestSignInWallBeforeAllowList: with the strict sign-in wall an unsigned pull is 401 from inside and outside alike.
func TestSignInWallBeforeAllowList(t *testing.T) {
	unittest.PrepareTestEnv(t)
	t.Cleanup(test.MockVariableValue(&setting.Service.RequireSignInViewStrict, true))
	t.Cleanup(func() { clearRanges(t) })
	publicRepo3(t)
	listRange(t, 3, "192.0.2.0/24")
	in := gitGet(t, GetInfoRefs, 3, 0, "repo3", "?service=git-upload-pack", pullIn)
	out := gitGet(t, GetInfoRefs, 3, 0, "repo3", "?service=git-upload-pack", pullOut)
	assert.Equal(t, http.StatusUnauthorized, in.Code)
	assert.Equal(t, in.Code, out.Code)
	assert.Equal(t, in.Body.String(), out.Body.String())
}
