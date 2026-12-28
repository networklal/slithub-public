// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo // slithub: BR-REPO-01-041

import (
	"context"
	"net/http"
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	slithub_ipallow_model "gitea.dev/models/slithub/ipallow"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/slithub/tokenscope"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/contexttest"
	slithub_ipallow "gitea.dev/services/slithub/ipallow"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The head repository of change request 3 is moved to organisation 3; the doer is a member of it that does not own it.
func TestSlithubUpdateRefusesGatedHead(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	_, err := db.GetEngine(t.Context()).ID(2).Cols("head_repo_id").Update(&issues_model.PullRequest{HeadRepoID: 3})
	require.NoError(t, err)
	reset := func() {
		for _, bean := range []any{new(slithub_ipallow_model.Entry), new(slithub_ssoenforce_model.Enforcement), new(slithub_repodeletion_model.RepoDeletion), new(tokenscope.Restriction), new(tokenscope.RestrictionRepo)} {
			_, err := db.GetEngine(context.Background()).Where("1=1").Delete(bean) // also runs from Cleanup
			require.NoError(t, err)
		}
		slithub_ipallow.ResetCache()
		slithub_ssoenforce_model.ResetCache()
	}
	t.Cleanup(reset)
	call := func(t *testing.T, credential string) int {
		ctx, resp := contexttest.MockAPIContext(t, "POST /user2/repo1/pulls/3/update")
		req := ctx.Req
		ctx.Base.Req = req.WithContext(slithub_ipallow.WithAddr(req.Context(), "203.0.113.1"))
		ctx.SetPathParam("index", "3")
		contexttest.LoadUser(t, ctx, 4)
		contexttest.LoadRepo(t, ctx, 1)
		if credential != "" {
			ctx.Data[middleware.ContextDataKeyAuthCredential] = credential
		}
		UpdatePullRequest(ctx)
		return resp.Code
	}
	gates := map[string]func(){
		"token restriction": func() { // access token 3 of the doer's request, restricted to repository 1 of user 2
			require.NoError(t, tokenscope.SaveRestriction(t.Context(), &tokenscope.Restriction{TokenID: 3, OwnerID: 2, RepoIDs: []int64{1}}))
		},
		"pending deletion": func() {
			require.NoError(t, slithub_repodeletion_model.Insert(t.Context(), &slithub_repodeletion_model.RepoDeletion{RepoID: 3, DeletedBy: 2, DeletedUnix: 1, DueUnix: 2}))
		},
		"single sign-on": func() {
			require.NoError(t, slithub_ssoenforce_model.InsertEnforcement(t.Context(), 3, 1))
			slithub_ssoenforce_model.ResetCache()
		},
		"IP allow list": func() {
			require.NoError(t, slithub_ipallow_model.Insert(t.Context(), &slithub_ipallow_model.Entry{OwnerID: 3, CIDR: "192.0.2.0/24", CreatedBy: 1}))
			slithub_ipallow.ResetCache()
		},
	}
	for name, gate := range gates {
		t.Run(name, func(t *testing.T) {
			reset()
			credential := ""
			if name == "token restriction" {
				credential = "access-token:3"
			}
			assert.NotEqual(t, http.StatusNotFound, call(t, credential), "control: no gate")
			gate()
			assert.Equal(t, http.StatusNotFound, call(t, credential))
		})
	}
}
