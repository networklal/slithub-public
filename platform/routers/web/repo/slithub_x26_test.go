// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo // slithub: BR-IAM-05-003

import (
	"net/http"
	"strconv"
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/tokenscope"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The token-type rule names an organisation only to a person who may read the attachment (LR-154).
func TestX26AttachmentTokenRefusal(t *testing.T) {
	unittest.PrepareTestEnv(t)
	defer registry.Replace(nil)
	blocked := func(org int64) registry.Value {
		return registry.Value{ScopeKind: registry.ScopeOrg, ScopeID: org, Key: registry.KeyTokenPolicyPersonal, Value: registry.TokenPolicyBlocked}
	}
	registry.Replace([]registry.Value{blocked(3), blocked(23)})
	const plain, restricted = int64(9601), int64(9602)
	require.NoError(t, tokenscope.SaveRestriction(t.Context(), &tokenscope.Restriction{TokenID: restricted, OwnerID: 3, RepoIDs: []int64{5}}))

	attach := func(repoID int64, uuid string) string {
		issue := &issues_model.Issue{RepoID: repoID, Index: 9600, PosterID: 2, Title: "x26"}
		require.NoError(t, db.Insert(t.Context(), issue))
		require.NoError(t, db.Insert(t.Context(), &repo_model.Attachment{UUID: uuid, RepoID: repoID, IssueID: issue.ID, UploaderID: 2, Name: "x.txt"}))
		return uuid
	}
	private := attach(3, "26000000-0000-0000-0000-000000000003")
	public := attach(40, "26000000-0000-0000-0000-000000000040")
	get := func(uid, token int64, uuid string) (int, string) {
		ctx, resp := contexttest.MockContext(t, "GET /attachments/"+uuid)
		contexttest.LoadUser(t, ctx, uid)
		ctx.IsSigned = true
		ctx.Data[middleware.ContextDataKeyAuthCredential] = "access-token:" + strconv.FormatInt(token, 10)
		ServeAttachment(ctx, uuid)
		return resp.Code, resp.Body.String()
	}
	wantCode, want := get(8, plain, "26000000-0000-0000-0000-999999999999")
	require.Equal(t, http.StatusNotFound, wantCode)
	for _, uuid := range []string{private, public} {
		code, body := get(8, plain, uuid)
		assert.Equal(t, wantCode, code, uuid)
		assert.Equal(t, want, body, uuid)
	}
	code, body := get(2, plain, private)
	assert.Equal(t, http.StatusUnauthorized, code)
	assert.Contains(t, body, "rule token_policy")
	code, _ = get(2, restricted, private)
	assert.Equal(t, http.StatusNotFound, code, "outside its restriction")
}
