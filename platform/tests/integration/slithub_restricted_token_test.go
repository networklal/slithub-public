// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package integration // slithub: BR-IAM-05-003

import (
	"net/http"
	"strings"
	"testing"

	auth_model "gitea.dev/models/auth"
	packages_model "gitea.dev/models/packages"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/tokenscope"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/storage"
	"gitea.dev/tests"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// x11aToken mints a token of user2; with ownerID > 0 it is restricted to ownerID and repoIDs. The value goes only into
// request headers (contract X11a section 4.6).
func x11aToken(t *testing.T, name string, ownerID int64, repoIDs ...int64) *auth_model.AccessToken {
	tok := &auth_model.AccessToken{UID: 2, Name: name, Scope: "write:user,write:repository,write:organization,write:package,read:issue"}
	require.NoError(t, auth_model.NewAccessToken(t.Context(), tok))
	if ownerID > 0 {
		require.NoError(t, tokenscope.SaveRestriction(t.Context(), &tokenscope.Restriction{TokenID: tok.ID, OwnerID: ownerID, RepoIDs: repoIDs}))
	}
	return tok
}

// TestSlithubRestrictedTokenAttachment: BR-IAM-05-003 #2 (X11-15): /attachments/{uuid} checks the repository of the
// attachment against the token restriction; an unlinked attachment is refused to a restricted token.
func TestSlithubRestrictedTokenAttachment(t *testing.T) {
	defer tests.PrepareTestEnv(t)()
	const linked = "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11" // fixture attachment 1 of repo 1
	saveBlob := func(a *repo_model.Attachment) { // the fixture rows have no stored file in this environment
		_, err := storage.Attachments.Save(a.RelativePath(), strings.NewReader("x"), 1)
		require.NoError(t, err)
	}
	saveBlob(&repo_model.Attachment{UUID: linked})
	restricted := x11aToken(t, "x11a-att-r", 2, 2)
	free := x11aToken(t, "x11a-att-f", 0)
	MakeRequest(t, NewRequest(t, "GET", "/attachments/"+linked).AddTokenAuth(restricted.Token), http.StatusNotFound)
	require.NoError(t, tokenscope.SaveRestriction(t.Context(), &tokenscope.Restriction{TokenID: restricted.ID, OwnerID: 2, RepoIDs: []int64{1}}))
	MakeRequest(t, NewRequest(t, "GET", "/attachments/"+linked).AddTokenAuth(restricted.Token), http.StatusOK)
	MakeRequest(t, NewRequest(t, "GET", "/attachments/"+linked).AddTokenAuth(free.Token), http.StatusOK)

	unlinked := &repo_model.Attachment{UUID: "b1eebc99-9c0b-4ef8-bb6d-6bb9bd380a99", Name: "x11a.txt", UploaderID: 2}
	_, err := unittest.GetXORMEngine().Insert(unlinked)
	require.NoError(t, err)
	saveBlob(unlinked)
	MakeRequest(t, NewRequest(t, "GET", "/attachments/"+unlinked.UUID).AddTokenAuth(restricted.Token), http.StatusNotFound)
	MakeRequest(t, NewRequest(t, "GET", "/attachments/"+unlinked.UUID).AddTokenAuth(free.Token), http.StatusOK)
}

// TestSlithubRestrictedTokenFeedAndRegistry: BR-IAM-05-003 #2 (X11-34): profile feeds and /v2/token refuse a
// restricted token; a generic package upload checks the package owner.
func TestSlithubRestrictedTokenFeedAndRegistry(t *testing.T) {
	defer tests.PrepareTestEnv(t)()
	restricted := x11aToken(t, "x11a-reg-r", 2)
	free := x11aToken(t, "x11a-reg-f", 0)

	MakeRequest(t, NewRequest(t, "GET", "/user2.rss").AddBasicAuth("user2", restricted.Token), http.StatusForbidden)
	MakeRequest(t, NewRequest(t, "GET", "/user2.rss").AddBasicAuth("user2", free.Token), http.StatusOK)

	MakeRequest(t, NewRequest(t, "GET", "/v2/token").AddBasicAuth("user2", restricted.Token), http.StatusUnauthorized)
	MakeRequest(t, NewRequest(t, "GET", "/v2/token").AddBasicAuth("user2", free.Token), http.StatusOK)

	MakeRequest(t, NewRequestWithBody(t, "PUT", "/api/packages/org3/generic/x11a/1.0/f.txt", strings.NewReader("x")).AddBasicAuth("user2", restricted.Token), http.StatusNotFound)
	pkgs, err := packages_model.GetPackagesByType(t.Context(), 3, packages_model.TypeGeneric)
	require.NoError(t, err)
	for _, p := range pkgs {
		assert.NotEqual(t, "x11a", p.Name)
	}
	MakeRequest(t, NewRequestWithBody(t, "PUT", "/api/packages/user2/generic/x11a/1.0/f.txt", strings.NewReader("x")).AddBasicAuth("user2", restricted.Token), http.StatusCreated)
}
