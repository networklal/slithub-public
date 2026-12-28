// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package integration

import (
	"net/http"
	"testing"
	"time"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/test"
	"gitea.dev/services/slithub/ssoadmin"
	"gitea.dev/tests"

	"github.com/42wim/httpsig"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

// TestSlithubRevokedTokenBearerAndBasic: BR-IAM-06-029 a token revoked at instance scope fails as bearer and as the
// Basic password (contract S41 4.4).
func TestSlithubRevokedTokenBearerAndBasic(t *testing.T) {
	defer tests.PrepareTestEnv(t)()
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	token := s30Token(t, 2, "s41-bearer", auth_model.AccessTokenScopeReadUser).Token
	MakeRequest(t, NewRequest(t, "GET", "/api/v1/user").AddTokenAuth(token), http.StatusOK)

	_, err := ssoadmin.RevokeAuthorizations(t.Context(), admin, ssoadmin.RevokeOptions{User: "user2", Kind: "token"})
	require.NoError(t, err)
	MakeRequest(t, NewRequest(t, "GET", "/api/v1/user").AddTokenAuth(token), http.StatusUnauthorized)
	MakeRequest(t, NewRequest(t, "GET", "/api/v1/user").AddBasicAuth("user2", token), http.StatusUnauthorized)
	MakeRequest(t, NewRequest(t, "GET", "/api/v1/user").AddBasicAuth("user2", userPassword), http.StatusOK) // the password still works
}

// TestSlithubRevokedKeyHTTPSign: BR-IAM-06-029 an SSH key revoked at instance scope fails the HTTP-signature login.
func TestSlithubRevokedKeyHTTPSign(t *testing.T) {
	defer tests.PrepareTestEnv(t)()
	defer test.MockVariableValue(&setting.SSH.MinimumKeySizeCheck, false)()
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	token := s30Token(t, 2, "s41-sig", auth_model.AccessTokenScopeWriteUser).Token
	expires := time.Now().Add(30 * 24 * time.Hour)
	key := "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCqOZB5vkRvXFXups1/0StDRdG8plbNSwsWEnNnP4Bvurxa0+z3W9B8GLKnDiLw5MbpbMNyBlpXw13GfuIeciy10DWTz0xUbiy3J3KabCaT36asIw2y7k6Z0jL0UBnrVENwq5/lUbZYqSZ4rRU744wkhh8TULpzM14npQCZwg6aEbG+MwjzddQ72fR+3BPBrKn5dTmmu8rH99O+U+Nuto81Tg7PA+NUupcHOmhdiEGq49plgVFXK98Vks5tiybL4GuzFyWgyX73Dg/QBMn2eMHt1EMv5Gs3i6GFhKKGo4rjDi9qI6PX5oDR4LTNe6cR8td8YhVD8WFZwLLl/vaYyIqd"
	MakeRequest(t, NewRequestWithJSON(t, "POST", "/api/v1/user/keys", api.CreateKeyOption{Title: "s41-sig", Key: key, ExpiresAt: &expires}).AddTokenAuth(token), http.StatusCreated)

	signed := func(status int) {
		sshSigner, err := ssh.ParsePrivateKey([]byte(httpsigPrivateKey))
		require.NoError(t, err)
		req := NewRequest(t, "GET", "/api/v1/user")
		signer, _, err := httpsig.NewSSHSigner(sshSigner, httpsig.DigestSha512, []string{httpsig.RequestTarget, "(created)", "(expires)"}, httpsig.Signature, 10)
		require.NoError(t, err)
		require.NoError(t, signer.SignRequest(ssh.FingerprintSHA256(sshSigner.PublicKey()), req.Request, nil))
		MakeRequest(t, req, status)
	}
	signed(http.StatusOK)
	_, err := ssoadmin.RevokeAuthorizations(t.Context(), admin, ssoadmin.RevokeOptions{User: "user2", Kind: "ssh_key"})
	require.NoError(t, err)
	signed(http.StatusUnauthorized)
}
