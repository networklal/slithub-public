// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package integration // slithub: BR-IAM-03-004

import (
	"net/http"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/services/auth/source/saml"
	"gitea.dev/tests"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSlithubSecuritySettingsWithSAMLLink: BR-IAM-03-004 the security settings page of a user with a SAML link
// answers 200 (the account-link row has no OAuth2 provider icon).
func TestSlithubSecuritySettingsWithSAMLLink(t *testing.T) {
	defer tests.PrepareTestEnv(t)()
	src := &auth_model.Source{Type: auth_model.SAML, Name: "x10a-saml", IsActive: true, Cfg: &saml.Source{}}
	require.NoError(t, auth_model.CreateSource(t.Context(), src))
	// sign in before linking: auth.federated_password_block refuses the password of a linked account (BR-IAM-01-005).
	session := loginUser(t, "user2")
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	require.NoError(t, user_model.LinkExternalToUser(t.Context(), user2, &user_model.ExternalLoginUser{
		ExternalID: "x10a-nameid", UserID: user2.ID, LoginSourceID: src.ID, Provider: "x10a-saml",
	}))
	resp := session.MakeRequest(t, NewRequest(t, "GET", "/user/settings/security"), http.StatusOK)
	assert.Contains(t, resp.Body.String(), "x10a-saml")
}
