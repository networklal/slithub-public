// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ssoenforce

import (
	"context"
	"net/http"
	"testing"

	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/web/middleware"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRefuseCreate: BR-IAM-03-008 creating, migrating or forking into an SSO-enforcing organisation is refused
// without SSO; an SSO-authorized token and the site administrator pass; a user namespace is never refused
// (contract X16 4.5, D-152).
func TestRefuseCreate(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, slithub_ssoenforce_model.InsertEnforcement(ctx, org3, 1))
	slithub_ssoenforce_model.ResetCache()
	t.Cleanup(func() {
		_ = slithub_ssoenforce_model.DeleteEnforcement(context.Background(), org3)
		slithub_ssoenforce_model.ResetCache()
	})
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	member := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	org := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: org3})

	r := RefuseCreate(ctx, map[string]any{}, nil, member, org)
	require.NotNil(t, r, "a member without SSO is refused")
	assert.Equal(t, http.StatusForbidden, r.Code)
	assert.Contains(t, r.Message, "rule sso_enforce")

	tok := map[string]any{middleware.ContextDataKeyAuthCredential: "access-token:993"}
	_, err := slithub_ssoenforce_model.InsertAuthorization(ctx, &slithub_ssoenforce_model.Authorization{OwnerID: org3, UserID: member.ID, Kind: slithub_ssoenforce_model.KindToken, CredentialID: 993, CreatedBy: member.ID})
	require.NoError(t, err)
	assert.Nil(t, RefuseCreate(ctx, tok, nil, member, org), "an SSO-authorized token passes")

	assert.Nil(t, RefuseCreate(ctx, map[string]any{}, nil, admin, org), "the site administrator passes")
	assert.Nil(t, RefuseCreate(ctx, map[string]any{}, nil, member, member), "the doer's own namespace is not refused")
}
