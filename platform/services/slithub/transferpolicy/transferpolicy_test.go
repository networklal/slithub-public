// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package transferpolicy

import (
	"context"
	"errors"
	"net/http"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/web/middleware"

	_ "gitea.dev/models"
	_ "gitea.dev/models/actions"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

// TestDestinationPolicy: one policy for the start (Check) and the accept (Accept); an SSO refusal comes back typed, and
// Accept uses the request's token it was bound to. Fixtures: user 2 owns organisation 3 and user2/repo1.
func TestDestinationPolicy(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	slithub_ssoenforce_model.ResetCache()
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	user5 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	org3 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	repo1 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	_, err := db.GetEngine(ctx).Exec("INSERT INTO login_source (type, name, is_active, is_sync_enabled, cfg, created_unix, updated_unix) VALUES (?, ?, ?, ?, ?, 0, 0)",
		auth_model.SAML, "x17h-transfer", true, false, `{"OrgID":3}`)
	require.NoError(t, err)
	require.NoError(t, slithub_ssoenforce_model.InsertEnforcement(ctx, org3.ID, 1))
	slithub_ssoenforce_model.ResetCache()
	t.Cleanup(func() {
		_ = slithub_ssoenforce_model.DeleteEnforcement(context.Background(), org3.ID)
		slithub_ssoenforce_model.ResetCache()
	})

	assert.NoError(t, Check(ctx, map[string]any{}, nil, user2, repo1, user5), "a user destination passes")

	err = Check(ctx, map[string]any{}, nil, user2, repo1, org3)
	var r *Refusal
	require.True(t, errors.As(err, &r), "start into an SSO organisation without SSO: %v", err)
	require.NotNil(t, r.SSO)
	assert.Equal(t, http.StatusForbidden, r.SSO.Code)
	assert.Contains(t, r.Error(), "rule sso_enforce")

	tok := map[string]any{middleware.ContextDataKeyAuthCredential: "access-token:993"}
	accept := Accept(tok, nil, user2, repo1)
	assert.True(t, errors.As(accept(ctx, org3), &r), "accept with an unauthorized token")
	assert.NoError(t, accept(ctx, user5), "accept into a user")
	_, err = slithub_ssoenforce_model.InsertAuthorization(ctx, &slithub_ssoenforce_model.Authorization{OwnerID: org3.ID, UserID: user2.ID, Kind: slithub_ssoenforce_model.KindToken, CredentialID: 993, CreatedBy: user2.ID})
	require.NoError(t, err)
	assert.NoError(t, accept(ctx, org3), "accept with the token authorized for the organisation")
	assert.Error(t, Accept(map[string]any{}, nil, user2, repo1)(ctx, org3), "another request without the token is still refused")
}
