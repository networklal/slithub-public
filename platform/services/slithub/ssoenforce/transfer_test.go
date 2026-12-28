// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ssoenforce

import (
	"testing"

	repo_model "gitea.dev/models/repo"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/session"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/web/middleware"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// BR-IAM-03-008: a repository transfer into an SSO-enforcing organisation is refused at start and at accept for a
// doer without the SSO session of that organisation (contract X17 4.2).
func TestTransferRefusedWithoutSSOSession(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	slithub_ssoenforce_model.ResetCache()
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}) // owner of org 3, may create there
	user5 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5}) // not a member of org 3
	org := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: org3})
	repo1 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1}) // user2/repo1
	src := samlSource(t, ctx, "x17-transfer", org3)
	enforceOrg3(t, ctx)

	// start
	r := RefuseTransfer(ctx, map[string]any{}, session.NewMockMemStore("x17-t"), user2, repo1, org)
	require.NotNil(t, r, "a member without SSO")
	assert.Contains(t, r.Message, "rule sso_enforce")
	assert.Nil(t, RefuseTransfer(ctx, map[string]any{}, nil, user2, repo1, user5), "a user target is never refused")
	tok := map[string]any{middleware.ContextDataKeyAuthCredential: "access-token:992"}
	assert.NotNil(t, RefuseTransfer(ctx, tok, nil, user2, repo1, org), "an unauthorized token")
	_, err := slithub_ssoenforce_model.InsertAuthorization(ctx, &slithub_ssoenforce_model.Authorization{OwnerID: org3, UserID: user2.ID, Kind: slithub_ssoenforce_model.KindToken, CredentialID: 992, CreatedBy: user2.ID})
	require.NoError(t, err)
	assert.Nil(t, RefuseTransfer(ctx, tok, nil, user2, repo1, org), "an authorized token")

	// accept
	assert.Nil(t, RefuseTransfer(ctx, map[string]any{}, nil, user2, repo1, nil), "no pending transfer")
	require.NoError(t, repo_model.CreatePendingRepositoryTransfer(ctx, user2, org, repo1.ID, nil, false))
	assert.NotNil(t, RefuseTransfer(ctx, map[string]any{}, nil, user2, repo1, nil), "an owner without SSO")
	assert.Nil(t, RefuseTransfer(ctx, map[string]any{}, nil, user5, repo1, nil), "a doer who may not accept keeps the upstream answer")
	require.NoError(t, slithub_ssoenforce_model.UpsertSession(ctx, user2.ID, src, int64(timeutil.TimeStampNow())+3600))
	assert.Nil(t, RefuseTransfer(ctx, map[string]any{}, nil, user2, repo1, nil), "with an SSO session row")
	assert.Nil(t, RefuseTransfer(ctx, map[string]any{}, nil, user2, repo1, org), "and the start with it")
}
