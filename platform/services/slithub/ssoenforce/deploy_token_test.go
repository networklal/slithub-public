// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ssoenforce

import (
	"context"
	"testing"

	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDeployTokenSSOSameOnGitAndRegistry: BR-IAM-03-008 Rule 3 (ruling P3, contract S43b section 2): the deploy key
// user gets the same answer on the Git path (RefuseGitSSO: Data, Doer, OwnerID) and on the registry path
// (packageAssignment: the same shape plus the deploy token login method) under no unit, an enforcing organisation and
// an enforcing instance. At this head the deploy key user is never bound (S33 default: deploy keys exempt).
func TestDeployTokenSSOSameOnGitAndRegistry(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	slithub_ssoenforce_model.ResetCache()
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	doer := user_model.NewDeployKeyUserWithKeyID(1)
	git := Request{Data: map[string]any{"LoginMethod": "deploy_token"}, Doer: doer, OwnerID: org3}
	registry := Request{Data: map[string]any{"LoginMethod": "deploy_token", "ApiTokenScope": "read:package"}, Doer: doer, OwnerID: org3}
	same := func(name string) {
		g, r := Refuse(ctx, git), Refuse(ctx, registry)
		assert.Equal(t, g == nil, r == nil, name)
		assert.Nil(t, g, "%s: deploy tokens are exempt (S33 default)", name)
	}
	same("no unit")
	t.Cleanup(func() {
		_ = slithub_ssoenforce_model.DeleteEnforcement(context.Background(), org3)
		_ = slithub_ssoenforce_model.DeleteEnforcement(context.Background(), 0)
		slithub_ssoenforce_model.ResetCache()
	})
	require.NoError(t, slithub_ssoenforce_model.InsertEnforcement(ctx, org3, admin.ID))
	slithub_ssoenforce_model.ResetCache()
	same("an enforcing organisation")
	require.NoError(t, slithub_ssoenforce_model.InsertEnforcement(ctx, 0, admin.ID))
	slithub_ssoenforce_model.ResetCache()
	same("an enforcing instance")
}
