// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package tokenscope

import (
	"context"
	"testing"

	"gitea.dev/models/db"
	slithub_scim_model "gitea.dev/models/slithub/scim"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestManagedRulesFailClosedOnSCIMError (contract X13 4.5): a failing SCIM lookup refuses, it never lets through.
func TestManagedRulesFailClosedOnSCIMError(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	_, err := db.GetEngine(ctx).Exec("ALTER TABLE slithub_scim_mapping RENAME TO slithub_scim_mapping_x")
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := db.GetEngine(context.Background()).Exec("ALTER TABLE slithub_scim_mapping_x RENAME TO slithub_scim_mapping")
		assert.NoError(t, err)
	})

	_, err = slithub_scim_model.IsSCIMUserErr(ctx, 2)
	assert.Error(t, err, "BR-IAM-05-008 the lookup error is returned")
	err = ManagedError(ctx, &user_model.User{ID: 2})
	require.Error(t, err, "BR-IAM-03-020 a failed SCIM lookup refuses")
	assert.Equal(t, errLookup.Error(), err.Error())
}
