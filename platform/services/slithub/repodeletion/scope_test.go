// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repodeletion

import (
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// X21b finding 27: the purge is recorded for the owning group, which its view and stream still match afterwards.
func TestPurgeRecordedForTheGroup(t *testing.T) {
	_, owner, _ := prepare(t)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	for range 2 {
		_, err := Delete(t.Context(), owner, repo, true)
		require.NoError(t, err)
	}
	e := &audit_model.Event{}
	has, err := db.GetEngine(t.Context()).Where("action = ?", string(ActionRepoPurge)).Get(e)
	require.NoError(t, err)
	require.True(t, has)
	assert.Equal(t, audit_model.ScopeOrganization, e.ScopeType)
	assert.Equal(t, int64(3), e.ScopeID)
	assert.Contains(t, eventMetadata(t, ActionRepoPurge), `"repo":"org3/repo3"`)
}
