// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pullversion

import (
	"testing"

	"gitea.dev/models/slithub/erasure"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	_ "gitea.dev/models"
	_ "gitea.dev/models/actions"
	_ "gitea.dev/models/asymkey"
	_ "gitea.dev/models/auth"
	_ "gitea.dev/models/slithub/audit"
	_ "gitea.dev/models/slithub/credential"
	_ "gitea.dev/models/slithub/delegation"
	_ "gitea.dev/models/slithub/identity"
	_ "gitea.dev/models/slithub/policy"
	_ "gitea.dev/models/slithub/runner"
	_ "gitea.dev/models/slithub/serviceaccount"
	_ "gitea.dev/models/slithub/setting"
	_ "gitea.dev/models/slithub/signin"
	_ "gitea.dev/models/slithub/ssoenforce"
	_ "gitea.dev/models/slithub/stream"
	_ "gitea.dev/models/slithub/team"
	_ "gitea.dev/models/slithub/tokenscope"
	// every table an erasure cleaner reads (the list of models/slithub/erasure/cleaner_test.go)
	_ "gitea.dev/models/slithub/group"
	_ "gitea.dev/models/slithub/mergerule"
	_ "gitea.dev/models/slithub/repodeletion"
)

// TestPusherCleared: a deleted account leaves the version rows (NFR-020).
func TestPusherCleared(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, Insert(t.Context(), &Version{RepoID: 1, PullID: 9001, HeadSHA: "a", MergeBaseSHA: "b", PusherID: 2}))
	require.NoError(t, Insert(t.Context(), &Version{RepoID: 1, PullID: 9001, HeadSHA: "c", MergeBaseSHA: "b", PusherID: 4}))
	_, err := erasure.RunCleaners(t.Context(), 2)
	require.NoError(t, err)
	list, err := List(t.Context(), 9001)
	require.NoError(t, err)
	require.Len(t, list, 2)
	assert.Zero(t, list[0].PusherID)
	assert.EqualValues(t, 4, list[1].PusherID)
}
