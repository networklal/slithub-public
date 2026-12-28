// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package refsearch_test

import (
	"testing"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	"gitea.dev/models/slithub/refsearch"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/builder"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

func TestContains(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	const repoID = 987654
	for _, n := range []string{"fix_one", "fixtone", "FIX_two", "pct%x", "pctax", "bang!x"} {
		require.NoError(t, db.Insert(ctx, &git_model.Branch{RepoID: repoID, Name: n, CommitID: "0123456789012345678901234567890123456789"}))
	}
	find := func(k string) []string {
		var names []string
		require.NoError(t, db.GetEngine(ctx).Table("branch").Where(builder.Eq{"repo_id": repoID}.And(refsearch.Contains("name", k))).Asc("name").Cols("name").Find(&names))
		return names
	}
	assert.Equal(t, []string{"FIX_two", "fix_one"}, find("fix_"))
	assert.Equal(t, []string{"pct%x"}, find("pct%"))
	assert.Equal(t, []string{"bang!x"}, find("g!x"))
	assert.Equal(t, []string{"FIX_two", "fix_one", "fixtone"}, find("FIX"))
}
