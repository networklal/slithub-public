// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/xorm"
	"xorm.io/xorm/names"
)

func TestV61CreateEnvironment(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, v61CreateEnvironment(t.Context(), x))
	require.NoError(t, v61CreateEnvironment(t.Context(), x)) // safe to run twice

	for _, table := range []string{"slithub_environment", "slithub_environment_reviewer", "slithub_environment_branch", "slithub_environment_secret", "slithub_deployment_review"} {
		ok, err := x.IsTableExist(table)
		require.NoError(t, err)
		assert.True(t, ok, table)
	}
	for _, row := range []func() any{
		func() any { return &v61Environment{RepoID: 1, Name: "p", LowerName: "p"} },
		func() any { return &v61EnvironmentReviewer{EnvironmentID: 1, UserID: 1} },
		func() any { return &v61EnvironmentBranch{EnvironmentID: 1, Name: "main"} },
		func() any { return &v61EnvironmentSecret{EnvironmentID: 1, Name: "S", Data: "d"} },
		func() any {
			return &v61DeploymentReview{RunID: 1, RunAttemptID: 1, EnvironmentID: 1, UserID: 1, State: "approved"}
		},
	} {
		_, err = x.Insert(row())
		require.NoError(t, err)
		_, err = x.Insert(row())
		assert.Error(t, err, "%T is unique", row())
	}
}
