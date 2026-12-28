// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs

import (
	"testing"

	"gitea.dev/modules/json"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// clients that read the 201 body of repos/migrate as a repository keep working
func TestSlithubImportStartedKeepsRepositoryFields(t *testing.T) {
	bs, err := json.Marshal(SlithubImportStarted{Repository: &Repository{Name: "r"}, ImportSource: "git"})
	require.NoError(t, err)
	var got map[string]any
	require.NoError(t, json.Unmarshal(bs, &got))
	assert.Equal(t, "r", got["name"])
	assert.Equal(t, "git", got["import_source"])
	assert.Contains(t, got, "migration_status")
}
