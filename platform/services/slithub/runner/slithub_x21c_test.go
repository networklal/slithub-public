// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package runner // slithub: BR-ORG-03-033

import (
	"testing"

	runnerv1 "gitea.dev/actionslib/runner/v1"
	actions_model "gitea.dev/models/actions"
	secret_model "gitea.dev/models/secret"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSlithubMaskMultiLineSecret (A-423 finding 35): each line of a secret is masked, a trailing line break too.
func TestSlithubMaskMultiLineSecret(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()
	task := unittest.AssertExistsAndLoadBean(t, &actions_model.ActionTask{ID: 47})
	for name, value := range map[string]string{"X21C_KEY": "first-line\r\n  abcd  \nxy\n", "X21C_TOKEN": "token-value\n", "X21C_SHORT": "q7\n", "X21C_PAD": "padded-value \n"} {
		_, err := secret_model.InsertEncryptedSecret(ctx, 0, task.RepoID, name, value, "")
		require.NoError(t, err)
	}
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsSecretsUnprotectedRefs, Value: true}})
	task.LogSize = 0

	rows, _, err := FilterLogRows(ctx, task, []*runnerv1.LogRow{{Content: "a first-line"}, {Content: "b abcd"}, {Content: "c xy"}, {Content: "d token-value"}, {Content: "e q7"}, {Content: "f padded-value"}})
	require.NoError(t, err)
	got := make([]string, len(rows))
	for i, r := range rows {
		got[i] = r.Content
	}
	assert.Equal(t, []string{"a ***", "b ***", "c xy", "d ***", "e ***", "f ***"}, got)
}
