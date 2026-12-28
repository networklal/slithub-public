// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package private

import (
	"net/http"
	"testing"

	"gitea.dev/models/unittest"
	"gitea.dev/modules/git"
	"gitea.dev/modules/private"
	"gitea.dev/modules/web"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// hookPreReceive runs HookPreReceive for the owner of user2/repo2 with one ref update.
func hookPreReceive(t *testing.T, oldID, newID, ref string) (int, string) {
	mockCtx, resp := contexttest.MockPrivateContext(t, "/")
	mockCtx.SetPathParam("owner", "user2")
	mockCtx.SetPathParam("repo", "repo2")
	RepoAssignment(mockCtx)
	require.False(t, mockCtx.Written())
	defer mockCtx.Repo.GitRepo.Close()
	web.SetForm(mockCtx, &private.HookOptions{
		UserID: 2, OldCommitIDs: []string{oldID}, NewCommitIDs: []string{newID}, RefFullNames: []git.RefName{git.RefName(ref)},
	})
	HookPreReceive(mockCtx)
	return resp.Code, resp.Body.String()
}

func TestPreReceiveRefusesVersionRefs(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	zero := "0000000000000000000000000000000000000000"
	a, b := "205ac761f3326a7ebe416e8673760016450b5cec", "1032bbf17fbc0d9c95bb5418dabe8f8c99278700"
	for name, c := range map[string][3]string{
		"create": {zero, a, "refs/pull/3/version/1"},
		"move":   {a, b, "refs/pull/3/version/1"},
		"delete": {a, zero, "refs/pull/3/version/1"},
		"unused": {zero, a, "refs/pull/3/version/9"},
	} {
		code, body := hookPreReceive(t, c[0], c[1], c[2])
		assert.Equal(t, http.StatusForbidden, code, name)
		assert.Contains(t, body, c[2]+" is kept by the platform and cannot be pushed", name)
	}
}

func TestPreReceiveAllowsBranchUpdateOfWriter(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	_, body := hookPreReceive(t, "205ac761f3326a7ebe416e8673760016450b5cec", "1032bbf17fbc0d9c95bb5418dabe8f8c99278700", "refs/heads/probe")
	assert.NotContains(t, body, "kept by the platform")
}
