// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pushrule // slithub: BR-REPO-06-001

import (
	"os/exec"
	"strings"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/modules/git"
	"gitea.dev/modules/json"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSlithubCommitOnlyInRefsPull (A-421 finding 30): a commit that only refs/pull and a tag hold (a fork's change request) is
// checked, counted on a bypass and scanned like any new commit.
func TestSlithubCommitOnlyInRefsPull(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	owner, repo := loadUser(t, 2), loadRepo(t, 1)
	setRepo(t, owner, repo, registry.KeyPushRejectSecrets, true)
	gitRepo, sha := bypassRepo(t, [2]string{"a.txt", "t=ghp_" + strings.Repeat("a", 36)})
	update := exec.Command("git", "update-ref", "refs/pull/1/head", sha)
	update.Dir = gitRepo.GitRepoLocation()
	require.NoError(t, update.Run())
	// the tag and release API tag any commit without the hook
	tag := exec.Command("git", "tag", "from-fork", sha)
	tag.Dir = gitRepo.GitRepoLocation()
	require.NoError(t, tag.Run())
	// the merge queue puts the head commits of a fork on its queue branch without the hook (W18-CR05a)
	queue := exec.Command("git", "update-ref", "refs/heads/slithub-queue/pr-1/main", sha)
	queue.Dir = gitRepo.GitRepoLocation()
	require.NoError(t, queue.Run())

	check := func(b bypassReq) string {
		msg, err := checkRef(ctx, owner, repo, gitRepo, nil, false, strings.Repeat("0", 40), sha, git.RefNameFromBranch("main"), b)
		require.NoError(t, err)
		return msg
	}
	assert.Contains(t, check(bypassReq{}), "secret-bypass-reason")
	assert.Empty(t, check(bypassReq{given: true, reason: "needed"}))
	var es []*audit_model.Event
	require.NoError(t, db.GetEngine(ctx).Where("action = ?", string(ActionSecretBypass)).Find(&es))
	require.Len(t, es, 1)
	var md map[string]any
	require.NoError(t, json.Unmarshal([]byte(es[0].Metadata), &md))
	assert.EqualValues(t, 1, md["after"].(map[string]any)["findings"])

	found, err := Findings(ctx, gitRepo, nil, sha, 10)
	require.NoError(t, err)
	require.Len(t, found, 1)
	assert.Equal(t, sha, found[0].Commit)
}
