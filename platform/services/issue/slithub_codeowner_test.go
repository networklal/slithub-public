// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package issue_test

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/git/gitcmd"
	issue_service "gitea.dev/services/issue"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestOwnerRequestsSkipUnevaluable: X18a 4.2 (RX-8). A CODEOWNERS file that cannot be evaluated requests no owner
// review and never fails the creation of a change request, while the merge gate still fails closed.
func TestOwnerRequestsSkipUnevaluable(t *testing.T) { // slithub: BR-REPO-06-015
	unittest.PrepareTestEnv(t)
	pr := unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{ID: 2})
	require.NoError(t, pr.LoadBaseRepo(t.Context()))
	require.Equal(t, "master", pr.BaseBranch)

	var owners strings.Builder
	for i := 0; i <= 5000; i++ { // one line over the rule-line cap
		fmt.Fprintf(&owners, "f%d.txt @user2\n", i)
	}
	index := filepath.Join(t.TempDir(), "index")
	run := func(stdin string, cmd *gitcmd.Command) string {
		out, _, err := cmd.WithRepo(pr.BaseRepo).WithEnv([]string{"GIT_INDEX_FILE=" + index,
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com"}).
			WithStdinBytes([]byte(stdin)).RunStdString(t.Context())
		require.NoError(t, err)
		return strings.TrimSpace(out)
	}
	blob := run(owners.String(), gitcmd.NewCommand("hash-object", "-w", "--stdin"))
	run("", gitcmd.NewCommand("read-tree", "master"))
	run("", gitcmd.NewCommand("update-index", "--add").AddArguments("--cacheinfo").AddDynamicArguments("100644,"+blob+",CODEOWNERS"))
	tree := run("", gitcmd.NewCommand("write-tree"))
	commit := run("", gitcmd.NewCommand("commit-tree", "-p", "master", "-m", "CODEOWNERS over the cap").AddDynamicArguments(tree))
	run("", gitcmd.NewCommand("update-ref", "refs/heads/master").AddDynamicArguments(commit))

	notifiers, err := issue_service.PullRequestCodeOwnersReview(t.Context(), pr)
	require.NoError(t, err, "an unevaluable file never fails the creation of a change request")
	assert.Nil(t, notifiers, "and requests no owner review")
	assert.False(t, issue_service.HasAllRequiredCodeownerReviews(t.Context(), &git_model.ProtectedBranch{BlockOnCodeownerReviews: true}, pr), "the merge gate fails closed")
}
