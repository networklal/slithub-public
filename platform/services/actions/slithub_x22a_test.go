// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package actions // slithub: BR-CR-06-013

import (
	"context"
	"strings"
	"testing"

	actions_model "gitea.dev/models/actions"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	unit_model "gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"

	"github.com/stretchr/testify/require"
)

// LR-46: a tag named like the default branch must not be registered as the default branch's schedule.
func TestSchedulesIgnoreTagNamedLikeDefaultBranch(t *testing.T) {
	unittest.PrepareTestEnv(t)
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	_, err := db.GetEngine(ctx).Where("repo_id = ? AND type = ?", repo.ID, unit_model.TypeActions).Delete(new(repo_model.RepoUnit))
	require.NoError(t, err)
	require.NoError(t, db.Insert(ctx, &repo_model.RepoUnit{RepoID: repo.ID, Type: unit_model.TypeActions, Config: &repo_model.ActionsConfig{}}))

	gitRepo, err := git.OpenRepository(ctx, repo)
	require.NoError(t, err)
	defer gitRepo.Close()
	write := func(cmd *gitcmd.Command, stdin string) string {
		out, _, err := cmd.WithStdinBytes([]byte(stdin)).WithRepo(repo).RunStdString(ctx)
		require.NoError(t, err)
		return strings.TrimSpace(out)
	}
	id := write(gitcmd.NewCommand("hash-object", "-w", "--stdin"), "on:\n  schedule:\n    - cron: '0 0 * * *'\njobs:\n  j:\n    runs-on: x\n    steps:\n      - run: true\n")
	id = write(gitcmd.NewCommand("mktree"), "100644 blob "+id+"\tcron.yml\n")
	id = write(gitcmd.NewCommand("mktree"), "040000 tree "+id+"\tworkflows\n")
	id = write(gitcmd.NewCommand("mktree"), "040000 tree "+id+"\t.gitea\n")
	tree, err := gitRepo.GetTree(ctx, id)
	require.NoError(t, err)
	sig := user2.NewGitSig()
	sha, err := gitRepo.CommitTree(ctx, sig, sig, tree, git.CommitTreeOpts{Message: "cron", NoGPGSign: true})
	require.NoError(t, err)

	tagRef := git.TagPrefix + repo.DefaultBranch
	require.NoError(t, git.UpdateRef(ctx, repo, tagRef, sha.String()))
	t.Cleanup(func() { // the fixture Git repository outlives the test database reload
		_, _, _ = gitcmd.NewCommand("update-ref", "-d").AddDynamicArguments(tagRef).WithRepo(repo).RunStdString(context.Background())
	})

	require.NoError(t, DetectAndHandleSchedules(ctx, repo))
	unittest.AssertNotExistsBean(t, &actions_model.ActionSchedule{RepoID: repo.ID})
}
