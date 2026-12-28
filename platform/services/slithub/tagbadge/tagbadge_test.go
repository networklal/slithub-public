// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package tagbadge

import (
	"os/exec"
	"testing"

	asymkey_model "gitea.dev/models/asymkey"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/modules/git"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-c", "user.name=a", "-c", "user.email=a@example.org"}, args...)...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, string(out))
	}
	run("init", "-q")
	run("commit", "-q", "--allow-empty", "-m", "c")
	run("tag", "light")
	run("tag", "-a", "-m", "a", "annotated")
	gitRepo, err := git.OpenRepositoryLocal(t.Context(), dir)
	require.NoError(t, err)
	defer gitRepo.Close()

	releases := []*repo_model.Release{{TagName: "light"}, {TagName: "annotated"}, {TagName: "missing"}}
	got := Load(t.Context(), &repo_model.Repository{ID: 1}, gitRepo, releases)
	require.Len(t, got, 2)
	for _, name := range []string{"light", "annotated"} {
		require.NotNil(t, got[name], name)
		assert.False(t, got[name].Verified, name)
		assert.Equal(t, asymkey_model.VerificationReasonCommitNotSigned, got[name].Reason, name)
	}
	assert.Empty(t, Load(t.Context(), &repo_model.Repository{ID: 1}, nil, releases))
}
