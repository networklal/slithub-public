// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo // slithub: LR-110

import (
	"fmt"
	"os/exec"
	"strings"
	"testing"

	"gitea.dev/models/unittest"
	"gitea.dev/modules/git"
	"gitea.dev/modules/test"
	"gitea.dev/services/contexttest"
	slithub_history "gitea.dev/services/slithub/history"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// LR-110: the web blame holds a cut message, cut names, no parents and no signature per commit, the head commit too; a
// co-author trailer still counts.
func TestSlithubX22bBlameCommitCut(t *testing.T) {
	unittest.PrepareTestEnv(t)
	ctx, _ := contexttest.MockContext(t, "/")
	contexttest.LoadRepo(t, ctx, 1)
	contexttest.LoadGitRepo(t, ctx)
	ctx.Repo.GitRepo.Close()
	defer test.MockVariableValue(&git.MaxGitObjectSize, 4<<20)() // room for the 1 MiB author name

	dir := t.TempDir()
	run := func(stdin string, args ...string) string {
		c := exec.Command("git", args...)
		c.Dir = dir
		c.Stdin = strings.NewReader(stdin)
		out, err := c.Output()
		require.NoError(t, err, "git %s", args[0])
		return strings.TrimSpace(string(out))
	}
	run("", "init", "--bare", "-q", ".")
	tree := run("", "hash-object", "-w", "-t", "tree", "--stdin")
	long := strings.Repeat("n", 1<<20)
	parent := run("tree "+tree+"\nauthor a <a@example.com> 1 +0000\ncommitter a <a@example.com> 1 +0000\n\np\n", "hash-object", "-w", "-t", "commit", "--stdin")
	sha := run("tree "+tree+"\nparent "+parent+"\nauthor "+long+" <ann@example.com> 1 +0000\ncommitter "+long+" <ann@example.com> 1 +0000\n"+
		"gpgsig -----BEGIN PGP SIGNATURE-----\n abc\n -----END PGP SIGNATURE-----\n\nsubject\n\n"+
		strings.Repeat("x", 100000)+"\n\nCo-authored-by: Bob <bob@example.com>\n", "hash-object", "-w", "-t", "commit", "--stdin")
	gitRepo, err := git.OpenRepositoryLocal(t.Context(), dir)
	require.NoError(t, err)
	defer gitRepo.Close()
	ctx.Repo.GitRepo = gitRepo
	ctx.Repo.Commit, err = gitRepo.GetCommit(t.Context(), sha) // the head is the blamed commit
	require.NoError(t, err)
	require.Len(t, ctx.Repo.Commit.Author.Name, len(long))

	names := processBlameParts(ctx, []*git.BlamePart{{Sha: sha}})
	require.Contains(t, names, sha)
	c := names[sha].GitCommit
	assert.LessOrEqual(t, len(c.MessageRaw), slithub_history.MaxBlameMessageBytes)
	assert.LessOrEqual(t, len(c.MessageUTF8()), slithub_history.MaxBlameMessageBytes)
	assert.Equal(t, "subject", c.MessageTitle())
	assert.Nil(t, c.Signature)
	assert.Nil(t, c.Parents)
	assert.Len(t, c.Author.Name, slithub_history.MaxBlameIdentityBytes)
	assert.Len(t, c.Committer.Name, slithub_history.MaxBlameIdentityBytes)
	ids := c.AllAuthorIdentities()
	require.Len(t, ids, 2)
	assert.Len(t, ids[0].Name, slithub_history.MaxBlameIdentityBytes)
	assert.Equal(t, "Bob", ids[1].Name)

	// an ordinary commit: the author line does not use up the bytes of the message, and co-authors are counted
	var many strings.Builder
	for i := range 2000 {
		fmt.Fprintf(&many, "Co-authored-by: %03x\n", i)
	}
	for _, tc := range []struct {
		author, message string
		ids             int
		second          string
	}{
		{"John Smith <john.smith@company.com>", "fix\n\nCo-authored-by: Bob <bob@company.com>\n", 2, "Bob"},
		{"Alexander Smith <alexander.smith@company.com>", "Fix login bug\n\nCo-authored-by: Bob Stone <bob@example.com>\n", 2, "Bob Stone"},
		{"a <a@example.com>", "many\n\n" + many.String(), 65, "000"},
	} {
		sha := run("tree "+tree+"\nauthor "+tc.author+" 1 +0000\ncommitter "+tc.author+" 1 +0000\n\n"+tc.message, "hash-object", "-w", "-t", "commit", "--stdin")
		names := processBlameParts(ctx, []*git.BlamePart{{Sha: sha}})
		require.Contains(t, names, sha)
		ids := names[sha].GitCommit.AllAuthorIdentities()
		require.Len(t, ids, tc.ids, tc.author)
		assert.Equal(t, tc.second, ids[1].Name)
	}

	// a commit without any author identity: the cut ends inside trailer-like lines of the middle of the message, which
	// must not be read as co-authors
	var middle strings.Builder
	middle.WriteString(strings.Repeat("x", 9) + "\n\n")
	for i := range 300 {
		fmt.Fprintf(&middle, "Co-authored-by:%03x\n", i)
	}
	middle.WriteString("\nplain\nparagraph\n")
	sha = run("tree "+tree+"\nauthor  <> 1 +0000\ncommitter  <> 1 +0000\n\n"+middle.String(), "hash-object", "-w", "-t", "commit", "--stdin")
	names = processBlameParts(ctx, []*git.BlamePart{{Sha: sha}})
	require.Contains(t, names, sha)
	assert.Empty(t, names[sha].GitCommit.AllAuthorIdentities())
}
