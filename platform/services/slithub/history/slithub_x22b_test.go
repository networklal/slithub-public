// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package history

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// LR-110: a range keeps its own copy of the cut message, so the commit object can be freed.
func TestSlithubX22bBlameKeepsNoCommit(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	repo1 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	a := newAuthoring(t)
	a.commit("b.txt", "line1\n", strings.Repeat("m", 10000))
	g := a.bare(filepath.Join(t.TempDir(), "r.git"))
	ctx := t.Context()
	head, err := g.GetCommit(ctx, "master")
	require.NoError(t, err)
	perm, err := access_model.GetDoerRepoPermission(ctx, repo1, user2)
	require.NoError(t, err)
	entry, err := head.GetTreeEntryByPath(ctx, g, "b.txt")
	require.NoError(t, err)

	var loaded *git.Commit
	inner := getCommit
	defer test.MockVariableValue(&getCommit, func(ctx context.Context, r *git.Repository, sha string) (*git.Commit, error) {
		c, err := inner(ctx, r, sha)
		loaded = c
		if c != nil { // a 1 MiB author line, without writing it through Git
			c.Author.Name = strings.Repeat("\u00e9", 1<<19)
			c.Author.Email = strings.Repeat("e", 1<<20)
		}
		return c, err
	})()

	res, err := Blame(ctx, perm, g, g, head, git.ObjectFormatFromName("sha1"), entry, "b.txt")
	require.NoError(t, err)
	require.Len(t, res.Ranges, 1)
	msg := res.Ranges[0].Message
	assert.Len(t, msg, MaxBlameMessageBytes)
	assert.NotSame(t, unsafe.StringData(loaded.MessageUTF8()), unsafe.StringData(msg))
	name, email := res.Ranges[0].AuthorName, res.Ranges[0].AuthorEmail
	assert.Equal(t, strings.Repeat("\u00e9", MaxBlameIdentityBytes/2), name)
	assert.Len(t, email, MaxBlameIdentityBytes)
	assert.NotSame(t, unsafe.StringData(loaded.Author.Name), unsafe.StringData(name))
	assert.NotSame(t, unsafe.StringData(loaded.Author.Email), unsafe.StringData(email))
}
