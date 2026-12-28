// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package scanresult

import (
	"strings"
	"testing"

	"gitea.dev/models/db"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_role_model "gitea.dev/models/slithub/role"
	model "gitea.dev/models/slithub/scanfinding"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
	"gitea.dev/services/gitdiff"
	slithub_setting "gitea.dev/services/slithub/setting"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

// fixtures: repo 4 has user 4 as a write collaborator; user 1 is a site administrator; user 8 has no grant there.
func load(t *testing.T, repoID, uid int64) (*repo_model.Repository, *user_model.User, access_model.Permission) {
	t.Helper()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: repoID})
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: uid})
	p, err := access_model.GetIndividualUserRepoPermission(t.Context(), repo, u)
	require.NoError(t, err)
	return repo, u, p
}

// sarif builds a file with one run of the tool and one result per start line.
func sarif(tool string, lines ...string) []byte {
	res := make([]string, len(lines))
	for i, l := range lines {
		res[i] = `{"ruleId":"r","locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.js"},"region":{"startLine":` + l + `}}}]}`
	}
	return []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"` + tool + `"}},"results":[` + strings.Join(res, ",") + `]}]}`)
}

func headOf(t *testing.T, repo *repo_model.Repository) string {
	t.Helper()
	gitRepo, closer, err := git.RepositoryFromContextOrOpen(t.Context(), repo)
	require.NoError(t, err)
	defer closer.Close()
	commit, err := gitRepo.GetBranchCommit(t.Context(), repo.DefaultBranch)
	require.NoError(t, err)
	return commit.ID.String()
}

func TestImport(t *testing.T) {
	unittest.PrepareTestEnv(t)
	ctx := t.Context()
	repo, writer, perm := load(t, 4, 4)
	sha := headOf(t, repo)
	counts := func() map[string]int64 {
		c, err := model.CountByTool(ctx, repo.ID, sha)
		require.NoError(t, err)
		return c
	}
	imp := func(body []byte) error {
		_, err := Import(ctx, writer, repo, perm, sha, body)
		return err
	}

	require.NoError(t, imp(sarif("a", "1", "2147483647")))
	require.NoError(t, imp(sarif("b", "1")))
	require.NoError(t, imp(sarif("a", "3", "2147483647")))
	assert.Equal(t, map[string]int64{"a": 2, "b": 1}, counts())
	list, total, err := List(ctx, writer, repo, perm, sha, db.ListOptions{Page: 1, PageSize: 10})
	require.NoError(t, err)
	assert.EqualValues(t, 3, total)
	assert.Equal(t, 2147483647, list[2].EndLine)

	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	_, err = slithub_setting.Set(ctx, admin, slithub_setting.ScopeInstance(), registry.KeyScanMaxResults, int64(2))
	require.NoError(t, err)
	defer func() {
		require.NoError(t, slithub_setting.Unset(ctx, admin, slithub_setting.ScopeInstance(), registry.KeyScanMaxResults))
	}()
	err = imp(sarif("c", "1"))
	assert.ErrorIs(t, err, util.ErrUnprocessableContent)
	assert.Contains(t, err.Error(), "scan.max_results")
	assert.Equal(t, map[string]int64{"a": 2, "b": 1}, counts(), "nothing changed")
	require.NoError(t, imp(sarif("a", "1")), "the replaced findings of the tool do not count")

	_, reader, readPerm := load(t, 4, 8)
	_, err = Import(ctx, reader, repo, readPerm, sha, sarif("a"))
	assert.ErrorIs(t, err, util.ErrPermissionDenied)

	for _, bad := range []string{sha[:10], strings.Repeat("0123456789", 4), strings.Repeat("g", 40)} {
		_, err = Import(ctx, writer, repo, perm, bad, sarif("a"))
		assert.ErrorIs(t, err, util.ErrNotExist, bad)
	}

	// an annotated tag object is not a commit of the request
	tagRepo, owner, ownerPerm := load(t, 1, 2)
	gitRepo, closer, err := git.RepositoryFromContextOrOpen(ctx, tagRepo)
	require.NoError(t, err)
	defer closer.Close()
	require.NoError(t, gitRepo.CreateAnnotatedTag(ctx, "scan-tag", "m", headOf(t, tagRepo)))
	tagID, err := gitRepo.GetTagID(ctx, "scan-tag")
	require.NoError(t, err)
	_, err = Import(ctx, owner, tagRepo, ownerPerm, tagID, sarif("a"))
	assert.ErrorIs(t, err, util.ErrNotExist)
}

func TestAudience(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, model.Insert(ctx, []*model.Finding{
		{RepoID: 4, CommitSHA: "head", Tool: "t", RuleID: "r", Level: "note", Path: "a.js", StartLine: 1, EndLine: 1},
		{RepoID: 4, CommitSHA: "other", Tool: "t", RuleID: "r", Level: "note", Path: "a.js"},
		{RepoID: 1, CommitSHA: "head", Tool: "t", RuleID: "r", Level: "note", Path: "a.js"},
	}))
	id := func(repoID int64, sha string) int64 {
		return unittest.AssertExistsAndLoadBean(t, &model.Finding{RepoID: repoID, CommitSHA: sha}).ID
	}
	diff := &gitdiff.Diff{Files: []*gitdiff.DiffFile{{Name: "a.js", Sections: []*gitdiff.DiffSection{{Lines: []*gitdiff.DiffLine{{Type: gitdiff.DiffLineAdd, RightIdx: 1}}}}}}}
	sees := func(uid int64, want bool) {
		t.Helper()
		repo, u, perm := load(t, 4, uid)
		n := Count(ctx, u, repo, perm, "head")
		inline, err := Inline(ctx, u, repo, perm, "head", diff)
		require.NoError(t, err)
		_, getErr := Get(ctx, u, repo, perm, "head", id(4, "head"))
		if want {
			assert.EqualValues(t, 1, n, uid)
			assert.Len(t, inline, 1, uid)
			assert.NoError(t, getErr, uid)
			return
		}
		assert.Zero(t, n, uid)
		assert.Nil(t, inline, uid)
		assert.ErrorIs(t, getErr, util.ErrNotExist, uid)
		_, _, err = List(ctx, u, repo, perm, "head", db.ListOptions{Page: 1, PageSize: 10})
		assert.ErrorIs(t, err, util.ErrNotExist, uid)
	}
	sees(1, true)
	sees(4, true)
	sees(8, false)

	repo, writer, perm := load(t, 4, 4)
	assert.Zero(t, Count(ctx, nil, repo, perm, "head"), "anonymous")
	inline, err := Inline(ctx, nil, repo, perm, "head", diff)
	require.NoError(t, err)
	assert.Nil(t, inline, "anonymous")
	_, err = Get(ctx, nil, repo, perm, "head", id(4, "head"))
	assert.ErrorIs(t, err, util.ErrNotExist, "anonymous")
	_, _, err = List(ctx, nil, repo, perm, "head", db.ListOptions{Page: 1, PageSize: 10})
	assert.ErrorIs(t, err, util.ErrNotExist, "anonymous")
	for _, foreign := range []int64{id(4, "other"), id(1, "head")} {
		_, err = Get(ctx, writer, repo, perm, "head", foreign)
		assert.ErrorIs(t, err, util.ErrNotExist)
	}

	_, err = slithub_role_model.SetAssignment(ctx, &slithub_role_model.Assignment{TargetType: slithub_role_model.ScopeRepo, TargetID: 4,
		PrincipalType: slithub_role_model.PrincipalUser, PrincipalID: 8, RoleKey: slithub_role_model.KeySecurityManager, CreatedBy: 1})
	require.NoError(t, err)
	sees(8, true)
	require.NoError(t, slithub_userclass_model.SetAuditorRow(ctx, 4, true))
	sees(4, false)
}

func TestInline(t *testing.T) {
	line := func(typ gitdiff.DiffLineType, right int) *gitdiff.DiffLine {
		return &gitdiff.DiffLine{Type: typ, RightIdx: right}
	}
	context1, add2, add3, del, otherAdd, renamed := line(gitdiff.DiffLinePlain, 1), line(gitdiff.DiffLineAdd, 2), line(gitdiff.DiffLineAdd, 3),
		line(gitdiff.DiffLineDel, 0), line(gitdiff.DiffLineAdd, 9), line(gitdiff.DiffLineAdd, 1)
	diff := &gitdiff.Diff{Files: []*gitdiff.DiffFile{
		{Name: "a.js", Sections: []*gitdiff.DiffSection{{Lines: []*gitdiff.DiffLine{context1, del, add2, add3}}}},
		{Name: "b.js", Sections: []*gitdiff.DiffSection{{Lines: []*gitdiff.DiffLine{otherAdd}}}},
		{Name: "new.js", OldName: "old.js", Sections: []*gitdiff.DiffSection{{Lines: []*gitdiff.DiffLine{renamed}}}},
	}}
	at := func(path string, start, end int) *model.Finding {
		return &model.Finding{Path: path, StartLine: start, EndLine: end}
	}
	rng, one, ren := at("a.js", 1, 3), at("a.js", 3, 3), at("new.js", 1, 1)
	res := place([]*model.Finding{rng, one, ren, at("a.js", 1, 1), at("a.js", 0, 0), at("old.js", 1, 1), at("c.js", 2, 2)}, diff)
	require.Len(t, res, 3)
	assert.Equal(t, []*model.Finding{rng}, res[add2].Findings)
	assert.Equal(t, []*model.Finding{one}, res[add3].Findings)
	assert.Equal(t, []*model.Finding{ren}, res[renamed].Findings)

	many := make([]*model.Finding, maxInlinePerLine+1)
	for i := range many {
		many[i] = at("a.js", 2, 2)
	}
	res = place(many, diff)
	assert.Len(t, res[add2].Findings, maxInlinePerLine)
	assert.Equal(t, 1, res[add2].More)
}
