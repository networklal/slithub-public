// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package conflict

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	repodeletion_model "gitea.dev/models/slithub/repodeletion"
	ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/git/gitrepo"
	"gitea.dev/modules/lfs"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/gitconflict"
	"gitea.dev/modules/storage"
	"gitea.dev/modules/test"
	"gitea.dev/modules/timeutil"
	pull_service "gitea.dev/services/pull"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// repoBuilder makes commits in a scratch bare repository without a work tree.
func repoBuilder(t *testing.T) (path string, commit func(files map[string]string, parents ...string) string) {
	path = t.TempDir()
	require.NoError(t, git.InitRepositoryLocal(t.Context(), path, true, "sha1"))
	return path, committer(t, path)
}

func committer(t *testing.T, path string) func(files map[string]string, parents ...string) string {
	index := t.TempDir()
	n := 0
	return func(files map[string]string, parents ...string) string {
		n++
		env := append(os.Environ(), "GIT_INDEX_FILE="+filepath.Join(index, "idx"+strconv.Itoa(n)),
			"GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@example.com", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@example.com",
			"GIT_AUTHOR_DATE=2000-01-01T00:00:00Z", "GIT_COMMITTER_DATE=2000-01-01T00:00:00Z") // equal commits in two repositories
		run := func(cmd *gitcmd.Command) string {
			out, _, err := cmd.WithDir(path).WithEnv(env).RunStdString(t.Context())
			require.NoError(t, err)
			return strings.TrimSpace(out)
		}
		for name, content := range files {
			mode := "100644"
			if rest, ok := strings.CutPrefix(content, "exec:"); ok {
				mode, content = "100755", rest
			}
			var blob string
			if rest, ok := strings.CutPrefix(content, "missing-link:"); ok {
				mode, blob = "120000", strings.Repeat(rest, 40)
			} else {
				blob = run(gitcmd.NewCommand("hash-object", "-w", "--stdin").WithStdinBytes([]byte(content)))
			}
			run(gitcmd.NewCommand("update-index", "--add", "--cacheinfo").AddDynamicArguments(mode + "," + blob + "," + name))
		}
		tree := run(gitcmd.NewCommand("write-tree", "--missing-ok"))
		cmd := gitcmd.NewCommand("commit-tree", "-m").AddDynamicArguments("c"+strconv.Itoa(n), tree)
		for _, p := range parents {
			cmd.AddOptionValues("-p", p)
		}
		return run(cmd)
	}
}

func classifyCase(t *testing.T, base, ours, theirs map[string]string) ([]ViewFile, bool) {
	path, commit := repoBuilder(t)
	b := commit(base)
	o, th := commit(ours, b), commit(theirs, b)
	ws, err := gitconflict.NewWorkspace(t.Context(), t.TempDir(), "sha1", filepath.Join(path, "objects"))
	require.NoError(t, err)
	t.Cleanup(ws.Close)
	scan, err := ws.Scan(t.Context(), o, th, maxFiles)
	require.NoError(t, err)
	require.False(t, scan.Clean)
	files, ok, err := classify(t.Context(), ws, scan)
	require.NoError(t, err)
	return files, ok
}

func TestClassify(t *testing.T) {
	none := map[string]string{"k": "k\n"}
	with := func(name, content string) map[string]string { return map[string]string{"k": "k\n", name: content} }

	files, ok := classifyCase(t, none, with("f", "o"), with("f", "t\n"))
	require.True(t, ok, "add/add text")
	require.Len(t, files, 1)
	assert.Equal(t, 1, files[0].Blocks)
	assert.Equal(t, "o", files[0].Segments[0].Ours, "no added line end")
	assert.Equal(t, "t\n", files[0].Segments[0].Theirs)

	big := strings.Repeat("x\n", maxFileBytes/2+1)
	for name, content := range map[string]string{
		"binary":    "a\x00",
		"large":     big,
		"LFS":       "version https://git-lfs.github.com/spec/v1\noid x\n",
		"marker":    "a\n>>>>>>>>\n",
		"symlink":   "missing-link:1",
		"not UTF-8": "\xff\n",
	} {
		_, ok := classifyCase(t, none, with("f", content), with("f", "t\n"))
		assert.False(t, ok, name)
	}
	_, ok = classifyCase(t, none, with("a\tb", "o\n"), with("a\tb", "t\n"))
	assert.False(t, ok, "control character in the path")
	_, ok = classifyCase(t, with("f", "1\n"), with("f", "2\n"), none)
	assert.False(t, ok, "modify/delete")

	many := func(content string) map[string]string {
		m := map[string]string{"k": "k\n"}
		for i := range maxFiles + 1 {
			m["f"+strconv.Itoa(i)] = content
		}
		return m
	}
	_, ok = classifyCase(t, none, many("o\n"), many("t\n"))
	assert.False(t, ok, "too many paths")

	_, ok = classifyCase(t, none, with("f", "o\n"), with("f", "exec:t\n"))
	assert.False(t, ok, "100644 against 100755")

	body := "1\n2\n3\n4\n5\n6\n7\n8\n"
	_, ok = classifyCase(t, map[string]string{"old": body}, map[string]string{"new": "ours\n" + body},
		map[string]string{"old": "theirs\n" + body, "new": "added\n"})
	assert.False(t, ok, "rename and edit against an edit of the old file and an add of the new path")
	files, ok = classifyCase(t, map[string]string{"old": body}, map[string]string{"new": "ours\n" + body}, map[string]string{"old": "theirs\n" + body})
	require.True(t, ok, "a rename with a line conflict is an ordinary conflict")
	assert.Equal(t, 1, files[0].Blocks)
}

func TestTrimAddedLineEnd(t *testing.T) {
	for _, c := range []struct{ text, side, want string }{
		{"o\n", "o", "o"},
		{"o\n", "o\n", "o\n"},
		{"o\r\n", "a\r\no", "o"},
		{"o\r\n", "o\r\n", "o\r\n"},
		{"o\r\n", "o\r", "o\r"},
		{"", "", ""},
	} {
		assert.Equal(t, c.want, trimAddedLineEnd(c.text, []byte(c.side)), "%q %q", c.text, c.side)
	}
}

func TestCheckFiles(t *testing.T) {
	view := &View{Files: []ViewFile{{Path: "a"}, {Path: "b"}}}
	enc := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	sub := func(paths []string, contents ...string) Submission {
		return Submission{Paths: paths, Contents: contents}
	}
	got, err := checkFiles(view, sub([]string{"b", "a"}, enc("B\r\n"), enc("")))
	require.NoError(t, err)
	assert.Equal(t, []byte("B\r\n"), got["b"])
	for name, s := range map[string]Submission{
		"missing":     sub([]string{"a"}, enc("A")),
		"extra":       sub([]string{"a", "b", "c"}, "", "", ""),
		"duplicate":   sub([]string{"a", "a"}, "", ""),
		"other path":  sub([]string{"a", "c"}, "", ""),
		"counts":      sub([]string{"a", "b"}, ""),
		"undecodable": sub([]string{"a", "b"}, "!!", ""),
	} {
		_, err := checkFiles(view, s)
		assert.ErrorIs(t, err, ErrFiles, name)
	}
	_, err = checkFiles(view, sub([]string{"a", "b"}, enc(strings.Repeat("x", maxFileBytes+1)), ""))
	assert.Equal(t, ErrTooLarge{"a"}, err)
	_, err = checkFiles(view, sub([]string{"a", "b"}, strings.Repeat("!", 2*maxFileBytes), ""))
	assert.Equal(t, ErrTooLarge{"a"}, err, "refused before decoding")
	_, err = checkFiles(view, sub([]string{"a", "b"}, "", enc("x\n<<<<<<< y\n")))
	assert.Equal(t, ErrMarkers{"b"}, err)
}

func TestNewBranchName(t *testing.T) {
	assert.Equal(t, "resolve-conflicts-7-0123456789", newBranchName(7, "0123456789abcdef"))
}

// fixturePR is the open change request 3 of repo1 (same repository).
func fixturePR(t *testing.T) *issues_model.PullRequest {
	require.NoError(t, unittest.PrepareTestDatabase())
	pr := unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{ID: 2})
	require.NoError(t, pr.LoadIssue(t.Context()))
	require.NoError(t, pr.LoadBaseRepo(t.Context()))
	require.NoError(t, pr.LoadHeadRepo(t.Context()))
	require.False(t, pr.Issue.IsClosed)
	require.False(t, pr.HasMerged)
	return pr
}

func modeOf(t *testing.T, doer *user_model.User, pr *issues_model.PullRequest) Mode {
	return ModeFor(t.Context(), map[string]any{}, nil, doer, pr)
}

func setMergeUpdate(t *testing.T, ctx context.Context, repo *repo_model.Repository, allow bool) {
	u, err := repo.GetUnit(ctx, unit.TypePullRequests)
	require.NoError(t, err)
	u.PullRequestsConfig().AllowMergeUpdate = allow
	require.NoError(t, repo_model.UpdateRepoUnitConfig(ctx, u))
	repo.Units = nil
}

func TestModeForAndBox(t *testing.T) {
	pr := fixturePR(t)
	ctx := t.Context()
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: pr.HeadRepo.OwnerID})
	reader := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 8})
	setMergeUpdate(t, ctx, pr.BaseRepo, true)

	assert.Equal(t, ModeDirect, modeOf(t, owner, pr))
	assert.Equal(t, ModeNone, modeOf(t, reader, pr))
	assert.Equal(t, ModeNone, modeOf(t, nil, pr))

	pr.Flow = issues_model.PullRequestFlowAGit
	assert.Equal(t, ModeNone, modeOf(t, owner, pr), "AGit")
	pr.Flow = issues_model.PullRequestFlowGithub
	pr.Issue.IsClosed = true
	assert.Equal(t, ModeNone, modeOf(t, owner, pr), "closed")
	pr.Issue.IsClosed = false
	base := pr.BaseRepo // the same pointer as HeadRepo in this fixture: set the flag on a copy
	archived := *base
	archived.IsArchived = true
	pr.BaseRepo = &archived
	assert.Equal(t, ModeNone, modeOf(t, owner, pr), "target archived")
	pr.BaseRepo = base

	// the box: only for an open conflicting request, a draft included
	issue := pr.Issue
	issue.PullRequest = pr
	issue.Repo = pr.BaseRepo
	box := func(doer *user_model.User, mayMerge bool) *BoxView {
		return Box(ctx, map[string]any{}, nil, doer, issue, mayMerge, false)
	}
	pr.Status = issues_model.PullRequestStatusMergeable
	assert.Nil(t, box(owner, true))
	pr.Status = issues_model.PullRequestStatusConflict
	issue.Title = "WIP: draft"
	require.NotNil(t, box(owner, true))
	assert.True(t, box(owner, true).ShowMerge)
	assert.NotEmpty(t, box(owner, true).ResolveLink)
	assert.False(t, box(reader, false).ShowMerge)
	assert.Empty(t, box(reader, false).ResolveLink)
	assert.Nil(t, Box(ctx, nil, nil, owner, issue, true, true), "broken")
	issue.IsClosed = true
	assert.Nil(t, box(owner, true))
	issue.IsClosed, pr.HasMerged = false, true
	assert.Nil(t, box(owner, true))
	pr.HasMerged = false

	// a rule on the source branch
	rule := &git_model.ProtectedBranch{RepoID: pr.HeadRepoID, RuleName: pr.HeadBranch, CanPush: false, CreatedUnix: timeutil.TimeStampNow()}
	require.NoError(t, db.Insert(ctx, rule))
	assert.Equal(t, ModeNewBranch, modeOf(t, owner, pr))
	setMergeUpdate(t, ctx, pr.BaseRepo, false)
	assert.Equal(t, ModeNone, modeOf(t, owner, pr), "updates by merge off, rule refuses")
	setMergeUpdate(t, ctx, pr.BaseRepo, true)
	rule.CanPush = true
	_, err := db.GetEngine(ctx).ID(rule.ID).Cols("can_push").Update(rule)
	require.NoError(t, err)
	assert.Equal(t, ModeDirect, modeOf(t, owner, pr))
	_, err = db.DeleteByID[git_model.ProtectedBranch](ctx, rule.ID)
	require.NoError(t, err)
	setMergeUpdate(t, ctx, pr.BaseRepo, false)
	assert.Equal(t, ModeNone, modeOf(t, owner, pr), "updates by merge off")
	setMergeUpdate(t, ctx, pr.BaseRepo, true)

	// the poster's push right, lent by a maintainer edit, does not pass the source branch's rule
	poster := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: pr.Issue.PosterID})
	require.NotEqual(t, owner.ID, poster.ID)
	lent := &git_model.ProtectedBranch{
		RepoID: pr.HeadRepoID, RuleName: pr.HeadBranch, CanPush: true, EnableWhitelist: true,
		WhitelistUserIDs: []int64{poster.ID}, CreatedUnix: timeutil.TimeStampNow(),
	}
	require.NoError(t, db.Insert(ctx, lent))
	pr.AllowMaintainerEdit = true
	allowed, err := pull_service.CheckUserAllowedToUpdate(ctx, pr, owner)
	require.NoError(t, err)
	require.True(t, allowed.MergeAllowed, "guard: the update rule alone would let the doer commit")
	assert.Equal(t, ModeNewBranch, modeOf(t, owner, pr), "allowlist with the poster only")
	pr.AllowMaintainerEdit = false
	_, err = db.DeleteByID[git_model.ProtectedBranch](ctx, lent.ID)
	require.NoError(t, err)

	// a base repository the doer cannot read, whose pull requests allow updates by merge
	require.NoError(t, db.Insert(ctx, &repo_model.RepoUnit{
		RepoID: 6, Type: unit.TypePullRequests, Config: &repo_model.PullRequestsConfig{AllowMergeUpdate: true},
	}))
	pr.BaseRepo = unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 6}) // private, of another user
	_, err = pr.BaseRepo.GetUnit(ctx, unit.TypePullRequests)
	require.NoError(t, err)
	assert.Equal(t, ModeNone, modeOf(t, owner, pr), "no code read on the target")
	pr.BaseRepo = base

	// single sign-on of the source repository's owner
	const org3 = 3
	head, headID := pr.HeadRepo, pr.HeadRepoID
	pr.HeadRepo, pr.HeadRepoID = unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3}), 3 // org3/repo3
	require.Equal(t, ModeDirect, modeOf(t, owner, pr), "control: nothing enforced")
	require.NoError(t, ssoenforce_model.InsertEnforcement(ctx, org3, 1))
	ssoenforce_model.ResetCache()
	assert.Equal(t, ModeNone, modeOf(t, owner, pr), "SSO enforced, no SSO session")
	require.NoError(t, ssoenforce_model.DeleteEnforcement(ctx, org3))
	ssoenforce_model.ResetCache()
	pr.HeadRepo, pr.HeadRepoID = head, headID

	require.NoError(t, db.Insert(ctx, &repodeletion_model.RepoDeletion{RepoID: pr.HeadRepoID}))
	assert.Equal(t, ModeNone, modeOf(t, owner, pr), "source pending deletion")
}

func TestCLISteps(t *testing.T) {
	pr := &issues_model.PullRequest{Index: 4, BaseRepoID: 1, HeadRepoID: 1, BaseBranch: "main", HeadBranch: "feat-x"}
	assert.Equal(t, Steps{
		Before: "git fetch origin\ngit checkout feat-x\ngit merge origin/main",
		After:  "git add shared.txt\ngit add \"a b\"\ngit commit\ngit push origin feat-x",
	}, cliSteps(t.Context(), pr, []string{"shared.txt", "a b"}))

	pr.HeadRepoID, pr.HeadRepo = 2, &repo_model.Repository{ID: 2, OwnerName: "fo", Name: "r"}
	fork := cliSteps(t.Context(), pr, nil)
	url := pr.HeadRepo.HTMLURL(t.Context())
	assert.Equal(t, "git fetch origin\ngit fetch -u "+url+" feat-x:fo-feat-x\ngit checkout fo-feat-x\ngit merge origin/main", fork.Before)
	assert.Equal(t, "git add -A\ngit commit\ngit push "+url+" fo-feat-x:feat-x", fork.After)

	pr.Flow, pr.HeadRepoID, pr.HeadRepo = issues_model.PullRequestFlowAGit, 1, nil
	assert.Equal(t, Steps{
		Before: "git fetch origin\ngit fetch -u origin refs/pull/4/head:feat-x\ngit checkout feat-x\ngit merge origin/main",
		After:  "git add -A\ngit commit\ngit push origin HEAD:refs/for/main/feat-x",
	}, cliSteps(t.Context(), pr, nil))
}

// TestResolveFork resolves a request from a fork: the fork gets the LFS records of the target's files.
func TestResolveFork(t *testing.T) {
	unittest.PrepareTestEnv(t)
	defer test.MockVariableValue(&setting.LFS.StartServer, true)()
	ctx := t.Context()
	lfsStore, err := storage.NewLocalStorage(ctx, &setting.Storage{Path: t.TempDir()}) // the test config has LFS off
	require.NoError(t, err)
	defer test.MockVariableValue(&storage.LFS, lfsStore)()
	pr := unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{ID: 2})
	require.NoError(t, pr.LoadIssue(ctx))
	require.NoError(t, pr.Issue.LoadRepo(ctx))
	pr.BaseRepo = unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 10})
	pr.HeadRepo = unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 11})
	pr.BaseRepoID, pr.HeadRepoID, pr.HeadBranch, pr.BaseBranch = 10, 11, "t-head", "t-base"
	setMergeUpdate(t, ctx, pr.BaseRepo, true)
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: pr.HeadRepo.OwnerID})

	content := "large file of the target\n"
	pointer, err := lfs.GeneratePointer(strings.NewReader(content))
	require.NoError(t, err)
	require.NoError(t, lfs.NewContentStore().Put(pointer, strings.NewReader(content)))
	_, err = git_model.NewLFSMetaObject(ctx, pr.BaseRepoID, pointer)
	require.NoError(t, err)

	basePath := gitrepo.RepoLocalPath(pr.BaseRepo.CodeStorageRepo())
	headPath := gitrepo.RepoLocalPath(pr.HeadRepo.CodeStorageRepo())
	require.NoError(t, os.RemoveAll(filepath.Join(headPath, "hooks"))) // the hooks of the test copy call a server
	inBase, inHead := committer(t, basePath), committer(t, headPath)
	root := map[string]string{"f": "1\n"}
	baseRoot, headRoot := inBase(root), inHead(root)
	require.Equal(t, baseRoot, headRoot)
	point := func(path, branch, id string) {
		_, _, err := gitcmd.NewCommand("update-ref").AddDynamicArguments("refs/heads/"+branch, id).WithDir(path).RunStdString(ctx)
		require.NoError(t, err)
	}
	point(basePath, pr.BaseBranch, inBase(map[string]string{"f": "t\n", "big": pointer.StringContent()}, baseRoot))
	point(headPath, pr.HeadBranch, inHead(map[string]string{"f": "o\n"}, headRoot))

	_, err = git_model.GetLFSMetaObjectByOid(ctx, pr.HeadRepoID, pointer.Oid)
	require.ErrorIs(t, err, git_model.ErrLFSObjectNotExist)
	view, err := Load(ctx, map[string]any{}, nil, doer, pr)
	require.NoError(t, err)
	require.False(t, view.Complex)
	_, err = Resolve(ctx, map[string]any{}, nil, doer, pr, Submission{
		HeadCommitID: view.HeadCommitID, BaseCommitID: view.BaseCommitID,
		Paths: []string{"f"}, Contents: []string{base64.StdEncoding.EncodeToString([]byte("r\n"))},
	})
	require.NoError(t, err)
	_, err = git_model.GetLFSMetaObjectByOid(ctx, pr.HeadRepoID, pointer.Oid)
	require.NoError(t, err)
}

func TestLoad(t *testing.T) {
	unittest.PrepareTestEnv(t)
	pr := unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{ID: 2})
	ctx := t.Context()
	require.NoError(t, pr.LoadIssue(ctx))
	require.NoError(t, pr.LoadBaseRepo(ctx))
	require.NoError(t, pr.LoadHeadRepo(ctx))
	setMergeUpdate(t, ctx, pr.BaseRepo, true)
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: pr.HeadRepo.OwnerID})
	path := gitrepo.RepoLocalPath(pr.BaseRepo.CodeStorageRepo())
	commit := committer(t, path)
	pr.HeadBranch, pr.BaseBranch = "t-head", "t-base"
	point := func(head, base string) {
		for branch, id := range map[string]string{pr.HeadBranch: head, pr.BaseBranch: base} {
			_, _, err := gitcmd.NewCommand("update-ref").AddDynamicArguments("refs/heads/"+branch, id).WithDir(path).RunStdString(ctx)
			require.NoError(t, err)
		}
	}
	load := func() (*View, error) { return Load(ctx, map[string]any{}, nil, doer, pr) }

	point(commit(map[string]string{"f": "1\n"}), commit(map[string]string{"f": "2\n"}))
	_, err := load()
	require.ErrorIs(t, err, ErrNotConflicted, "unrelated histories")

	root := commit(map[string]string{"f": "1\n"})
	point(commit(map[string]string{"f": "1\n", "g": "g\n"}, root), root)
	_, err = load()
	require.ErrorIs(t, err, ErrNotConflicted, "no conflict")

	root = commit(map[string]string{"k": "k\n"})
	point(commit(map[string]string{"k": "k\n", "f": "o\n"}, root), commit(map[string]string{"k": "k\n", "f": "t\n"}, root))
	view, err := load()
	require.NoError(t, err)
	require.False(t, view.Complex)
	for _, stale := range []Submission{{HeadCommitID: view.BaseCommitID, BaseCommitID: view.BaseCommitID}, {HeadCommitID: view.HeadCommitID, BaseCommitID: view.HeadCommitID}} {
		_, err = Resolve(ctx, map[string]any{}, nil, doer, pr, stale)
		assert.ErrorIs(t, err, ErrStale)
	}

	// branches merged into each other: two merge bases
	f := func(a, z string) map[string]string { return map[string]string{"f": a + "\n1\n2\n3\n4\n5\n" + z + "\n"} }
	b0 := commit(f("a", "z"))
	h1, m1 := commit(f("A", "z"), b0), commit(f("a", "Z"), b0)
	hm, mm := commit(f("A", "Z"), h1, m1), commit(f("A", "Z"), m1, h1)
	head := commit(f("A2", "Z2"), hm)
	other := f("A", "Z")
	other["o"] = "o\n"
	base := commit(other, mm)
	point(head, base)
	bases, _, err := gitcmd.NewCommand("merge-base", "--all").AddDynamicArguments(base, head).WithDir(path).RunStdString(ctx)
	require.NoError(t, err)
	require.Len(t, strings.Fields(bases), 2)
	view, err = load()
	require.NoError(t, err)
	assert.True(t, view.Complex)
	assert.Empty(t, view.Files)
	_, err = Resolve(ctx, map[string]any{}, nil, doer, pr, Submission{})
	assert.ErrorIs(t, err, ErrComplex)
}
