// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package search

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	organization_model "gitea.dev/models/organization"
	packages_model "gitea.dev/models/packages"
	repo_model "gitea.dev/models/repo"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	slithub_repoindex_model "gitea.dev/models/slithub/repoindex"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"
	code_indexer "gitea.dev/modules/indexer/code"
	issue_indexer "gitea.dev/modules/indexer/issues"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/timeutil"
	slithub_issuequery "gitea.dev/services/slithub/issuequery"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m, &unittest.TestOptions{SetUp: func() error {
		setting.LoadQueueSettings()
		setting.Indexer.IssueType = "db"
		issue_indexer.InitIssueIndexer(true)
		return nil
	}})
}

func loadUser(t *testing.T, id int64) *user_model.User {
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id})
}

func run(t *testing.T, doer *user_model.User, scope, typ, text string) *Response {
	s, err := ParseScope(t.Context(), doer, scope)
	require.NoError(t, err)
	res, err := Run(t.Context(), &Request{Doer: doer, Scope: s, Type: typ, Text: text})
	require.NoError(t, err)
	return res
}

func titles(res *Response) (out []string) {
	for _, i := range res.Items {
		out = append(out, i.Title)
	}
	return out
}

// TestRepositorySort (BR-SEARCH-01-020): sort: tokens and the sort parameter order the repository results.
func TestRepositorySort(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	set := func(id int64, stars int, created int64) {
		_, err := db.GetEngine(ctx).ID(id).Cols("description", "num_stars", "created_unix").NoAutoTime().
			Update(&repo_model.Repository{Description: "zzsort", NumStars: stars, CreatedUnix: timeutil.TimeStamp(created)})
		require.NoError(t, err)
	}
	set(1, 5, 2000)
	set(2, 9, 1000)
	doer := loadUser(t, 2)
	list := func(typ, text, sort string) *Response {
		s, err := ParseScope(ctx, doer, "")
		require.NoError(t, err)
		res, err := Run(ctx, &Request{Doer: doer, Scope: s, Type: typ, Text: text, Sort: sort})
		require.NoError(t, err)
		return res
	}
	order := func(text, sort string) []string { return titles(list(TypeRepositories, text, sort)) }
	most, fewest := []string{"user2/repo2", "user2/repo1"}, []string{"user2/repo1", "user2/repo2"}
	assert.Equal(t, most, order("zzsort sort:stars", ""))
	assert.Equal(t, fewest, order("zzsort sort:stars-asc", ""))
	assert.EqualValues(t, 2, list(TypeRepositories, "zzsort sort:stars", "").Counts[TypeRepositories])
	assert.EqualValues(t, 2, list(TypeIssues, "zzsort sort:stars", "").Counts[TypeRepositories], "another tab is active")
	assert.Equal(t, most, order("zzsort", "oldest"), "repository 2 is the older one")
	assert.Equal(t, fewest, order("zzsort sort:stars-asc", "oldest"), "the text wins")
	assert.Equal(t, most, order("zzsort sort:comments", "oldest"), "no repository ordering: the parameter")
	def := order("zzsort", "")
	assert.Equal(t, def, order("zzsort", "bogus"))
	assert.Equal(t, def, order("zzsort", "size"))
}

// TestIssueSortParameter (BR-SEARCH-01-020): the sort parameter orders the issue results.
func TestIssueSortParameter(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	for id, created := range map[int64]int64{1: 1000, 2: 2000} { // both of repository 1
		_, err := db.GetEngine(ctx).ID(id).Cols("name", "created_unix").NoAutoTime().
			Update(&issues_model.Issue{Title: fmt.Sprintf("zzorder %d", id), CreatedUnix: timeutil.TimeStamp(created)})
		require.NoError(t, err)
	}
	issue_indexer.InitIssueIndexer(true)
	doer := loadUser(t, 2)
	list := func(typ, sort string) *Response {
		s, err := ParseScope(ctx, doer, "repo:1")
		require.NoError(t, err)
		res, err := Run(ctx, &Request{Doer: doer, Scope: s, Type: typ, Text: "zzorder", Sort: sort})
		require.NoError(t, err)
		return res
	}
	// issue 2 is a pull request in the fixtures, so both list types are read
	both := func(sort string) []string {
		return append(titles(list(TypeIssues, sort)), titles(list(TypePulls, sort))...)
	}
	_, err := db.GetEngine(ctx).ID(2).Cols("is_pull").NoAutoTime().Update(&issues_model.Issue{IsPull: false})
	require.NoError(t, err)
	assert.Equal(t, []string{"zzorder 1", "zzorder 2"}, both("oldest"))
	assert.Equal(t, []string{"zzorder 2", "zzorder 1"}, both("latest"))
	assert.Equal(t, both(""), both("moststars"))
	for _, typ := range []string{TypeCode, TypeCommits, TypeComments} {
		assert.Empty(t, list(typ, "oldest").Sorts, typ)
	}
}

func TestParseScope(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	owner, other := loadUser(t, 2), loadUser(t, 5)
	for _, raw := range []string{"", "repo:1", "repo:2", "group:3"} {
		_, err := ParseScope(ctx, owner, raw)
		require.NoError(t, err, raw)
	}
	for _, raw := range []string{"repo:2", "repo:999999", "group:2", "group:999999", "repo:x", "bogus", "repo:-1"} {
		_, err := ParseScope(ctx, other, raw)
		assert.ErrorIs(t, err, ErrScopeNotFound, raw)
	}
	require.NoError(t, slithub_repodeletion_model.Insert(ctx, &slithub_repodeletion_model.RepoDeletion{RepoID: 1, DeletedUnix: 1, DueUnix: 2}))
	_, err := ParseScope(ctx, owner, "repo:1")
	assert.ErrorIs(t, err, ErrScopeNotFound, "pending deletion")
	assert.NotContains(t, titles(run(t, owner, "", TypeRepositories, "repo1")), "user2/repo1")
	require.NoError(t, slithub_repodeletion_model.Delete(ctx, 1))
	_, err = ParseScope(ctx, owner, "repo:1")
	require.NoError(t, err)
	assert.Contains(t, titles(run(t, owner, "", TypeRepositories, "repo1")), "user2/repo1")
}

func TestTypes(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	doer := loadUser(t, 2)
	assert.Equal(t, []string{TypeRepositories, TypeIssues, TypePulls, TypeCommits, TypeUsers, TypeTopics}, Types(&Scope{Kind: Instance}, doer))
	group := Types(&Scope{Kind: Group}, doer)
	assert.NotContains(t, group, TypeCode)
	assert.NotContains(t, group, TypeMilestones)
	s, err := ParseScope(t.Context(), doer, "repo:1")
	require.NoError(t, err)
	repo := Types(s, doer)
	assert.Equal(t, TypeCode, repo[0])
	assert.Equal(t, TypeCode, Pick(repo, TypeRepositories))
	assert.Equal(t, TypeIssues, Pick(repo, TypeIssues))

	defer test.MockVariableValue(&setting.Indexer.RepoIndexerEnabled, true)()
	defer test.MockVariableValue(&setting.Service.Explore.DisableCodePage, false)()
	defer test.MockVariableValue(&setting.Packages.Enabled, true)()
	scopes := []*Scope{{Kind: Instance}, {Kind: Group}, s}
	for _, scope := range scopes {
		assert.Contains(t, Types(scope, doer), TypeCode, "control, scope %d", scope.Kind)
		assert.NotContains(t, Types(scope, nil), TypeCode, "signed out, scope %d", scope.Kind)
	}
	assert.Contains(t, Types(&Scope{Kind: Group}, doer), TypePackages)
	setting.Packages.Enabled = false
	assert.NotContains(t, Types(&Scope{Kind: Group}, doer), TypePackages)
	defer test.MockVariableValue(&setting.Service.Explore.DisableUsersPage, true)()
	assert.NotContains(t, Types(&Scope{Kind: Instance}, doer), TypeUsers)
	setting.Service.Explore.DisableCodePage = true
	assert.NotContains(t, Types(&Scope{Kind: Instance}, doer), TypeCode)
	assert.Contains(t, Types(&Scope{Kind: Group}, doer), TypeCode)
	disabled := unit.DisabledRepoUnitsGet()
	unit.DisabledRepoUnitsSet([]unit.Type{unit.TypeIssues})
	defer unit.DisabledRepoUnitsSet(disabled)
	for _, scope := range scopes {
		assert.NotContains(t, Types(scope, doer), TypeIssues, "disabled unit, scope %d", scope.Kind)
	}
}

// TestPrivateStaysPrivate (SEC-10): no type lists a repository the doer cannot read.
func TestPrivateStaysPrivate(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	assert.Contains(t, titles(run(t, loadUser(t, 2), "", TypeRepositories, "repo2")), "user2/repo2")
	assert.NotContains(t, titles(run(t, loadUser(t, 5), "", TypeRepositories, "repo2")), "user2/repo2")
	assert.NotContains(t, titles(run(t, nil, "", TypeRepositories, "repo2")), "user2/repo2")
}

// TestEmptyReadableSet (SA-34): a group with nothing readable lists nothing and calls no search backend.
func TestEmptyReadableSet(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	calls := 0
	defer test.MockVariableValue(&searchIssues, func(context.Context, slithub_issuequery.Query, *user_model.User, *issues_model.IssuesOptions, slithub_issuequery.OverviewParams) ([]int64, int64, int64, error) {
		calls++
		return nil, 0, 0, nil
	})()
	defer test.MockVariableValue(&setting.Indexer.RepoIndexerEnabled, true)()
	defer test.MockVariableValue(&searchCode, func(context.Context, *code_indexer.SearchOptions) (int64, []*code_indexer.Result, []*code_indexer.SearchResultLanguages, error) {
		calls++
		return 0, nil, nil, nil
	})()
	s := &Scope{Kind: Group, Org: loadUser(t, 3), OwnerIDs: []int64{999999}}
	for _, doer := range []*user_model.User{loadUser(t, 1), loadUser(t, 5)} {
		for _, typ := range Types(s, doer) {
			res, err := Run(t.Context(), &Request{Doer: doer, Scope: s, Type: typ, Text: "issue"})
			require.NoError(t, err)
			assert.Empty(t, res.Items, typ)
			assert.Zero(t, res.Counts[typ], typ)
		}
	}
	assert.Zero(t, calls)
}

// TestHiddenOwners (SA-38).
func TestHiddenOwners(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	doer := loadUser(t, 2)
	list := func(hide func(int64) bool, typ, text string) []string {
		res, err := Run(ctx, &Request{Doer: doer, Scope: &Scope{Kind: Instance}, Type: typ, Text: text, Hide: hide})
		require.NoError(t, err)
		return titles(res)
	}
	asked := map[int64]int{}
	hide := func(id int64) bool { asked[id]++; return id == 2 }
	assert.Contains(t, list(nil, TypeRepositories, "repo1"), "user2/repo1")
	assert.NotContains(t, list(hide, TypeRepositories, "repo1"), "user2/repo1")
	assert.Equal(t, 1, asked[2])
	assert.NotEmpty(t, list(nil, TypeIssues, "issue1 repo:user2/repo1"))
	assert.Empty(t, list(hide, TypeIssues, "issue1 repo:user2/repo1"))
	assert.Empty(t, list(hide, TypeCommits, "initial repo:user2/repo1"))
}

func TestMinLength(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	doer := loadUser(t, 2)
	notice := func(text string) string {
		if n := run(t, doer, "", TypeUsers, text).Notices; len(n) > 0 {
			return n[0].Key
		}
		return ""
	}
	assert.Equal(t, NoticeTooShort, notice(""))
	assert.Equal(t, NoticeTooShort, notice("é"))
	assert.Empty(t, notice("éé"))
	assert.Empty(t, notice(strings.Repeat("a", MaxQueryChars)))
	assert.Equal(t, NoticeTooLong, notice(strings.Repeat("a", MaxQueryChars+1)))
}

func TestTooBroad(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeySearchMaxRepositories, Value: int64(2)}})
	t.Cleanup(func() { registry.Replace(nil) })
	broad := func(scoped bool, text string, n int64) bool { _, b := TooBroad(scoped, text, n); return b }
	assert.False(t, broad(false, "x", 2))
	assert.True(t, broad(false, "x", 3))
	assert.False(t, broad(false, "", 3))
	assert.False(t, broad(true, "x", 3))
	assert.True(t, broad(true, "x", maxNarrowedRepos+1))
	assert.True(t, run(t, loadUser(t, 2), "", TypeIssues, "issue1").Refused)
	assert.False(t, run(t, loadUser(t, 2), "", TypeIssues, "issue1 user:user2").Refused)
	assert.False(t, run(t, loadUser(t, 2), "repo:1", TypeIssues, "issue1").Refused)

	doer := loadUser(t, 2)
	for keyword, want := range map[string]bool{"": false, "x": true, "x user:user2": false} {
		_, q := slithub_issuequery.Parse(keyword)
		_, got, err := TooBroadDashboard(t.Context(), doer, q, keyword, &issues_model.IssuesOptions{RepoIDs: []int64{1, 2, 3}})
		require.NoError(t, err)
		assert.Equal(t, want, got, keyword)
	}
}

func TestCommitFilter(t *testing.T) {
	record := []string{"abcdef0123456789abcdef0123456789abcdef01", "", "", "Ann", "a@x", "1", "Ann", "a@x", "1", "Fix The\x1e Bug\n"}
	for text, want := range map[string]bool{"fix bug": true, "bug missing": false, "abcdef0": true, "abcde": false, "the\x1e": true} {
		assert.Equal(t, want, ParseCommitQuery(text).match(record), text)
	}
	q := ParseCommitQuery("repo:a/b user:u org:o word")
	assert.Equal(t, ScopeTokens{Repos: []string{"a/b"}, Users: []string{"u"}, Orgs: []string{"o"}}, q.Tokens)
	assert.Equal(t, []string{"word"}, q.Words)
}

func TestCommitQueryNeverOnCommandLine(t *testing.T) {
	assert.Equal(t, []string{"--output=x", "-n1"}, ParseCommitQuery("--output=x -n1").Words)
	line := commitLog("main", false, 5, ParseCommitQuery("--output=x -n1")).LogString()
	assert.NotContains(t, line, "--output")
	assert.NotContains(t, line, "-n1")
	line = commitLog("main", false, 5, ParseCommitQuery("after:2001-01-01 before:2002-01-01")).LogString()
	assert.Contains(t, line, "--after=2001-01-01")
	assert.Contains(t, line, "--before=2002-01-01")
}

func TestCommitBounds(t *testing.T) {
	unittest.PrepareTestEnv(t)
	doer := loadUser(t, 2)
	defer test.MockVariableValue(&maxCommitRepos, 1)()
	res := run(t, doer, "", TypeCommits, "commit user:user2")
	require.NotEmpty(t, res.Notices)
	assert.Equal(t, NoticeCapped, res.Notices[0].Key)
	assert.True(t, run(t, doer, "", TypeCommits, "commit").Refused)

	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 16})
	q := ParseCommitQuery("")
	all, partial, err := scanCommits(t.Context(), repo.CodeStorageRepo(), repo.DefaultBranch, false, q, 100, 1000)
	require.NoError(t, err)
	require.Greater(t, len(all), 1)
	assert.False(t, partial)
	one, partial, err := scanCommits(t.Context(), repo.CodeStorageRepo(), repo.DefaultBranch, false, q, 100, 1)
	require.NoError(t, err)
	assert.True(t, partial)
	assert.Len(t, one, 1)
	first, _, err := scanCommits(t.Context(), repo.CodeStorageRepo(), repo.DefaultBranch, false, q, 1, 0)
	require.NoError(t, err)
	assert.Len(t, first, 1)
}

// TestCommitHugeMessage (A-50): a message of many MB is searched in its first 1 MiB only and kept short.
func TestCommitHugeMessage(t *testing.T) {
	unittest.PrepareTestEnv(t)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 16})
	// the odd prefix makes a 2-byte character straddle byte 1024
	huge := "zzhuge " + strings.Repeat("\u00e9", 3<<19) + " zztail"
	stream := ""
	for i, c := range []struct{ author, message string }{{"B", "zznext"}, {"a" + strings.Repeat("\u00e9", 1000), huge}} {
		stream += fmt.Sprintf("commit refs/heads/zzhuge\ncommitter %s <a@example.com> %d +0000\ndata %d\n%s\n", c.author, i+1, len(c.message), c.message)
	}
	require.NoError(t, gitcmd.NewCommand("fast-import", "--quiet").WithRepo(repo.CodeStorageRepo()).WithStdinBytes([]byte(stream)).Run(t.Context()))
	search := func(word string) []commit {
		found, _, err := scanCommits(t.Context(), repo.CodeStorageRepo(), "refs/heads/zzhuge", false, ParseCommitQuery(word), 100, 0)
		require.NoError(t, err)
		return found
	}
	all := search("")
	require.Len(t, all, 2)
	for _, kept := range []string{all[0].title, all[0].author} {
		assert.LessOrEqual(t, len(kept), 1024)
		assert.Greater(t, len(kept), 1000)
		assert.True(t, utf8.ValidString(kept))
	}
	assert.Len(t, all[1].id, len(all[0].id))
	assert.Equal(t, commit{id: all[1].id, title: "zznext", author: "B", when: 1}, all[1])
	assert.Len(t, search("zzhuge"), 1)
	assert.Empty(t, search("zztail"))
}

// TestThreads: drafts stay private (A-414 4) and two reviews on one line are two threads (A-414 5).
func TestThreads(t *testing.T) {
	unittest.PrepareTestEnv(t)
	ctx := t.Context()
	doer, author := loadUser(t, 2), loadUser(t, 4)
	add := func(kind issues_model.ReviewType, resolver int64) *issues_model.Review {
		review := &issues_model.Review{Type: kind, ReviewerID: author.ID, IssueID: 2}
		require.NoError(t, db.Insert(ctx, review))
		require.NoError(t, db.Insert(ctx, &issues_model.Comment{Type: issues_model.CommentTypeCode, IssueID: 2, PosterID: author.ID,
			ReviewID: review.ID, TreePath: "a.txt", Line: 1, Content: "zzword", ResolveDoerID: resolver}))
		return review
	}
	draft := add(issues_model.ReviewTypePending, 0)
	for _, typ := range []string{TypeComments, TypeDiscussions} {
		assert.Zero(t, run(t, doer, "repo:1", typ, "zzword").Counts[typ], typ)
		assert.EqualValues(t, 1, run(t, author, "repo:1", typ, "zzword").Counts[typ], typ)
	}
	draft.Type = issues_model.ReviewTypeComment
	_, err := db.GetEngine(ctx).ID(draft.ID).Cols("type").Update(draft)
	require.NoError(t, err)
	add(issues_model.ReviewTypeComment, doer.ID)
	res := run(t, doer, "repo:1", TypeDiscussions, "zzword")
	require.Len(t, res.Items, 2)
	assert.ElementsMatch(t, []string{"resolved", "unresolved"}, []string{res.Items[0].State, res.Items[1].State})

	// a reply that alone holds the word finds its thread once, by the root comment
	review := &issues_model.Review{Type: issues_model.ReviewTypeComment, ReviewerID: author.ID, IssueID: 2}
	require.NoError(t, db.Insert(ctx, review))
	comment := func(content string) *issues_model.Comment {
		c := &issues_model.Comment{Type: issues_model.CommentTypeCode, IssueID: 2, PosterID: author.ID, ReviewID: review.ID, TreePath: "b.txt", Line: 1, Content: content}
		require.NoError(t, db.Insert(ctx, c))
		return c
	}
	root := comment("the root")
	comment("zzreply")
	res = run(t, doer, "repo:1", TypeDiscussions, "zzreply")
	assert.EqualValues(t, 1, res.Counts[TypeDiscussions])
	require.Len(t, res.Items, 1)
	assert.Equal(t, []string{"the root"}, res.Items[0].Lines)
	assert.True(t, strings.HasSuffix(res.Items[0].URL, "#issuecomment-"+strconv.FormatInt(root.ID, 10)), res.Items[0].URL)
}

func TestGitTypesOnEmptyRepo(t *testing.T) {
	unittest.PrepareTestEnv(t)
	doer := loadUser(t, 2)
	s, err := ParseScope(t.Context(), doer, "repo:1")
	require.NoError(t, err)
	count := func(typ, text string) int64 {
		res, err := Run(t.Context(), &Request{Doer: doer, Scope: s, Type: typ, Text: text})
		require.NoError(t, err)
		return res.Counts[typ]
	}
	queries := map[string]string{TypeCode: "Description", TypeCommits: "Initial"}
	for typ, text := range queries {
		require.EqualValues(t, 1, count(typ, text), "control %s", typ)
	}
	// the fan-out reads the row again, so the flag is written too
	_, err = db.GetEngine(t.Context()).ID(1).Cols("is_empty").NoAutoTime().Update(&repo_model.Repository{IsEmpty: true})
	require.NoError(t, err)
	s.Repo.IsEmpty, s.Repo.DefaultWikiBranch = true, ""
	for typ, text := range queries {
		assert.Zero(t, count(typ, text), typ)
	}
	assert.Zero(t, count(TypeWikis, "Home"))
}

func TestRepoQuery(t *testing.T) {
	q, active := parseRepoQuery(`one two in:name,bogus in:topics language:Go topic:CLI license:MIT`)
	assert.True(t, active)
	assert.Equal(t, repoQuery{phrase: "one two", fields: []string{"name", "topics"}, languages: []string{"go"}, topics: []string{"cli"}, license: []string{"mit"}}, q)
	q, _ = parseRepoQuery("x in:readme,readme in:readme")
	assert.Equal(t, []string{"readme"}, q.fields)
	q, active = parseRepoQuery("a%b")
	assert.False(t, active)
	assert.Equal(t, []string{"name", "description", "topics"}, q.fields)
}

func TestCommitQualifiers(t *testing.T) {
	const id, parent, tree = "1111111aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "2222222bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "3333333ccccccccccccccccccccccccccccccccc"
	// authored 2001-02-03, committed 2020-01-01
	record := []string{id, parent, tree, "Ann Author", "Ann@X.example", "981201600", "Carl", "c@y.example", "1577836800", "msg"}
	for text, want := range map[string]bool{
		"author:ann": true, "author:x.ex": true, "author:carl": false, "committer:carl": true,
		"author-name:author": true, "author-name:x.example": false, "committer-name:car": true,
		"author-email:ann@x.example": true, "author-email:ann": false, "committer-email:c@y.example": true,
		"author-date:2001-02-03": true, "author-date:2001-02-04": false, "author-date:nope": false,
		"committer-date:<2002-01-01": false, "committer-date:>=2002-01-01": true,
		"merge:false": true, "merge:true": false, "merge:maybe": false,
		"hash:1111111": true, "hash:111111": false, "parent:2222222": true, "parent:3333333": false, "tree:3333333": true,
		"author:ann merge:true": false, "hash:2222222 hash:1111111": true, `author:"ann"`: false,
	} {
		q := ParseCommitQuery(text)
		assert.Equal(t, want, q.match(record), text)
		assert.True(t, HasCommitQualifier(text), text)
	}
	long := strings.Repeat("a", 64)
	assert.True(t, ParseCommitQuery("hash:"+long).match(append([]string{long}, record[1:]...)), "a SHA-256 ID")
	for _, text := range []string{"word", "after:2001-01-01", "repo:a/b x", "is:open"} {
		assert.False(t, HasCommitQualifier(text), text)
	}
}

// TestReadmeSearch (SA-17, SA-39, A-414 6): README words need the code unit and a visible owner.
func TestReadmeSearch(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, slithub_repoindex_model.Upsert(ctx, 1, "c1", "a_b zzreadme"))
	require.NoError(t, slithub_repoindex_model.Upsert(ctx, 2, "c2", "aXb zzreadme"))
	find := func(doer *user_model.User, text string, opts ReadmeOptions) (names []string) {
		cond, _, err := RepoQuery(ctx, doer, text, opts)
		require.NoError(t, err)
		var repos []*repo_model.Repository
		require.NoError(t, db.GetEngine(ctx).Where(cond).Find(&repos))
		for _, r := range repos {
			names = append(names, r.Name)
		}
		return names
	}
	owner := loadUser(t, 2)
	assert.ElementsMatch(t, []string{"repo1", "repo2"}, find(owner, "zzreadme in:readme", ReadmeOptions{}))
	assert.ElementsMatch(t, []string{"repo1"}, find(loadUser(t, 5), "zzreadme in:readme", ReadmeOptions{}), "private stays private")
	assert.Equal(t, []string{"repo1"}, find(owner, "a_b in:readme", ReadmeOptions{}), "the underscore is literal")
	assert.Empty(t, find(owner, "zzreadme", ReadmeOptions{}), "readme is no default field")
	assert.Empty(t, find(owner, "zzreadme in:readme", ReadmeOptions{Off: true}))
	assert.Empty(t, find(owner, "zzreadme in:readme", ReadmeOptions{Hide: func(int64) bool { return true }}))
	require.NoError(t, slithub_repoindex_model.DeleteRepoRows(ctx, 1))
	assert.Equal(t, []string{"repo2"}, find(owner, "zzreadme in:readme", ReadmeOptions{}))
}

// TestEveryTypeUsesRepoCond (SA-37): a repository pending deletion leaves every list and count that held it.
func TestEveryTypeUsesRepoCond(t *testing.T) {
	unittest.PrepareTestEnv(t)
	doer := loadUser(t, 2)
	queries := map[string]string{TypeRepositories: "repo1", TypeIssues: "issue1 repo:user2/repo1", TypePulls: "issue2 repo:user2/repo1", TypeCommits: "initial repo:user2/repo1"}
	before := map[string]int{}
	for typ, text := range queries {
		before[typ] = len(run(t, doer, "", typ, text).Items)
		require.Positive(t, before[typ], typ)
	}
	require.NoError(t, slithub_repodeletion_model.Insert(t.Context(), &slithub_repodeletion_model.RepoDeletion{RepoID: 1, DeletedUnix: 1, DueUnix: 2}))
	for typ, text := range queries {
		res := run(t, doer, "", typ, text)
		if typ == TypeRepositories {
			assert.NotContains(t, titles(res), "user2/repo1")
			continue
		}
		assert.Empty(t, res.Items, typ)
		assert.Zero(t, res.Counts[typ], typ)
	}
}

// TestAdminAndAuditorScopes (A-414 3, 11): the repository scope follows the repository permission, a group scope the
// auditor's read; neither widens the instance scope, and package pages refuse auditors.
func TestAdminAndAuditorScopes(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	admin, auditor, plain, member := loadUser(t, 1), loadUser(t, 8), loadUser(t, 4), loadUser(t, 5)
	require.NoError(t, slithub_userclass_model.SetAuditorRow(ctx, auditor.ID, true))
	for _, doer := range []*user_model.User{admin, auditor} {
		assert.NotEmpty(t, run(t, doer, "repo:2", TypeIssues, "issue").Items, doer.Name)
	}
	assert.Empty(t, run(t, admin, "", TypeIssues, "issue repo:user2/repo2").Items, "no administrator exception at instance scope")
	_, err := ParseScope(ctx, auditor, "group:23")
	require.NoError(t, err)
	_, err = ParseScope(ctx, plain, "group:23")
	require.ErrorIs(t, err, ErrScopeNotFound)
	require.True(t, organization_model.HasOrgOrUserVisible(ctx, loadUser(t, 23), member))

	p := &packages_model.Package{OwnerID: 23, Type: packages_model.TypeGeneric, Name: "zzpkg", LowerName: "zzpkg"}
	require.NoError(t, db.Insert(ctx, p))
	require.NoError(t, db.Insert(ctx, &packages_model.PackageVersion{PackageID: p.ID, CreatorID: member.ID, Version: "1", LowerVersion: "1"}))
	assert.Equal(t, []string{"zzpkg"}, titles(run(t, member, "group:23", TypePackages, "zzpkg")), "control")
	assert.Empty(t, run(t, auditor, "group:23", TypePackages, "zzpkg").Items)
}

// TestRepositoryWithoutIssueUnit (A-414 3, 10).
func TestRepositoryWithoutIssueUnit(t *testing.T) {
	unittest.PrepareTestEnv(t)
	ctx := t.Context()
	doer := loadUser(t, 2)
	require.NoError(t, db.Insert(ctx, &issues_model.Comment{Type: issues_model.CommentTypeComment, IssueID: 1, PosterID: doer.ID, Content: "zzunit"}))
	require.NotEmpty(t, run(t, doer, "", TypeIssues, "issue1 repo:user2/repo1").Items, "control")
	require.NotEmpty(t, run(t, doer, "repo:1", TypeComments, "zzunit").Items, "control")
	_, err := db.GetEngine(ctx).Where("repo_id = ? AND type = ?", 1, unit.TypeIssues).Delete(new(repo_model.RepoUnit))
	require.NoError(t, err)
	res := run(t, doer, "", TypeIssues, "issue1 repo:user2/repo1")
	assert.Empty(t, res.Items)
	assert.Zero(t, res.Counts[TypeIssues])
	assert.NotEmpty(t, run(t, doer, "", TypeCommits, "initial repo:user2/repo1").Items)
	scope, err := ParseScope(ctx, doer, "repo:1")
	require.NoError(t, err)
	assert.NotContains(t, Types(scope, doer), TypeIssues)
	assert.Empty(t, run(t, doer, "repo:1", TypeComments, "zzunit").Items)
}

// TestHiddenSubgroup (SA-38): a hidden subgroup leaves the owners the packages type reads.
func TestHiddenSubgroup(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	s := &Scope{Kind: Group, Org: loadUser(t, 3), OwnerIDs: []int64{3, 23}}
	require.NoError(t, s.DropHidden(t.Context(), loadUser(t, 2), func(id int64) bool { return id == 23 }))
	assert.Equal(t, []int64{3}, s.OwnerIDs)
}

// TestOneRepoAtRepositoryScope (A-414 26): "assignee:*" works as on the repository's issue list.
func TestOneRepoAtRepositoryScope(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	doer := loadUser(t, 2)
	assert.Contains(t, titles(run(t, doer, "repo:1", TypeIssues, "assignee:*")), "issue1")
	assert.Empty(t, run(t, doer, "", TypeIssues, "assignee:*").Items, "a list of many repositories")
}

// TestLanguageOfTheActiveTypeOnly (003-C15): a tab link drops the language, so its count does too.
func TestLanguageOfTheActiveTypeOnly(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	doer := loadUser(t, 2)
	s := &Scope{Kind: Instance}
	res, err := Run(t.Context(), &Request{Doer: doer, Scope: s, Type: TypeUsers, Text: "repo1", Language: "zz-none"})
	require.NoError(t, err)
	assert.Positive(t, res.Counts[TypeRepositories])
}

// TestItemLines (SA-10, SEC-05): one file shows a bounded number of lines.
func TestItemLines(t *testing.T) {
	unittest.PrepareTestEnv(t)
	doer := loadUser(t, 2)
	lines := func() int {
		res := run(t, doer, "repo:1", TypeCode, "repo1")
		require.Len(t, res.Items, 1)
		return len(res.Items[0].Lines)
	}
	require.Equal(t, 2, lines())
	defer test.MockVariableValue(&maxItemLines, 1)()
	assert.Equal(t, 1, lines())
}

// TestDiscussionThreadBound: the count and the pages stop at the named bound, newest thread first.
func TestDiscussionThreadBound(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	doer := loadUser(t, 2)
	for i := range 2 {
		require.NoError(t, db.Insert(t.Context(), &issues_model.Comment{Type: issues_model.CommentTypeCode, IssueID: 2, PosterID: doer.ID,
			TreePath: "a.txt", Line: int64(i + 1), Content: "zzbound", Invalidated: i == 1}))
	}
	res := run(t, doer, "repo:1", TypeDiscussions, "zzbound")
	require.EqualValues(t, 2, res.Counts[TypeDiscussions])
	require.Len(t, res.Items, 2)
	assert.Equal(t, []string{"a.txt:2", "a.txt:1"}, titles(res))
	defer test.MockVariableValue(&maxThreads, 1)()
	assert.EqualValues(t, 1, run(t, doer, "repo:1", TypeDiscussions, "zzbound").Counts[TypeDiscussions])
}

// TestWikiSkipsNonPages (SA-10).
func TestWikiSkipsNonPages(t *testing.T) {
	unittest.PrepareTestEnv(t)
	doer := loadUser(t, 2)
	scope, err := ParseScope(t.Context(), doer, "repo:1")
	require.NoError(t, err)
	const word = "zzwikiword"
	stream := "commit refs/heads/w18wiki\ncommitter A <a@example.com> 1 +0000\ndata 1\nm\n"
	for _, path := range []string{"Home.md", "docs/nested.md", "notes.rst", "uploads/Home/up.txt", ".slithub/redirects.json", "_Sidebar.md"} {
		stream += "M 100644 inline " + path + "\ndata " + strconv.Itoa(len(word)+1) + "\n" + word + "\n"
	}
	require.NoError(t, gitcmd.NewCommand("fast-import", "--quiet").WithRepo(scope.Repo.WikiStorageRepo()).WithStdinBytes([]byte(stream+"\n")).Run(t.Context()))
	scope.Repo.DefaultWikiBranch = "w18wiki"
	res, err := Run(t.Context(), &Request{Doer: doer, Scope: scope, Type: TypeWikis, Text: word})
	require.NoError(t, err)
	require.Len(t, res.Items, 3)
	for _, item := range res.Items {
		assert.Contains(t, item.URL, "/user2/repo1/wiki/", item.Title)
		assert.NotContains(t, item.URL, "Sidebar")
		assert.NotContains(t, item.URL, "uploads")
	}
}

// TestItemLinesOfTheIndexer (SEC-05): a file found by the indexer is cut at the same bound.
func TestItemLinesOfTheIndexer(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	defer test.MockVariableValue(&setting.Indexer.RepoIndexerEnabled, true)()
	defer test.MockVariableValue(&maxItemLines, 1)()
	defer test.MockVariableValue(&searchCode, func(context.Context, *code_indexer.SearchOptions) (int64, []*code_indexer.Result, []*code_indexer.SearchResultLanguages, error) {
		return 1, []*code_indexer.Result{{RepoID: 1, Filename: "a.txt", CommitID: "c", Lines: []*code_indexer.ResultLine{{FormattedContent: "x"}, {FormattedContent: "y"}}}}, nil, nil
	})()
	res := run(t, loadUser(t, 2), "repo:1", TypeCode, "xy")
	require.Len(t, res.Items, 1)
	assert.Equal(t, []string{"x"}, res.Items[0].Lines)
}

// TestIssuesAllStates (SA-32): a closed issue is listed and counted.
func TestIssuesAllStates(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	require.True(t, unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 5}).IsClosed)
	res := run(t, loadUser(t, 2), "repo:1", TypeIssues, "issue5")
	assert.Equal(t, []string{"issue5"}, titles(res))
	assert.EqualValues(t, 1, res.Counts[TypeIssues])
}

// TestOrders (SA-33): topics by repository count, then name; commits by committer date, newest first.
func TestOrders(t *testing.T) {
	unittest.PrepareTestEnv(t)
	ctx := t.Context()
	doer := loadUser(t, 2)
	require.NoError(t, db.Insert(ctx, &repo_model.RepoTopic{RepoID: 1, TopicID: 6}))
	assert.Equal(t, []string{"topicname2", "topicname1"}, titles(run(t, doer, "", TypeTopics, "topicname")))

	res := run(t, doer, "repo:16", TypeCommits, "")
	if len(res.Items) == 0 { // an empty text is too short at instance scope only
		res = run(t, doer, "repo:16", TypeCommits, "commit")
	}
	require.Greater(t, len(res.Items), 1)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 16})
	gitRepo, err := git.OpenRepository(ctx, repo.CodeStorageRepo())
	require.NoError(t, err)
	defer gitRepo.Close()
	var when []int64
	for _, item := range res.Items {
		c, err := gitRepo.GetCommit(ctx, item.URL[strings.LastIndex(item.URL, "/")+1:])
		require.NoError(t, err)
		when = append(when, c.Committer.When.Unix())
	}
	assert.IsNonIncreasing(t, when)
}

// TestRepositoryLanguage (A-414 17): the sidebar filter is the exact primary language, spaces included.
func TestRepositoryLanguage(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, db.Insert(ctx, &repo_model.LanguageStat{RepoID: 1, IsPrimary: true, Language: "Jupyter Notebook"}))
	require.NoError(t, db.Insert(ctx, &repo_model.LanguageStat{RepoID: 2, IsPrimary: true, Language: "Go"}))
	res, err := Run(ctx, &Request{Doer: loadUser(t, 2), Scope: &Scope{Kind: Instance}, Type: TypeRepositories, Text: "repo", Language: "Jupyter Notebook"})
	require.NoError(t, err)
	assert.Equal(t, []string{"user2/repo1"}, titles(res))
}
