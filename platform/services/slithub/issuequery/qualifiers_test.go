// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package issuequery

import (
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/organization"
	pull_model "gitea.dev/models/pull"
	repo_model "gitea.dev/models/repo"
	slithub_apps "gitea.dev/models/slithub/apps"
	mergequeue_model "gitea.dev/models/slithub/mergequeue"
	slithub_repodeletion "gitea.dev/models/slithub/repodeletion"
	slithub_repovisibility "gitea.dev/models/slithub/repovisibility"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	issue_indexer "gitea.dev/modules/indexer/issues"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/builder"
)

func TestParseQualifiers(t *testing.T) {
	rest, q := Parse(`word Is:Open type:mr in:title,body author:App/Bot created:>2026-03-04T12:00:01Z foo:bar is:what in:nose author:"x y" sort: sort:created-asc`)
	assert.Equal(t, `word foo:bar is:what in:nose author:"x y" sort:`, rest)
	assert.Equal(t, []token{{"is", "open"}, {"type", "mr"}, {"in", "title,body"}, {"author", "app/bot"}, {"created", ">2026-03-04T12:00:01Z"}, {"sort", "created-asc"}}, q.tokens)
	assert.True(t, q.Active())

	_, q = Parse("sort:created words")
	assert.False(t, q.Active())

	rest, q = Parse("sort:a sort:b sort:c sort:d sort:e sort:f sort:g sort:h sort:i sort:j sort:k is:open")
	assert.Equal(t, "sort:k is:open", rest)
	assert.Len(t, q.tokens, maxQualifiers)
}

func TestStrip(t *testing.T) {
	kw := "fix is:open is:closed state:open is:merged closed:>2000-01-01 merged:abc created:2026-01-01 Author:Bob is:locked sort:created"
	assert.Equal(t, "fix created:2026-01-01 Author:Bob is:locked sort:created", Strip(kw, StripState))
	assert.Equal(t, "fix is:open is:closed state:open is:merged closed:>2000-01-01 merged:abc created:2026-01-01 Author:Bob is:locked", Strip(kw, StripSort))
}

func TestImpliedState(t *testing.T) {
	for text, want := range map[string]optional.Option[bool]{
		"words is:locked": optional.None[bool](), "is:closed": optional.Some(true), "closed:abc": optional.Some(true),
		"merged:2026-01-01": optional.Some(true), "is:closed is:open": optional.Some(false), "state:open": optional.Some(false),
	} {
		_, q := Parse(text)
		assert.Equal(t, want, q.ImpliedState(), text)
	}
}

func TestResolveSort(t *testing.T) {
	defer test.MockVariableValue(&setting.Indexer.IssueType, "bleve")()
	for _, c := range []struct{ text, form, def, words, want string }{
		{"", "", "", "", ""},
		{"", "", "recentupdate", "", "recentupdate"},
		{"", "", "", "w", "relevance"},
		{"", "oldest", "", "w", "oldest"},
		{"sort:created", "oldest", "", "", "latest"},
		{"sort:created-asc", "", "", "w", "oldest"},
		{"sort:updated-asc", "", "", "", "leastupdate"},
		{"sort:updated-desc", "", "", "", "recentupdate"},
		{"sort:comments", "", "", "", "mostcomment"},
		{"sort:comments-asc", "", "", "", "leastcomment"},
		{"sort:created sort:comments-desc", "", "", "", "mostcomment"}, // last token wins
		{"sort:relevance-desc", "", "", "w", "relevance"},
		{"sort:relevance-asc", "", "", "w", "relevance-asc"},
		{"sort:relevance", "oldest", "", "", "oldest"},
		{"sort:stars", "oldest", "", "w", "oldest"}, // another object type: the parameter
		{"sort:bogus", "", "recentupdate", "", "recentupdate"},
		{"", "relevance", "recentupdate", "", "recentupdate"},
		{"", "", "", "12", ""}, // a number is answered by the database, without a score
	} {
		_, q := Parse(c.text)
		assert.Equal(t, c.want, ResolveSort(q, c.form, c.def, c.words), "%+v", c)
	}
	setting.Indexer.IssueType = "db"
	_, q := Parse("sort:relevance")
	assert.Equal(t, "recentupdate", ResolveSort(q, "", "recentupdate", "w"))
}

func TestRepoSort(t *testing.T) {
	for value, want := range map[string]string{
		"created": "newest", "created-asc": "oldest", "updated-desc": "recentupdate", "updated-asc": "leastupdate",
		"stars": "moststars", "stars-asc": "feweststars", "forks-desc": "mostforks", "forks-asc": "fewestforks",
		"comments-desc": "", "bogus": "",
	} {
		rest, key, ok := RepoSort("a sort:" + value + " b")
		assert.True(t, ok, value)
		assert.Equal(t, "a b", rest)
		assert.Equal(t, want, key, value)
	}
	rest, _, ok := RepoSort("a  b")
	assert.False(t, ok)
	assert.Equal(t, "a  b", rest)
}

func TestViewKind(t *testing.T) {
	none := optional.None[bool]()
	assert.Equal(t, Mixed, ViewKind(none, true, true))
	assert.Equal(t, Issues, ViewKind(none, true, false))
	assert.Equal(t, Pulls, ViewKind(none, false, true))
	assert.Equal(t, Pulls, ViewKind(optional.Some(true), true, true))
	assert.Equal(t, Issues, ViewKind(optional.Some(false), true, true))
}

func TestDates(t *testing.T) {
	day := func(s string) int64 {
		d, err := time.Parse(time.DateOnly, s)
		require.NoError(t, err)
		return d.Unix()
	}
	d, next := day("2026-03-04"), day("2026-03-05")
	check := func(value string, from, to int64) {
		f, o, ok := parseDate(value)
		require.True(t, ok, value)
		if from != 0 {
			assert.Equal(t, from, f, value)
		}
		if to != 0 {
			assert.Equal(t, to, o, value)
		}
	}
	check("2026-03-04", d, next)
	check(">2026-03-04", next, 0)
	check(">=2026-03-04", d, 0)
	check("<2026-03-04", 0, d)
	check("<=2026-03-04", 0, next)
	check("2026-03-01..2026-03-04", day("2026-03-01"), next)
	check("2026-03-04..*", d, 0)
	check("*..2026-03-04", 0, next)
	check("<2026-03-04T12:00:01Z", 0, 1772625601)
	check(">=2026-03-04T12:00:01Z", 1772625601, 0)
	check(">=2026-03-04T07:00:01-05:00", 1772625601, 0)
	for _, bad := range []string{"abc", "2026-13-45", ">2026-13-45", "2026-01-01..x", "*..*", ">=", "2026-03-04T12:00:00"} {
		_, _, ok := parseDate(bad)
		assert.False(t, ok, bad)
	}
}

func TestMentions(t *testing.T) {
	for text, want := range map[string]bool{
		"ping @O/Squad": true, "cc @o/squad.": true, "(@o/squad)": true, "@o/squadx": false, "@o/squad-2": false,
		"@o/squad.dev": false, "@o/squadx and @o/squad": true,
	} {
		assert.Equal(t, want, mentions(text, "@o/squad"), text)
	}
}

// view is repository 1 with both kinds.
func view(kind Kind, base ...func(*issues_model.IssuesOptions)) View {
	opts := &issues_model.IssuesOptions{RepoIDs: []int64{1}}
	for _, f := range base {
		f(opts)
	}
	return View{Kind: kind, RepoID: 1, OneRepo: true, Base: opts}
}

// matched lists the issues of the view that the qualifiers keep.
func matched(t *testing.T, doer *user_model.User, v View, text string) []int64 {
	t.Helper()
	_, q := Parse(text)
	cond, err := q.Cond(t.Context(), doer, v)
	require.NoError(t, err)
	ids, _, err := issues_model.IssueIDs(t.Context(), v.Base.Copy(func(o *issues_model.IssuesOptions) { o.SlithubCond = cond }))
	require.NoError(t, err)
	slices.Sort(ids)
	return ids
}

func all(t *testing.T, v View) []int64 {
	t.Helper()
	ids, _, err := issues_model.IssueIDs(t.Context(), v.Base.Copy())
	require.NoError(t, err)
	slices.Sort(ids)
	return ids
}

func TestCond(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	user1 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	// the fixtures hold no close and merge times
	const since = 946684800 // 2000-01-01
	_, err := db.GetEngine(ctx).Where("has_merged = ?", true).Cols("merged_unix").NoAutoTime().Update(&issues_model.PullRequest{MergedUnix: since + 1})
	require.NoError(t, err)
	_, err = db.GetEngine(ctx).Where("is_closed = ?", true).Cols("closed_unix").NoAutoTime().Update(&issues_model.Issue{ClosedUnix: since + 1})
	require.NoError(t, err)
	mixed := view(Mixed)
	every := all(t, mixed)
	require.NotEmpty(t, every)
	beans := map[int64]*issues_model.Issue{}
	for _, id := range every {
		beans[id] = unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: id})
	}
	where := func(keep func(*issues_model.Issue) bool) []int64 {
		var out []int64
		for _, id := range every {
			if keep(beans[id]) {
				out = append(out, id)
			}
		}
		return out
	}
	poster := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: beans[1].PosterID})
	merged := func(i *issues_model.Issue) bool {
		return i.IsPull && unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{IssueID: i.ID}).HasMerged
	}
	reviewed := func(i *issues_model.Issue) bool {
		n, err := db.GetEngine(ctx).Where(builder.Eq{"issue_id": i.ID, "reviewer_id": 1}).
			In("type", issues_model.ReviewTypeApprove, issues_model.ReviewTypeReject, issues_model.ReviewTypeComment).Count(new(issues_model.Review))
		require.NoError(t, err)
		return i.IsPull && n > 0
	}

	cases := map[string]func(*issues_model.Issue) bool{
		"is:open":                 func(i *issues_model.Issue) bool { return !i.IsClosed },
		"state:closed":            func(i *issues_model.Issue) bool { return i.IsClosed },
		"is:issue":                func(i *issues_model.Issue) bool { return !i.IsPull },
		"type:pr":                 func(i *issues_model.Issue) bool { return i.IsPull },
		"is:locked":               func(i *issues_model.Issue) bool { return i.IsLocked },
		"author:" + poster.Name:   func(i *issues_model.Issue) bool { return i.PosterID == poster.ID },
		"is:open is:closed":       func(*issues_model.Issue) bool { return false },
		"author:nosuchuser":       func(*issues_model.Issue) bool { return false },
		"mentions:@me type:pr":    nil,
		"review:none draft:false": nil,
		"created:>1999-01-01":     func(*issues_model.Issue) bool { return true },
		"created:abc":             func(*issues_model.Issue) bool { return false },
		"repo:user2/repo1":        func(*issues_model.Issue) bool { return true },
		"user:user2":              func(*issues_model.Issue) bool { return true },
		"org:user2":               func(*issues_model.Issue) bool { return false },
		"archived:false":          func(*issues_model.Issue) bool { return true },
		"is:archived":             func(*issues_model.Issue) bool { return false },
		"in:title":                func(*issues_model.Issue) bool { return true }, // in: without words
		"team:org3/nosuch":        func(*issues_model.Issue) bool { return false },
		"reviewed-by:nosuchuser":  func(*issues_model.Issue) bool { return false },
		"reviewed-by:user1":       reviewed,
		"is:merged":               merged,
		"updated:>=2000-01-01":    func(i *issues_model.Issue) bool { return i.UpdatedUnix >= since },
		"closed:>=2000-01-01":     func(i *issues_model.Issue) bool { return i.IsClosed && i.ClosedUnix >= since },
		"merged:>=2000-01-01": func(i *issues_model.Issue) bool {
			return merged(i) && unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{IssueID: i.ID}).MergedUnix >= since
		},
	}
	for text, keep := range cases {
		got := matched(t, user1, mixed, text)
		if keep == nil {
			for _, id := range got {
				assert.True(t, beans[id].IsPull, "%s keeps change requests only", text)
			}
			continue
		}
		if slices.Contains([]string{"reviewed-by:user1", "is:merged", "updated:>=2000-01-01", "closed:>=2000-01-01", "merged:>=2000-01-01"}, text) {
			require.NotEmpty(t, where(keep), text)
		}
		assert.Equal(t, where(keep), got, text)
	}
	assert.Equal(t, where(func(i *issues_model.Issue) bool { return !i.IsPull }), matched(t, user1, view(Issues), "created:>1999-01-01"))
	assert.Empty(t, matched(t, user1, view(Issues), "draft:false"))

	// is:queued is a scheduled, not yet merged, automatic merge or a live entry of a merge queue
	assert.Empty(t, matched(t, user1, mixed, "is:queued"))
	open := unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{IssueID: 3})
	require.NoError(t, db.Insert(ctx, &pull_model.AutoMerge{PullID: open.ID, DoerID: 1, MergeStyle: repo_model.MergeStyleMerge}))
	assert.Equal(t, []int64{3}, matched(t, user1, mixed, "is:queued"))
	_, err = db.GetEngine(ctx).Exec("DELETE FROM pull_auto_merge")
	require.NoError(t, err)
	entry := &mergequeue_model.Entry{RepoID: open.BaseRepoID, BaseBranch: open.BaseBranch, PullID: open.ID, DoerID: 1, State: mergequeue_model.StateRemoved}
	require.NoError(t, db.Insert(ctx, entry))
	assert.Empty(t, matched(t, user1, mixed, "is:queued"), "an entry that left the queue")
	entry.State = mergequeue_model.StateQueued
	_, err = db.GetEngine(ctx).ID(entry.ID).Cols("state").Update(entry)
	require.NoError(t, err)
	assert.Equal(t, []int64{3}, matched(t, user1, mixed, "is:queued"))

	// SR-17: the wildcard needs a view of one repository, whatever the readable set holds
	assigned := matched(t, user1, mixed, "assignee:*")
	assert.NotEmpty(t, assigned)
	wide := mixed
	wide.OneRepo = false
	assert.Empty(t, matched(t, user1, wide, "assignee:*"))

	// two apps of one name are a union
	for i, owner := range []int64{2, 3} {
		require.NoError(t, db.Insert(ctx, &slithub_apps.App{OwnerID: owner, Name: "Twin", LowerName: "twin", BotID: []int64{poster.ID, 999}[i]}))
	}
	assert.Equal(t, where(cases["author:"+poster.Name]), matched(t, user1, mixed, "author:app/twin"))

	// dashboard: several CR03b review requests intersect, and the doer's login equals @me
	dash := view(Pulls)
	dash.RepoID = 0
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	_, err = db.GetEngine(ctx).In("issue_id", []int64{2, 3}).Delete(new(issues_model.Review))
	require.NoError(t, err)
	require.NoError(t, db.Insert(ctx, &issues_model.Review{Type: issues_model.ReviewTypeRequest, ReviewerID: 2, IssueID: 2}))
	require.NoError(t, db.Insert(ctx, &issues_model.Review{Type: issues_model.ReviewTypeRequest, ReviewerID: 5, IssueID: 2}))
	require.NoError(t, db.Insert(ctx, &issues_model.Review{Type: issues_model.ReviewTypeRequest, ReviewerID: 5, IssueID: 3}))
	assert.Equal(t, []int64{2}, matched(t, user2, dash, "review-requested:@me review-requested:user5"))
	assert.Equal(t, matched(t, user2, dash, "review-requested:@me"), matched(t, user2, dash, "review-requested:user2"))
}

func TestDraftMatchesWIP(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	for _, title := range []string{"WIP: a", "wip:a", "[WIP] a", "[wip]a", "a WIP: b", "WIPE: a", "a"} {
		_, err := db.GetEngine(ctx).ID(2).Cols("name").Update(&issues_model.Issue{Title: title})
		require.NoError(t, err)
		assert.Equal(t, issues_model.HasWorkInProgressPrefix(title), slices.Contains(matched(t, nil, view(Pulls), "draft:true"), 2), title)
		assert.Equal(t, !issues_model.HasWorkInProgressPrefix(title), slices.Contains(matched(t, nil, view(Pulls), "draft:false"), 2), title)
	}
}

func TestVisibilityCond(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	for _, private := range []bool{false, true} {
		for _, internal := range []bool{false, true} {
			for _, owner := range []structs.VisibleType{structs.VisibleTypePublic, structs.VisibleTypeLimited, structs.VisibleTypePrivate} {
				_, err := db.GetEngine(ctx).ID(1).Cols("is_private").NoAutoTime().Update(&repo_model.Repository{IsPrivate: private})
				require.NoError(t, err)
				_, err = db.GetEngine(ctx).ID(2).Cols("visibility").NoAutoTime().Update(&user_model.User{Visibility: owner})
				require.NoError(t, err)
				require.NoError(t, slithub_repovisibility.SetInternal(ctx, 1, internal))
				want := slithub_repovisibility.Effective(private, internal, owner)
				for _, level := range []slithub_repovisibility.Level{slithub_repovisibility.Public, slithub_repovisibility.Internal, slithub_repovisibility.Private} {
					assert.Equal(t, level == want, len(matched(t, nil, view(Mixed), "is:"+string(level))) > 0, "private=%v internal=%v owner=%v is:%s", private, internal, owner, level)
				}
			}
		}
	}
}

func TestReviewDecision(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	pr := unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{IssueID: 2})
	issue := unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 2})
	require.Equal(t, int64(1), pr.BaseRepoID)
	_, err := db.GetEngine(ctx).Where("repo_id = 1").Delete(new(git_model.ProtectedBranch))
	require.NoError(t, err)
	reviews := func(rows ...*issues_model.Review) {
		_, err := db.GetEngine(ctx).Where("issue_id = 2").Delete(new(issues_model.Review))
		require.NoError(t, err)
		for _, r := range rows {
			r.IssueID = 2
			require.NoError(t, db.Insert(ctx, r))
		}
	}
	approve := func(user int64) *issues_model.Review {
		return &issues_model.Review{Type: issues_model.ReviewTypeApprove, ReviewerID: user, Official: true}
	}
	has := func(text string) bool { return slices.Contains(matched(t, nil, view(Pulls), text), 2) }
	check := func(name string, approved, required bool) {
		t.Helper()
		assert.Equal(t, approved, has("review:approved"), name)
		assert.Equal(t, required, has("review:required"), name)
		rule, err := git_model.GetFirstMatchProtectedBranchRule(ctx, 1, pr.BaseBranch)
		require.NoError(t, err)
		if rule != nil && rule.RequiredApprovals > 0 {
			rejected := has("review:changes_requested")
			assert.Equal(t, issues_model.HasEnoughApprovals(ctx, rule, pr) && !rejected, approved, name+": the merge gate")
		}
	}

	reviews()
	check("no rule, no review", false, false)
	reviews(approve(4))
	check("no rule, one approval", true, false)

	rule := &git_model.ProtectedBranch{RepoID: 1, RuleName: "*", RequiredApprovals: 2, IgnoreStaleApprovals: true}
	require.NoError(t, db.Insert(ctx, rule))
	check("one of two", false, true)
	stale := approve(5)
	stale.Stale = true
	reviews(approve(4), stale)
	check("a stale approval is left out", false, true)
	dismissed := approve(5)
	dismissed.Dismissed = true
	reviews(approve(4), dismissed)
	check("a dismissed approval is left out", false, true)
	reviews(approve(4), approve(5))
	check("two of two", true, false)
	reviews(approve(4), approve(5), &issues_model.Review{Type: issues_model.ReviewTypeReject, ReviewerID: 2, Official: true})
	check("rejected", false, false)

	// the exact rule wins over the wildcard, whichever was made first
	require.NoError(t, db.Insert(ctx, &git_model.ProtectedBranch{RepoID: 1, RuleName: pr.BaseBranch, RequiredApprovals: 1}))
	reviews(approve(4))
	check("exact rule after the wildcard", true, false)
	_, err = db.GetEngine(ctx).ID(rule.ID).Delete(new(git_model.ProtectedBranch))
	require.NoError(t, err)
	require.NoError(t, db.Insert(ctx, &git_model.ProtectedBranch{RepoID: 1, RuleName: "*", RequiredApprovals: 2}))
	check("exact rule before the wildcard", true, false)

	// the poster's approval counts only while the repository lets authors approve (the default does not)
	reviews(approve(issue.PosterID))
	check("approval by the poster", false, true)
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeRepo, ScopeID: 1, Key: registry.KeyApprovalsPreventAuthor, Value: false}})
	t.Cleanup(func() { registry.Replace(nil) })
	check("approval by the poster where authors may approve", true, false)
}

func TestReviewDecisionCap(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	defer test.MockVariableValue(&maxCandidates, 1)()
	ids, err := candidates(t.Context(), "test", view(Pulls), builder.Expr("1=1"))
	require.NoError(t, err)
	assert.Len(t, ids, 1)
}

func TestWidenArchived(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	_, err := db.GetEngine(ctx).ID(1).Cols("is_archived").NoAutoTime().Update(&repo_model.Repository{IsArchived: true})
	require.NoError(t, err)
	repoOpts := repo_model.SearchRepoOptions{Actor: user2, OwnerID: 2, Private: true, Archived: optional.Some(false)}
	run := func(text string) *issues_model.IssuesOptions {
		_, q := Parse(text)
		opts := &issues_model.IssuesOptions{RepoIDs: []int64{2}, IsArchived: optional.Some(false)}
		require.NoError(t, WidenArchived(ctx, q, repoOpts, opts))
		return opts
	}
	assert.Equal(t, []int64{2}, run("is:closed").RepoIDs)
	opts := run("is:archived")
	assert.False(t, opts.IsArchived.Has())
	assert.Contains(t, opts.RepoIDs, int64(1))
	without := repoOpts
	without.Archived = optional.None[bool]()
	ids, _, err := repo_model.SearchRepositoryIDs(ctx, without)
	require.NoError(t, err)
	assert.ElementsMatch(t, ids, opts.RepoIDs)
}

func TestRelevancePage(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	opts := &issues_model.IssuesOptions{RepoIDs: []int64{1}, IssueIDs: []int64{3, 4, 1, 2}, SortType: sortRelevance}
	opts.Paginator = &db.ListOptions{Page: 1, PageSize: 2}
	ids, err := PageIDs(t.Context(), opts)
	require.NoError(t, err)
	assert.Equal(t, []int64{3, 1}, ids) // issue 4 is in another repository
	opts.Paginator.Page = 2
	ids, err = PageIDs(t.Context(), opts)
	require.NoError(t, err)
	assert.Equal(t, []int64{2}, ids)
}

func TestOverview(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	options := func() *issues_model.IssuesOptions {
		return &issues_model.IssuesOptions{
			RepoIDs: []int64{1}, AllPublic: false, IsPull: optional.Some(false), IsClosed: optional.Some(false), Doer: user2,
			Paginator: &db.ListOptions{Page: 1, PageSize: 50},
		}
	}
	run := func(text string, hidden func(int64) bool, edit ...func(*issues_model.IssuesOptions)) ([]int64, int64, int64) {
		words, q := Parse(text)
		ids, open, closed, err := Overview(ctx, q, user2, options().Copy(edit...), OverviewParams{Words: words, Hidden: hidden})
		require.NoError(t, err)
		return ids, open, closed
	}
	ids, open, closed := run("is:issue", nil)
	assert.NotEmpty(t, ids)
	assert.Equal(t, int64(len(ids)), open)
	ids2, open2, closed2 := run("is:closed", nil)
	assert.Empty(t, ids2) // the router sets the state; here it stays open
	assert.Zero(t, open2)
	assert.Equal(t, closed, closed2)

	// an owner hidden from the request leaves rows and counts, also when repo: names the repository
	for _, text := range []string{"is:issue", "repo:user2/repo1"} {
		ids, open, closed := run(text, func(owner int64) bool { return owner == 2 })
		assert.Empty(t, ids, text)
		assert.Zero(t, open+closed, text)
		ids, _, _ = run(text, func(owner int64) bool { return owner == 3 })
		assert.NotEmpty(t, ids, text)
	}

	// a repository waiting for deletion is left out, with every public repository too, and returns on restore
	public := func(o *issues_model.IssuesOptions) { o.AllPublic = true }
	_, before, _ := run("repo:user2/repo1", nil, public)
	require.NotZero(t, before)
	require.NoError(t, db.Insert(ctx, &slithub_repodeletion.RepoDeletion{RepoID: 1, DeletedUnix: 1, DueUnix: 2}))
	ids, open, closed = run("repo:user2/repo1", nil, public)
	assert.Empty(t, ids)
	assert.Zero(t, open+closed)
	ids, _, _ = run("is:issue", nil, public)
	assert.NotEmpty(t, ids) // control: other repositories stay
	_, err := db.GetEngine(ctx).Where("repo_id = 1").Delete(new(slithub_repodeletion.RepoDeletion))
	require.NoError(t, err)
	_, after, _ := run("repo:user2/repo1", nil, public)
	assert.Equal(t, before, after)
}

// The dashboard adds no access predicate: an item of another owner's public repository that the doer only commented
// stays under a qualifier, as without one.
func TestOverviewPublicCommented(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	user8 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 8})
	require.NoError(t, db.Insert(ctx, &issues_model.Comment{Type: issues_model.CommentTypeComment, PosterID: 8, IssueID: 1, Content: "seen"}))
	_, q := Parse("is:open")
	ids, open, _, err := Overview(ctx, q, user8, &issues_model.IssuesOptions{
		RepoIDs: []int64{0}, AllPublic: true, ReviewedID: 8, Doer: user8,
		IsPull: optional.Some(false), IsClosed: optional.Some(false),
		Paginator: &db.ListOptions{Page: 1, PageSize: 50},
	}, OverviewParams{})
	require.NoError(t, err)
	assert.Equal(t, []int64{1}, ids)
	assert.Equal(t, int64(1), open)
}

func TestInBounds(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	cond := func(text string) string {
		_, q := Parse(text)
		c, err := q.Cond(t.Context(), nil, view(Mixed))
		require.NoError(t, err)
		s, err := builder.ToBoundSQL(c)
		require.NoError(t, err)
		return s
	}
	assert.Equal(t, cond("alpha in:body,title"), cond("alpha ALPHA alpha in:title,body,title in:body"))
	words := make([]string, maxInWords+1)
	for i := range words {
		words[i] = "w" + strconv.Itoa(i)
	}
	nothing, err := builder.ToBoundSQL(never())
	require.NoError(t, err)
	assert.Equal(t, nothing, cond(strings.Join(words, " ")+" in:comments"))
	assert.Contains(t, cond(strings.Join(words[1:], " ")+" in:comments"), "comment")
}

// The comments of a review that is not submitted are its author's alone.
func TestPendingReviewComment(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	review := &issues_model.Review{Type: issues_model.ReviewTypePending, ReviewerID: 8, IssueID: 2}
	require.NoError(t, db.Insert(ctx, review))
	require.NoError(t, db.Insert(ctx, &issues_model.Comment{Type: issues_model.CommentTypeCode, PosterID: 8, IssueID: 2, ReviewID: review.ID, Content: "draftword @org3/owners"}))
	queries := []string{"commenter:user8", "involves:user8", "team:org3/owners", "draftword in:comments"}
	for _, text := range queries {
		assert.Empty(t, matched(t, admin, view(Pulls), text), text)
	}
	_, err := db.GetEngine(ctx).ID(review.ID).Cols("type").Update(&issues_model.Review{Type: issues_model.ReviewTypeComment})
	require.NoError(t, err)
	for _, text := range queries {
		assert.Equal(t, []int64{2}, matched(t, admin, view(Pulls), text), text)
	}
	// a comment outside any review has no review row
	require.NoError(t, db.Insert(ctx, &issues_model.Comment{Type: issues_model.CommentTypeComment, PosterID: 8, IssueID: 1, Content: "plain"}))
	assert.Equal(t, []int64{1}, matched(t, admin, view(Issues), "commenter:user8"))
}

// A team or user the doer cannot see gives the same empty list as an unknown name.
func TestConcealedNames(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	user := func(id int64) *user_model.User { return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id}) }
	admin, owner, outsider := user(1), user(2), user(8)
	_, err := db.GetEngine(ctx).ID(1).Cols("content").NoAutoTime().Update(&issues_model.Issue{Content: "ping @org3/owners"})
	require.NoError(t, err)
	team := func(doer *user_model.User) []int64 { return matched(t, doer, view(Issues), "team:org3/owners") }
	private := func(id int64) {
		_, err := db.GetEngine(ctx).ID(id).Cols("visibility").NoAutoTime().Update(&user_model.User{Visibility: structs.VisibleTypePrivate})
		require.NoError(t, err)
	}
	// a public team of a public organisation is named to every signed-in user
	visibility := func(v structs.VisibleType) {
		_, err := db.GetEngine(ctx).ID(1).Cols("visibility").Update(&organization.Team{Visibility: v})
		require.NoError(t, err)
	}
	visibility(structs.VisibleTypePublic)
	assert.Equal(t, []int64{1}, team(outsider))
	assert.Empty(t, team(nil))
	visibility(structs.VisibleTypePrivate)
	for _, step := range []string{"private team", "private organisation"} {
		if step == "private organisation" {
			private(3)
		}
		assert.Empty(t, team(outsider), step)
		assert.Empty(t, team(nil), step)
		assert.Equal(t, []int64{1}, team(owner), step)
		assert.Equal(t, []int64{1}, team(admin), step)
	}

	// BR-ORG-02-012: an owner of the parent group and a member of an all-repositories administrator team see every team
	grouptree.Replace([]grouptree.Node{{OrgID: 3, ParentID: 17, Segment: "org3", Depth: 2}}, map[int64]string{17: "org17"}, nil)
	defer grouptree.Replace(nil, nil, nil)
	_, err = db.GetEngine(ctx).ID(12).Cols("includes_all_repositories").Update(&organization.Team{IncludesAllRepositories: true})
	require.NoError(t, err)
	_, err = db.GetEngine(ctx).ID(3).Cols("visibility").NoAutoTime().Update(&user_model.User{Visibility: structs.VisibleTypePublic})
	require.NoError(t, err)
	parentOwner, allAdmin := user(18), user(28)
	restricted := user(18)
	restricted.IsRestricted = true
	for _, v := range []structs.VisibleType{structs.VisibleTypePrivate, structs.VisibleTypeLimited} {
		visibility(v)
		assert.Equal(t, []int64{1}, team(parentOwner), v)
		assert.Empty(t, team(restricted), v)
		assert.Empty(t, team(outsider), v)
	}
	visibility(structs.VisibleTypePrivate)
	assert.Equal(t, []int64{1}, team(allAdmin))

	require.NoError(t, db.Insert(ctx, &issues_model.IssueUser{UID: 10, IssueID: 1, IsMentioned: true}))
	mentioned := func(doer *user_model.User) []int64 { return matched(t, doer, view(Issues), "mentions:user10") }
	assert.Equal(t, []int64{1}, mentioned(outsider))
	private(10)
	assert.Empty(t, mentioned(outsider))
	assert.Empty(t, mentioned(nil))
	assert.Equal(t, []int64{1}, mentioned(user(10)))
	assert.Equal(t, []int64{1}, mentioned(admin))
}

// The bound of the comments read for a team mention cuts the oldest.
func TestTeamMentionCommentCap(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	for _, content := range []string{"ping @org3/owners", "ping @org3/ownersx"} {
		require.NoError(t, db.Insert(ctx, &issues_model.Comment{Type: issues_model.CommentTypeComment, PosterID: 1, IssueID: 1, Content: content}))
	}
	assert.Equal(t, []int64{1}, matched(t, admin, view(Issues), "team:org3/owners"))
	defer test.MockVariableValue(&maxCandidates, 1)()
	assert.Empty(t, matched(t, admin, view(Issues), "team:org3/owners"))
}

func TestOverviewWords(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	defer test.MockVariableValue(&setting.Indexer.IssueType, "db")()
	issue_indexer.InitIssueIndexer(true)
	ctx := t.Context()
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	run := func(text, mode string, page, size int) ([]int64, int64, int64) {
		words, q := Parse(text)
		ids, open, closed, err := Overview(ctx, q, user2, &issues_model.IssuesOptions{
			RepoIDs: []int64{1, 2, 3}, IsPull: optional.Some(false), IsClosed: optional.Some(false), SortType: "oldest", Doer: user2,
			Paginator: &db.ListOptions{Page: page, PageSize: size},
		}, OverviewParams{Words: words, SearchMode: mode})
		require.NoError(t, err)
		return ids, open, closed
	}
	every, open, closed := run("for is:open", "words", 1, 50)
	require.GreaterOrEqual(t, len(every), 2)
	assert.Equal(t, int64(len(every)), open)
	assert.Zero(t, closed)
	second, _, _ := run("for is:open", "words", 2, 1)
	assert.Equal(t, every[1:2], second)

	ids, open, closed := run("nosuchwordanywhere is:open", "words", 1, 50)
	assert.Empty(t, ids)
	assert.Zero(t, open+closed)

	// both tab counts follow the qualifier
	_, open, closed = run("for is:closed", "words", 1, 50)
	assert.Zero(t, open)
	assert.NotZero(t, closed)

	// the search mode reaches the indexer
	_, open, _ = run("content first is:issue", "words", 1, 50)
	assert.NotZero(t, open)
	_, open, _ = run("content first is:issue", "exact", 1, 50)
	assert.Zero(t, open)
}
