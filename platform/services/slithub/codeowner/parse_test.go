// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package codeowner

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	issues_model "gitea.dev/models/issues"
	org_model "gitea.dev/models/organization"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/cache"
	"gitea.dev/modules/git"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// counters replaces the owner lookups by counting wrappers, restored in t.Cleanup.
func counters(t *testing.T, userDelay func(call int)) (users, orgs *int) {
	users, orgs = new(int), new(int)
	oldUser, oldOrg := getUserByName, getOrgByName
	getUserByName = func(ctx context.Context, name string) (*user_model.User, error) {
		*users++
		if userDelay != nil {
			userDelay(*users)
		}
		return oldUser(ctx, name)
	}
	getOrgByName = func(ctx context.Context, name string) (*org_model.Organization, error) {
		*orgs++
		return oldOrg(ctx, name)
	}
	t.Cleanup(func() { getUserByName, getOrgByName = oldUser, oldOrg })
	return users, orgs
}

func lines(n int, format string) string {
	var b strings.Builder
	for i := 1; i <= n; i++ {
		fmt.Fprintf(&b, format+"\n", i)
	}
	return b.String()
}

func TestParseBudget(t *testing.T) { // slithub: BR-REPO-06-015
	require.NoError(t, unittest.PrepareTestDatabase())
	real := getUserByName
	users, orgs := counters(t, nil)
	rules, warnings, err := Parse(t.Context(), "a.txt @user2\n", time.Now().Add(-time.Second))
	require.ErrorIs(t, err, ErrUnevaluable, "a spent deadline stops pass 1")
	assert.Nil(t, rules)
	assert.Nil(t, warnings)
	assert.Zero(t, *users+*orgs, "pass 1 runs no lookup")

	// pass 2: the first lookup outlasts the deadline, the check before the next line stops the parse
	users, _ = counters(t, func(call int) {
		if call == 1 {
			time.Sleep(120 * time.Millisecond)
		}
	})
	rules, warnings, err = Parse(t.Context(), "a.txt @user2\nb.txt @user4\nc.txt @user5\n", time.Now().Add(50*time.Millisecond))
	require.ErrorIs(t, err, ErrUnevaluable)
	assert.Nil(t, rules, "never a partial set")
	assert.Nil(t, warnings)
	assert.Equal(t, 1, *users)

	// cases (iii) to (v) of X18b (Y-8, Y-6): the deadline is checked before each owner token and after the last line,
	// and owner lookups run on a context bounded by it

	// (iii) three owners on one line, the first lookup outlasts the deadline: stop before the next owner
	calls := 0
	getUserByName = func(ctx context.Context, name string) (*user_model.User, error) {
		calls++
		time.Sleep(120 * time.Millisecond)
		return real(context.Background(), "user2")
	}
	rules, _, err = Parse(t.Context(), "a.txt @u1 @u2 @u3\n", time.Now().Add(50*time.Millisecond))
	require.ErrorIs(t, err, ErrUnevaluable)
	assert.Nil(t, rules)
	assert.Equal(t, 1, calls)

	// (iv) the deadline is spent during the last line: no partial rule set
	getUserByName = func(ctx context.Context, name string) (*user_model.User, error) {
		time.Sleep(120 * time.Millisecond)
		return real(context.Background(), name)
	}
	rules, _, err = Parse(t.Context(), "a.txt @user2\n", time.Now().Add(50*time.Millisecond))
	require.ErrorIs(t, err, ErrUnevaluable)
	assert.Nil(t, rules)

	// (v) a lookup that waits on its context returns when the deadline passes
	released := false
	getUserByName = func(ctx context.Context, name string) (*user_model.User, error) {
		select {
		case <-ctx.Done():
			released = true
			return nil, ctx.Err()
		case <-time.After(5 * time.Second):
			return real(context.Background(), name)
		}
	}
	start := time.Now()
	rules, _, err = Parse(t.Context(), "a.txt @user2\n", time.Now().Add(50*time.Millisecond))
	require.ErrorIs(t, err, ErrUnevaluable)
	assert.Contains(t, err.Error(), "owner lookup failed")
	assert.Nil(t, rules)
	assert.True(t, released, "the stub was released by the context")
	assert.Less(t, time.Since(start), 2*time.Second)
}

func TestParseCaps(t *testing.T) { // slithub: BR-REPO-06-015
	require.NoError(t, unittest.PrepareTestDatabase())
	users, orgs := counters(t, nil)
	var tokens15 strings.Builder
	for i := 0; i < 1400; i++ {
		tokens15.WriteString("f.txt @u1 @u2 @u3 @u4 @u5 @u6 @u7 @u8 @u9 @u10 @u11 @u12 @u13 @u14 @u15\n")
	}
	var names strings.Builder
	for i := 1; i <= maxOwnerNames+1; i++ {
		fmt.Fprintf(&names, "f%d.txt @nobody%d\n", i%10, i)
	}
	for name, c := range map[string]struct{ content, cap string }{
		"i rule lines":    {lines(maxRuleLines+1, "f%d.txt @user2"), "rule lines"},
		"ii owner tokens": {tokens15.String(), "owner tokens"},
		"iii owners":      {names.String(), "distinct owners"},
		"v long line":     {"a " + strings.Repeat("x", 1<<20) + "\n", "longer than"},
	} {
		start := time.Now()
		rules, warnings, err := Parse(t.Context(), c.content, Deadline())
		require.ErrorIs(t, err, ErrUnevaluable, name)
		assert.Contains(t, err.Error(), c.cap, name)
		assert.Nil(t, rules, name)
		assert.Nil(t, warnings, name)
		assert.Less(t, time.Since(start), matchBudget, name)
		assert.Zero(t, *users+*orgs, name+": no lookup ran")
	}

	// iv: exactly at each cap parses
	rules, _, err := Parse(t.Context(), lines(maxRuleLines, "f%d.txt @user2"), Deadline())
	require.NoError(t, err)
	assert.Len(t, rules, maxRuleLines)
	assert.Positive(t, *users)
	rules, _, err = Parse(t.Context(), strings.Replace(names.String(), "@nobody501", "@nobody1", 1), Deadline())
	require.NoError(t, err, "exactly maxOwnerNames distinct names")
	assert.Empty(t, rules)
	atLine := "a.txt @user2 " + strings.Repeat("x", maxLineBytes-len("a.txt @user2 ")) + "\n"
	_, _, err = Parse(t.Context(), atLine, Deadline())
	assert.NoError(t, err, "a line of exactly maxLineBytes")
}

func TestParseDedup(t *testing.T) { // slithub: BR-REPO-06-015
	require.NoError(t, unittest.PrepareTestDatabase())
	users, orgs := counters(t, nil)
	rules, _, err := Parse(t.Context(), lines(100, "f%d.txt @user2 @org3/team1"), Deadline())
	require.NoError(t, err)
	require.Len(t, rules, 100)
	assert.Equal(t, 1, *users)
	assert.Equal(t, 1, *orgs)
	for _, r := range rules {
		assert.Same(t, rules[0].Users[0], r.Users[0])
	}
}

func TestParseMatchesBase(t *testing.T) { // slithub: BR-REPO-06-015
	require.NoError(t, unittest.PrepareTestDatabase())
	content := strings.Join([]string{
		"# comment",
		"docs/.* @user2",
		"!docs/public/.* @user4",
		"/leading/.* @user2",
		"bad[.* @user2",
		"unknown.txt @nobody",
		"noteam.txt @org3/missing",
		"orgless.txt",
		"team.txt @org3/team1 @user5",
		"slash.txt @a/b/c",
		"nobody.txt @nobody @org9/team",
		"",
	}, "\n")
	got, gotW, err := Parse(t.Context(), content, Deadline())
	require.NoError(t, err)
	want, wantW := issues_model.GetCodeOwnersFromContent(t.Context(), content)
	require.Len(t, got, len(want))
	assert.Equal(t, wantW, gotW)
	ids := func(r *issues_model.CodeOwnerRule) (u, tm []int64) {
		for _, x := range r.Users {
			u = append(u, x.ID)
		}
		for _, x := range r.Teams {
			tm = append(tm, x.ID)
		}
		return u, tm
	}
	for i := range want {
		assert.Equal(t, want[i].Rule.String(), got[i].Rule.String())
		assert.Equal(t, want[i].Negative, got[i].Negative)
		assert.Equal(t, want[i].Rule.MatchTimeout, got[i].Rule.MatchTimeout)
		wu, wt := ids(want[i])
		gu, gt := ids(got[i])
		assert.Equal(t, wu, gu)
		assert.Equal(t, wt, gt)
	}
}

func TestRulesOncePerRequest(t *testing.T) { // slithub: BR-REPO-06-015
	require.NoError(t, unittest.PrepareTestDatabase())
	f := newFixture(t, map[string]string{"CODEOWNERS": "a.txt @user2\n"})
	gitRepo, err := git.OpenRepositoryLocal(t.Context(), f.dir)
	require.NoError(t, err)
	defer gitRepo.Close()
	commit, err := gitRepo.GetCommit(t.Context(), f.git("rev-parse", "main"))
	require.NoError(t, err)

	ctx := cache.WithCacheContext(t.Context())
	first, err := Rules(ctx, gitRepo, commit, Deadline())
	require.NoError(t, err)
	second, err := Rules(ctx, gitRepo, commit, Deadline())
	require.NoError(t, err)
	require.NotEmpty(t, first)
	assert.Same(t, first[0], second[0], "parsed once per request")

	a, err := Rules(t.Context(), gitRepo, commit, Deadline())
	require.NoError(t, err)
	b, err := Rules(t.Context(), gitRepo, commit, Deadline())
	require.NoError(t, err)
	assert.NotSame(t, a[0], b[0], "control: no request cache, parsed each time")
}

// stubLookups saves the lookup variables and returns the function that restores them; it also runs in t.Cleanup.
func stubLookups(t *testing.T) (reset func()) {
	oldUser, oldOrg, oldTeam, oldBlob := getUserByName, getOrgByName, getTeam, getBlobByPath
	reset = func() { getUserByName, getOrgByName, getTeam, getBlobByPath = oldUser, oldOrg, oldTeam, oldBlob }
	t.Cleanup(reset)
	return reset
}

// TestParseLookupErrorUnevaluable (X18b Y-6): an owner lookup error other than not-exist makes the file unevaluable, never
// a dropped owner with a warning.
func TestParseLookupErrorUnevaluable(t *testing.T) { // slithub: BR-REPO-06-015
	require.NoError(t, unittest.PrepareTestDatabase())
	reset := stubLookups(t)
	fail := errors.New("db-internal-detail")
	for name, c := range map[string]struct {
		content string
		set     func()
	}{
		"user": {"a.txt @x\n", func() {
			getUserByName = func(context.Context, string) (*user_model.User, error) { return nil, fail }
		}},
		"organization": {"a.txt @x/t\n", func() {
			getOrgByName = func(context.Context, string) (*org_model.Organization, error) { return nil, fail }
		}},
		"team": {"a.txt @org3/team1\n", func() {
			getTeam = func(context.Context, int64, string) (*org_model.Team, error) { return nil, fail }
		}},
	} {
		c.set()
		rules, warnings, err := Parse(t.Context(), c.content, Deadline())
		require.Error(t, err, name)
		assert.True(t, IsUnevaluable(err), name)
		assert.Contains(t, err.Error(), "owner lookup failed", name)
		assert.NotContains(t, err.Error(), "db-internal-detail", name)
		assert.Nil(t, rules, name)
		assert.Nil(t, warnings, name)
		reset()
	}
}

// TestParseUnknownOwnerWarns (X18b Y-6, amends X18a 4.2): a not-exist lookup keeps the base warning text and drops the owner.
func TestParseUnknownOwnerWarns(t *testing.T) { // slithub: BR-REPO-06-015
	require.NoError(t, unittest.PrepareTestDatabase())
	reset := stubLookups(t)
	for name, c := range map[string]struct {
		content, baseContent string
		set                  func()
		want                 []string
	}{
		"user": {"a.txt @x\n", "a.txt @x\n", func() {
			getUserByName = func(context.Context, string) (*user_model.User, error) { return nil, user_model.ErrUserNotExist{} }
		}, []string{"Line: 1: incorrect codeowner user: x", "Line: 1: no users/groups matched"}},
		"organization": {"a.txt @x/t\n", "a.txt @x/t\n", func() {
			getOrgByName = func(context.Context, string) (*org_model.Organization, error) { return nil, org_model.ErrOrgNotExist{} }
		}, []string{"Line: 1: incorrect codeowner organization: x/t", "Line: 1: no users/groups matched"}},
		"team": {"a.txt @org3/team1\n", "a.txt @org3/missing\n", func() {
			getTeam = func(context.Context, int64, string) (*org_model.Team, error) { return nil, org_model.ErrTeamNotExist{} }
		}, []string{"Line: 1: no users/groups matched"}},
	} {
		_, baseWarnings := issues_model.GetCodeOwnersFromContent(t.Context(), c.baseContent)
		c.set()
		rules, warnings, err := Parse(t.Context(), c.content, Deadline())
		require.NoError(t, err, name)
		assert.Empty(t, rules, name)
		assert.Equal(t, c.want, warnings, name)
		assert.Equal(t, baseWarnings, warnings, name+": same text as the base")
		reset()
	}
}

// TestParseTeams (X18b Y-8): one organisation/team pair is looked up once per parse; the team is matched by exact name.
func TestParseTeams(t *testing.T) { // slithub: BR-REPO-06-015
	require.NoError(t, unittest.PrepareTestDatabase())
	stubLookups(t)
	calls := 0
	old := getTeam
	getTeam = func(ctx context.Context, orgID int64, name string) (*org_model.Team, error) {
		calls++
		return old(ctx, orgID, name)
	}
	rules, _, err := Parse(t.Context(), "a.txt @org3/team1\nb.txt @org3/team1\n", Deadline())
	require.NoError(t, err)
	assert.Equal(t, 1, calls)
	require.Len(t, rules, 2)
	for _, r := range rules {
		require.Len(t, r.Teams, 1)
		assert.Equal(t, "team1", r.Teams[0].Name)
	}

	rules, warnings, err := Parse(t.Context(), "c.txt @org3/TEAM1\n", Deadline())
	require.NoError(t, err)
	assert.Empty(t, rules, "another case resolves no team")
	assert.Equal(t, []string{"Line: 1: no users/groups matched"}, warnings)
}

// TestRulesReadError (X18b Y-6): Rules moves to the next candidate only on a not-exist error.
func TestRulesReadError(t *testing.T) { // slithub: BR-REPO-06-015
	require.NoError(t, unittest.PrepareTestDatabase())
	stubLookups(t)
	f := newFixture(t, map[string]string{"CODEOWNERS/x": "dir at the first candidate path", ".gitea/CODEOWNERS": "a.txt @user2\n"})
	gitRepo, err := git.OpenRepositoryLocal(t.Context(), f.dir)
	require.NoError(t, err)
	defer gitRepo.Close()
	commit, err := gitRepo.GetCommit(t.Context(), f.git("rev-parse", "main"))
	require.NoError(t, err)

	// (ii) control: a directory is not-exist, the next candidate is read
	rules, err := Rules(t.Context(), gitRepo, commit, Deadline())
	require.NoError(t, err)
	assert.Len(t, rules, 1)

	// (i) any other read error is unevaluable
	getBlobByPath = func(context.Context, *git.Commit, *git.Repository, string) (*git.Blob, error) {
		return nil, errors.New("io-internal-detail")
	}
	rules, err = Rules(t.Context(), gitRepo, commit, Deadline())
	require.Error(t, err)
	assert.True(t, IsUnevaluable(err))
	assert.Contains(t, err.Error(), "cannot read")
	assert.NotContains(t, err.Error(), "io-internal-detail")
	assert.Nil(t, rules)
}

// TestFileWarnings (X18b Y-8): a blob above codeowners.max_bytes gives one unevaluable warning and runs no lookup.
func TestFileWarnings(t *testing.T) { // slithub: BR-REPO-06-015
	require.NoError(t, unittest.PrepareTestDatabase())
	stubLookups(t)
	t.Cleanup(func() { registry.Replace(nil) })
	users, _ := counters(t, nil)
	f := newFixture(t, map[string]string{"CODEOWNERS": "a.txt @nobody\n"})
	gitRepo, err := git.OpenRepositoryLocal(t.Context(), f.dir)
	require.NoError(t, err)
	defer gitRepo.Close()
	commit, err := gitRepo.GetCommit(t.Context(), f.git("rev-parse", "main"))
	require.NoError(t, err)
	blob, err := commit.GetBlobByPath(t.Context(), gitRepo, "CODEOWNERS")
	require.NoError(t, err)

	warnings := FileWarnings(t.Context(), blob) // control: within the limit
	assert.Contains(t, strings.Join(warnings, "\n"), "incorrect codeowner user: nobody")
	assert.Equal(t, 1, *users)

	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyCodeownersMaxBytes, Value: int64(blob.Size(t.Context()) - 1)}})
	*users = 0
	warnings = FileWarnings(t.Context(), blob)
	require.Len(t, warnings, 1)
	assert.Contains(t, warnings[0], "could not be evaluated")
	assert.Zero(t, *users, "no lookup ran")
}

// TestFileWarningsLookupError (X18b M3): a failing owner lookup shows readers only "owner lookup failed"; the cause goes to the log.
func TestFileWarningsLookupError(t *testing.T) { // slithub: BR-REPO-06-015
	require.NoError(t, unittest.PrepareTestDatabase())
	stubLookups(t)
	getUserByName = func(context.Context, string) (*user_model.User, error) { return nil, errors.New("db-internal-detail") }
	f := newFixture(t, map[string]string{"CODEOWNERS": "a.txt @nobody\n"})
	gitRepo, err := git.OpenRepositoryLocal(t.Context(), f.dir)
	require.NoError(t, err)
	defer gitRepo.Close()
	commit, err := gitRepo.GetCommit(t.Context(), f.git("rev-parse", "main"))
	require.NoError(t, err)
	blob, err := commit.GetBlobByPath(t.Context(), gitRepo, "CODEOWNERS")
	require.NoError(t, err)
	assert.Equal(t, []string{"CODEOWNERS could not be evaluated: owner lookup failed"}, FileWarnings(t.Context(), blob))
}

func TestParseGlob(t *testing.T) { // slithub: BR-REPO-06-015
	require.NoError(t, unittest.PrepareTestDatabase())
	parse := func(content string) ([]*issues_model.CodeOwnerRule, []string) {
		rules, warnings, err := Parse(t.Context(), content, Deadline())
		require.NoError(t, err)
		return rules, warnings
	}
	owns := func(r *issues_model.CodeOwnerRule, path string) bool {
		ok, err := r.Rule.MatchString(path)
		require.NoError(t, err)
		return ok
	}

	rules, warnings := parse("# syntax: glob\ny.txt @user2\n!docs/** @user2\n")
	require.Len(t, rules, 2)
	assert.Empty(t, warnings)
	assert.True(t, owns(rules[0], "deep/y.txt"))
	assert.True(t, rules[1].Negative)
	assert.True(t, owns(rules[1], "docs/a/b"))

	rules, warnings = parse("# syntax: glob\n/ @user2\n")
	assert.Empty(t, rules)
	assert.Contains(t, strings.Join(warnings, "\n"), "Line: 2: incorrect codeowner glob")

	rules, _ = parse("y.txt @user2\n") // without the marker: the regular expression of the base
	require.Len(t, rules, 1)
	assert.False(t, owns(rules[0], "deep/y.txt"))

	rules, warnings = parse("\ufeff# syntax: glob\ny.txt @user2\n")
	assert.Len(t, rules, 1)
	assert.Empty(t, warnings)

	rules, _ = parse("# syntax: glob\na\\ b.txt @user2\n")
	require.Len(t, rules, 1)
	assert.True(t, owns(rules[0], "a b.txt"))
}

// LR-125: a line feed is legal in a Git path; it must not take the path out of a rule.
func TestParseLineFeedPath(t *testing.T) { // slithub: BR-REPO-06-015
	require.NoError(t, unittest.PrepareTestDatabase())
	rules, _, err := Parse(t.Context(), "src/.* @user2\n", Deadline())
	require.NoError(t, err)
	require.Len(t, rules, 1)
	ok, err := rules[0].Rule.MatchString("src/a\nb.go")
	require.NoError(t, err)
	assert.True(t, ok)
}
