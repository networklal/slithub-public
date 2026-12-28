// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations // slithub: BR-MIG-01-007

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	perm_model "gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	slithub_placeholder_model "gitea.dev/models/slithub/placeholder"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	base "gitea.dev/modules/migration"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/test"
	slithub_migimport "gitea.dev/services/slithub/migimport"
	slithub_placeholder "gitea.dev/services/slithub/placeholder"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// githubSource answers the collaborator, branch and protection reads of a self-managed host.
type githubSource struct {
	collaborators   string // JSON list
	collabStatus    int
	branches        int // number of protected branches; 0 serves "branchNames"
	branchNames     []string
	branchStatus    int
	protection      string
	protectStatus   int
	rateLimit       string // "primary" or "secondary"
	endless         bool   // every page is full: the source ignores "page"
	noRateHeaders   bool   // a refused answer without rate headers
	detailRequests  int
	requestedByPath []string
}

func (s *githubSource) start(t *testing.T) *GithubDownloaderV3 {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.requestedByPath = append(s.requestedByPath, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-RateLimit-Limit", "5000")
		w.Header().Set("X-RateLimit-Remaining", "4999")
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		perPage, _ := strconv.Atoi(r.URL.Query().Get("per_page"))
		refuse := func(status int) {
			body := `{"message":"no"}`
			if s.noRateHeaders {
				w.Header().Del("X-RateLimit-Limit")
				w.Header().Del("X-RateLimit-Remaining")
			}
			switch s.rateLimit {
			case "primary":
				w.Header().Set("X-RateLimit-Remaining", "0")
			case "secondary":
				body = `{"message":"You have exceeded a secondary rate limit","documentation_url":"https://docs.github.com/rest/overview/rate-limits-for-the-rest-api#about-secondary-rate-limits"}`
			}
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
		}
		switch path := strings.TrimPrefix(r.URL.Path, "/api/v3/repos/octo/demo/"); {
		case path == "collaborators":
			if s.collabStatus != 0 {
				refuse(s.collabStatus)
				return
			}
			assert.Equal(t, "direct", r.URL.Query().Get("affiliation"))
			var list []string
			if s.collaborators != "" {
				list = strings.Split(s.collaborators, "\n")
			}
			if s.endless {
				list, page = slices.Repeat(list[:1], perPage), 1
			}
			list = list[min((page-1)*perPage, len(list)):min(page*perPage, len(list))]
			_, _ = io.WriteString(w, "["+strings.Join(list, ",")+"]")
		case path == "branches":
			if s.branchStatus != 0 {
				refuse(s.branchStatus)
				return
			}
			assert.Equal(t, "true", r.URL.Query().Get("protected"))
			names := s.branchNames
			for i := range s.branches {
				names = append(names, fmt.Sprintf("b%d", i))
			}
			if s.endless {
				page = 1
			}
			names = names[min((page-1)*perPage, len(names)):min(page*perPage, len(names))]
			var list []string
			for _, n := range names {
				list = append(list, fmt.Sprintf(`{"name":%q,"protected":true}`, n))
			}
			_, _ = io.WriteString(w, "["+strings.Join(list, ",")+"]")
		case strings.HasSuffix(path, "/protection"):
			s.detailRequests++
			if s.protectStatus != 0 {
				refuse(s.protectStatus)
				return
			}
			_, _ = io.WriteString(w, s.protection)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	g, err := NewGithubDownloaderV3(t.Context(), server.URL, "", "", "tok", "octo", "demo")
	require.NoError(t, err)
	return g
}

func ghUser(id int64, login, permissions string) string {
	return fmt.Sprintf(`{"id":%d,"login":%q,"permissions":{%s}}`, id, login, permissions)
}

func TestGithubAPIBase(t *testing.T) {
	for address, want := range map[string]string{
		"https://github.com":          "https://api.github.com/",
		"https://source.example:8443": "https://source.example:8443/api/v3/",
	} {
		g, err := NewGithubDownloaderV3(t.Context(), address, "", "", "tok", "octo", "demo")
		require.NoError(t, err)
		assert.Equal(t, want, g.getClient().BaseURL())
	}
}

func TestGithubMembers(t *testing.T) {
	s := &githubSource{collaborators: strings.Join([]string{
		ghUser(9001, "Octo", `"admin":true`), ghUser(9002, "alice", `"admin":false,"maintain":true,"push":true`),
		ghUser(9003, "bob", `"push":true,"pull":true`), ghUser(9004, "cid", `"triage":true`), ghUser(9005, "dan", `"pull":true`),
	}, "\n")}
	g := s.start(t)
	g.maxPerPage = 2
	members, err := g.slithubMembers(t.Context())
	require.NoError(t, err)
	assert.Equal(t, []slithub_placeholder.Member{
		{SourceID: 9002, Username: "alice", Permission: "admin"}, {SourceID: 9003, Username: "bob", Permission: "write"},
		{SourceID: 9004, Username: "cid", Permission: "read"}, {SourceID: 9005, Username: "dan", Permission: "read"},
	}, members)

	for _, status := range []int{401, 403, 404, 405} {
		got, err := (&githubSource{collabStatus: status}).start(t).slithubMembers(t.Context())
		require.NoError(t, err, status)
		assert.Empty(t, got, status)
	}
	refused := (&githubSource{collabStatus: 403, noRateHeaders: true}).start(t)
	_, err = refused.slithubMembers(t.Context())
	require.NoError(t, err)
	assert.Nil(t, refused.rates[refused.curClientIdx], "no zero rate that would stall the next call")

	for _, bad := range []*githubSource{{collabStatus: 500}, {collabStatus: 403, rateLimit: "primary"}, {collabStatus: 403, rateLimit: "secondary"}} {
		_, err := bad.start(t).slithubMembers(t.Context())
		require.Error(t, err, "%d %s", bad.collabStatus, bad.rateLimit)
	}

	// the owner's entry is left out, but still counts: a source that ignores "page" must end
	_, err = (&githubSource{collaborators: ghUser(9001, "Octo", `"admin":true`), endless: true}).start(t).slithubMembers(t.Context())
	require.ErrorContains(t, err, "more than 10000 collaborators")

	defer test.MockVariableValue(&setting.Service.NoReplyAddress, "noreply.example.com")()
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	// an external sign-in link with the same numeric ID gives nothing: the number is not bound to a host
	require.NoError(t, db.Insert(ctx, &user_model.ExternalLoginUser{ExternalID: "5005", UserID: 5, Provider: "github"}))
	source := &githubSource{collaborators: ghUser(5005, "eve", `"admin":true`)}
	d := source.start(t)
	// user 8 completed a reassignment of ann for this host, user 10 one of ben for another host
	org := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	reassigned := func(host string, id int64, name string, target int64) {
		m, err := slithub_placeholder.NewMapper(ctx, org, host, "github", nil)
		require.NoError(t, err)
		_, err = m.UserID(ctx, id, name)
		require.NoError(t, err)
		p := unittest.AssertExistsAndLoadBean(t, &slithub_placeholder_model.Placeholder{SourceUserID: id, SourceHost: host})
		require.NoError(t, db.Insert(ctx, &slithub_placeholder_model.Reassignment{PlaceholderID: p.ID, TargetID: target, State: slithub_placeholder_model.StateCompleted}))
	}
	reassigned(strings.TrimPrefix(d.baseURL, "http://"), 6006, "ann", 8)
	reassigned("other.example", 7007, "ben", 10)
	source.collaborators = strings.Join([]string{ghUser(5005, "eve", `"admin":true`), ghUser(6006, "ann", `"push":true`), ghUser(7007, "ben", `"push":true`)}, "\n")

	upload := slithubUploader(t)
	upload.gitServiceType = structs.GithubService
	upload.repo.OriginalURL = "https://other.example/octo/demo" // what the source calls itself decides nothing
	require.NoError(t, slithubPlaceholders(ctx, base.MigrateOptions{CloneAddr: d.baseURL + "/octo/demo.git"}, base.NewRetryDownloader(d, 1, 1), upload))
	mode := func(userID int64) perm_model.AccessMode {
		c := &repo_model.Collaboration{}
		has, err := db.GetEngine(ctx).Where("repo_id = 3 AND user_id = ?", userID).Get(c)
		require.NoError(t, err)
		if !has {
			return perm_model.AccessModeNone
		}
		return c.Mode
	}
	assert.Equal(t, perm_model.AccessModeWrite, mode(8))
	assert.Zero(t, mode(5))
	assert.Zero(t, mode(10))
	unittest.AssertExistsAndLoadBean(t, &slithub_placeholder_model.Placeholder{SourceUserID: 5005, SourceUsername: "eve"})

	// a personal namespace receives no membership and no placeholder
	personal := slithubUploader(t)
	personal.gitServiceType = structs.GithubService
	personal.repo = unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	before := unittest.GetCount(t, new(slithub_placeholder_model.Placeholder))
	require.NoError(t, slithubPlaceholders(ctx, base.MigrateOptions{CloneAddr: d.baseURL}, d, personal))
	assert.Equal(t, before, unittest.GetCount(t, new(slithub_placeholder_model.Placeholder)))
}

func TestGithubProtectionRead(t *testing.T) {
	const full = `{"required_pull_request_reviews":{"required_approving_review_count":2,"dismiss_stale_reviews":true,"require_code_owner_reviews":true},
"required_status_checks":{"strict":true,"checks":[{"context":"ci/build"}]},"restrictions":{"users":[{"id":1,"login":"a"}],"teams":[],"apps":[]},
"allow_force_pushes":{"enabled":true},"required_signatures":{"enabled":true},"enforce_admins":{"enabled":true},"lock_branch":{"enabled":true}}`
	s := &githubSource{branchNames: []string{"main", "release/1", "dev"}, protection: full}
	g := s.start(t)
	g.maxPerPage = 2
	got, err := g.slithubProtection(t.Context(), 3)
	require.NoError(t, err)
	require.Len(t, got, 3)
	assert.Equal(t, slithub_migimport.SourceProtection{
		Branch: "main", Reviews: true, Approvals: 2, DismissStale: true, CodeOwners: true, Checks: true, UpToDate: true,
		Contexts: []string{"ci/build"}, Restricted: true, Users: []slithub_migimport.SourceUser{{ID: 1, Login: "a"}},
		ForcePush: true, Signatures: true, BindAdmins: true, Locked: true,
	}, got[0])

	for _, status := range []int{401, 403, 404, 405} {
		got, err := (&githubSource{branchNames: []string{"main"}, protectStatus: status}).start(t).slithubProtection(t.Context(), 3)
		require.NoError(t, err, status)
		assert.Equal(t, []slithub_migimport.SourceProtection{{Branch: "main", Unreadable: true}}, got, status)
	}
	for _, bad := range []*githubSource{
		{protectStatus: 500}, {protectStatus: 403, rateLimit: "primary"}, {protectStatus: 403, rateLimit: "secondary"}, {branchStatus: 403},
		{protection: `{"required_pull_request_reviews":{"required_approving_review_count":-1}}`},
	} {
		bad.branchNames = []string{"main"}
		_, err := bad.start(t).slithubProtection(t.Context(), 3)
		require.Error(t, err, "%+v", bad)
	}

	for _, refused := range []*githubSource{{protectStatus: 403, branchNames: []string{"main"}}, {protectStatus: 404, branchNames: []string{"main"}}} {
		refused.noRateHeaders = true
		g = refused.start(t)
		_, err = g.slithubProtection(t.Context(), 3)
		require.NoError(t, err)
		assert.Equal(t, 4999, g.rates[g.curClientIdx].Remaining) // the rate of the branch listing stays
	}

	contexts := func(n int) *githubSource {
		return &githubSource{branchNames: []string{"main"}, protection: `{"required_status_checks":{"contexts":["` + strings.Repeat("c", n) + `"]}}`}
	}
	_, err = contexts(slithubMaxContextBytes-1).start(t).slithubProtection(t.Context(), 3)
	require.NoError(t, err)
	_, err = contexts(slithubMaxContextBytes).start(t).slithubProtection(t.Context(), 3)
	require.ErrorContains(t, err, "too many required checks")

	users := strings.Repeat(`{"id":1,"login":"a"},`, slithubMaxListed/2) + `{"id":1,"login":"a"}`
	s = &githubSource{branchNames: []string{"main", "next"}, protection: `{"restrictions":{"users":[` + users + `]}}`}
	_, err = s.start(t).slithubProtection(t.Context(), 3)
	require.ErrorContains(t, err, "more than 10000 restriction users")

	s = &githubSource{branches: slithubMaxProtected + 1, protection: `{}`}
	got, err = s.start(t).slithubProtection(t.Context(), 3)
	require.NoError(t, err)
	assert.Equal(t, slithubMaxProtected, s.detailRequests)
	require.Len(t, got, slithubMaxProtected+1)
	assert.True(t, got[slithubMaxProtected].Unreadable)
	assert.False(t, got[slithubMaxProtected-1].Unreadable)

	s = &githubSource{branches: 100, endless: true}
	_, err = s.start(t).slithubProtection(t.Context(), 3)
	require.ErrorContains(t, err, "more than 10000 protected branches")
	assert.Zero(t, s.detailRequests)

	s = &githubSource{branchNames: []string{"main"}}
	mirror := &GiteaLocalUploader{repo: &repo_model.Repository{IsMirror: true}}
	rules, err := slithubGithubProtection(t.Context(), s.start(t), mirror)
	require.NoError(t, err)
	assert.Empty(t, rules)
	assert.Empty(t, s.requestedByPath)
}

func TestGithubProtectionUsers(t *testing.T) {
	defer test.MockVariableValue(&setting.Service.NoReplyAddress, "noreply.example.com")()
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	org := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	upload := slithubUploader(t) // repo 3 of org3; user2 owns the organisation, user8 has no access
	upload.repo.Owner = org
	mapper, err := slithub_placeholder.NewMapper(ctx, org, "source.example", "github", nil)
	require.NoError(t, err)
	for id, target := range map[int64]int64{6002: 2, 6008: 8} {
		_, err = mapper.UserID(ctx, id, fmt.Sprintf("u%d", id))
		require.NoError(t, err)
		p := unittest.AssertExistsAndLoadBean(t, &slithub_placeholder_model.Placeholder{SourceUserID: id})
		require.NoError(t, db.Insert(ctx, &slithub_placeholder_model.Reassignment{PlaceholderID: p.ID, TargetID: target, State: slithub_placeholder_model.StateCompleted}))
	}
	require.NoError(t, db.Insert(ctx, &user_model.ExternalLoginUser{ExternalID: "5005", UserID: 4, Provider: "github"}))
	users := []slithub_migimport.SourceUser{{ID: 6002, Login: "u6002"}, {ID: 6008, Login: "u6008"}, {ID: 6009, Login: "u6009"}, {ID: 5005, Login: "linked"}, {ID: 0}}
	rules := []slithub_migimport.SourceProtection{{Branch: "main", Restricted: true, Users: users}}
	require.NoError(t, slithub_migimport.ImportProtection(ctx, upload.doer, upload.repo, rules))

	require.NoError(t, slithubGithubProtectionUsers(ctx, upload, rules)) // no mapper: a personal namespace
	rule := func() []int64 {
		r, err := git_model.GetProtectedBranchRuleByName(ctx, upload.repo.ID, "main")
		require.NoError(t, err)
		assert.Equal(t, r.WhitelistUserIDs, r.MergeWhitelistUserIDs)
		return r.WhitelistUserIDs
	}
	assert.Empty(t, rule())

	upload.slithubPH, err = slithub_placeholder.NewMapper(ctx, org, "source.example", "github", nil)
	require.NoError(t, err)
	require.NoError(t, slithubGithubProtectionUsers(ctx, upload, rules))
	assert.Equal(t, []int64{2}, rule())
}
