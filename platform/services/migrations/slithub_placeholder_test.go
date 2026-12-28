// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations // slithub: BR-MIG-04-001

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	slithub_placeholder_model "gitea.dev/models/slithub/placeholder"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	base "gitea.dev/modules/migration"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/test"
	gitea_sdk "gitea.dev/sdk"
	slithub_placeholder "gitea.dev/services/slithub/placeholder"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSlithubSource(t *testing.T) {
	gitea := func(baseURL string) base.Downloader { return &GiteaDownloader{baseURL: baseURL} }
	for _, c := range []struct {
		downloader base.Downloader
		clone      string
		want       string // host and path; "" for nil
	}{
		{gitea("http://127.0.0.1:3000"), "http://other/x.git", "127.0.0.1:3000"},
		{base.NewRetryDownloader(gitea("https://git.corp/sub/"), 2, 1), "", "git.corp/sub"},
		{gitea("https://host/user/repo/raw/branch/main"), "", "host/user/repo/raw/branch/main"},
		{&GitlabDownloader{baseURL: "https://git.corp/gl"}, "", "git.corp/gl"},
		{gitea("https://u:p@Git.Corp/Sub?q=1#f"), "", "git.corp/Sub"},
		{NewPlainGitDownloader("o", "r", "https://git.corp/o/r.git"), "https://git.corp/o/r.git", "git.corp"},
		{NewPlainGitDownloader("o", "r", ""), "git://git.corp/o/r.git", ""},
		{NewPlainGitDownloader("o", "r", ""), "/srv/repos/r.git", ""},
		{&CodebaseDownloader{baseURL: &url.URL{Scheme: "https", Host: "api3.codebasehq.com"}}, "https://git.corp/o/r.git", "api3.codebasehq.com"},
		{&RepositoryRestorer{}, "https://git.corp/o/r.git", ""},
	} {
		got := slithubSource(c.downloader, c.clone)
		if c.want == "" {
			assert.Nil(t, got, c.clone)
		} else if assert.NotNil(t, got, c.want) {
			assert.Equal(t, c.want, got.Host+got.Path)
			assert.Nil(t, got.User)
			assert.Empty(t, got.RawQuery+got.Fragment)
		}
	}
}

// slithubUploader is an uploader whose repository belongs to the organisation org3.
func slithubUploader(t *testing.T) *GiteaLocalUploader {
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	g := NewGiteaLocalUploader(t.Context(), doer, "org3", "repo3")
	g.gitServiceType = structs.GiteaService
	g.repo = unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	return g
}

func TestSlithubSourceHost(t *testing.T) {
	defer test.MockVariableValue(&setting.Service.NoReplyAddress, "noreply.example.com")()
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	server := httptest.NewServer(http.NotFoundHandler()) // no collaborators, no users
	defer server.Close()
	client, err := gitea_sdk.NewClient(server.URL, gitea_sdk.SetHTTPClient(server.Client()), gitea_sdk.SetGiteaVersion("1.22.0"))
	require.NoError(t, err)
	local := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	org := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	// a completed reassignment of the same source user ID for the host that the source merely claims
	other, err := slithub_placeholder.NewMapper(ctx, org, "b.example", "gitea", nil)
	require.NoError(t, err)
	_, err = other.UserID(ctx, local.ID, local.Name)
	require.NoError(t, err)
	row := unittest.AssertExistsAndLoadBean(t, &slithub_placeholder_model.Placeholder{SourceHost: "b.example"})
	require.NoError(t, db.Insert(ctx, &slithub_placeholder_model.Reassignment{PlaceholderID: row.ID, TopOrgID: 3, TargetID: 4, State: slithub_placeholder_model.StateCompleted}))

	run := func(baseURL string, mirror bool) *GiteaLocalUploader {
		g := slithubUploader(t)
		g.sameApp = true // as CreateRepo sets it from the address the source claims
		d := &GiteaDownloader{ctx: ctx, client: client, baseURL: baseURL, repoOwner: "o", repoName: "r", maxPerPage: 10}
		require.NoError(t, slithubPlaceholders(ctx, base.MigrateOptions{CloneAddr: baseURL, Mirror: mirror}, d, g))
		return g
	}
	remap := func(g *GiteaLocalUploader) int64 {
		source := base.Release{PublisherID: local.ID, PublisherName: local.Name}
		target := repo_model.Release{}
		require.NoError(t, g.remapUser(ctx, &source, &target))
		return target.PublisherID
	}

	before := unittest.GetCount(t, new(slithub_placeholder_model.Placeholder))
	g := run("http://m.example", true) // (e) a pull mirror makes no account and no row
	assert.Nil(t, g.slithubPH)
	assert.Equal(t, before, unittest.GetCount(t, new(slithub_placeholder_model.Placeholder)))

	for _, address := range []string{"http://a.example", strings.TrimSuffix(setting.AppURL, "/") + "/user/repo/raw/branch/main"} {
		g := run(address, false)
		assert.False(t, g.sameApp, address)
		got := remap(g)
		assert.NotContains(t, []int64{4, local.ID}, got, address)
		ph := unittest.AssertExistsAndLoadBean(t, &slithub_placeholder_model.Placeholder{UserID: got})
		assert.NotEqual(t, "b.example", ph.SourceHost)
	}
	g = run(strings.TrimSuffix(setting.AppURL, "/"), false) // (d) control: this instance
	assert.True(t, g.sameApp)
	assert.Equal(t, local.ID, remap(g))
}

func TestSlithubForeignMembers(t *testing.T) {
	defer test.MockVariableValue(&setting.Service.NoReplyAddress, "noreply.example.com")()
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	user := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	org := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	require.NoError(t, db.Insert(ctx, &user_model.ExternalLoginUser{ExternalID: "777", UserID: user.ID, LoginSourceID: 0, Provider: structs.GiteaService.Name()}))

	for _, c := range []struct {
		host    string
		sameApp bool
		members []slithub_placeholder.Member
	}{
		{"a.example", true, []slithub_placeholder.Member{{SourceID: user.ID, Username: user.Name, Permission: "write"}, {SourceID: 4, Username: "someone-else", Permission: "write"}}},
		{"b.example", false, []slithub_placeholder.Member{{SourceID: 777, Username: "linked", Permission: "write"}, {SourceID: 778, Username: "unlinked", Permission: "write"}}},
	} {
		g := slithubUploader(t)
		g.sameApp = c.sameApp
		kept, err := g.slithubForeignMembers(ctx, c.members)
		require.NoError(t, err)
		require.Len(t, kept, 1, c.host)
		assert.Equal(t, c.members[1], kept[0])
		mapper, err := slithub_placeholder.NewMapper(ctx, org, c.host, "gitea", nil)
		require.NoError(t, err)
		require.NoError(t, mapper.RecordMembers(ctx, g.repo.ID, kept))
		unittest.AssertNotExistsBean(t, &slithub_placeholder_model.Placeholder{SourceHost: c.host, SourceUserID: c.members[0].SourceID})
		row := unittest.AssertExistsAndLoadBean(t, &slithub_placeholder_model.Placeholder{SourceHost: c.host, SourceUserID: c.members[1].SourceID})
		unittest.AssertExistsAndLoadBean(t, &slithub_placeholder_model.Membership{PlaceholderID: row.ID})
	}
	unittest.AssertCount(t, new(slithub_placeholder_model.Membership), 2)
}

func TestRemapUserPlaceholder(t *testing.T) {
	defer test.MockVariableValue(&setting.Service.NoReplyAddress, "noreply.example.com")()
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	org := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	require.NoError(t, db.Insert(ctx, &user_model.ExternalLoginUser{ExternalID: "777", UserID: 5, Provider: structs.GiteaService.Name()}))
	mapper, err := slithub_placeholder.NewMapper(ctx, org, "a.example", "gitea", nil)
	require.NoError(t, err)
	g := slithubUploader(t)
	g.slithubPH = mapper

	targets := func() []user_model.ExternalUserRemappable {
		return []user_model.ExternalUserRemappable{&issues_model.Issue{}, &issues_model.Issue{IsPull: true}, &issues_model.Comment{}, &issues_model.Review{}, &issues_model.Reaction{}, &repo_model.Release{}}
	}
	sources := func(id int64, name string) []user_model.ExternalUserMigrated {
		return []user_model.ExternalUserMigrated{
			&base.Issue{PosterID: id, PosterName: name},
			&base.PullRequest{PosterID: id, PosterName: name},
			&base.Comment{PosterID: id, PosterName: name},
			&base.Review{ReviewerID: id, ReviewerName: name},
			&base.Reaction{UserID: id, UserName: name},
			&base.Release{PublisherID: id, PublisherName: name},
		}
	}
	check := func(id int64, name string, want func() int64) {
		list := targets()
		for i, source := range sources(id, name) {
			target := list[i]
			require.NoError(t, g.remapUser(ctx, source, target))
			got, original := int64(0), ""
			switch v := target.(type) {
			case *issues_model.Issue:
				got, original = v.PosterID, v.OriginalAuthor
			case *issues_model.Comment:
				got, original = v.PosterID, v.OriginalAuthor
			case *issues_model.Review:
				got, original = v.ReviewerID, v.OriginalAuthor
			case *issues_model.Reaction:
				got, original = v.UserID, v.OriginalAuthor
			case *repo_model.Release:
				got, original = v.PublisherID, v.OriginalAuthor
			}
			assert.Equal(t, want(), got, "kind %d", i)
			assert.Empty(t, original, "kind %d", i)
		}
	}
	placeholder := func() int64 {
		return unittest.AssertExistsAndLoadBean(t, &slithub_placeholder_model.Placeholder{SourceUserID: 900}).UserID
	}
	check(900, "stranger", placeholder)
	check(777, "linked", func() int64 { return 5 })
	unittest.AssertNotExistsBean(t, &slithub_placeholder_model.Placeholder{SourceUserID: 777})

	g.slithubPH, g.userMap = nil, map[int64]int64{} // no mapper: the base behaviour
	target := &repo_model.Release{}
	require.NoError(t, g.remapUser(ctx, &base.Release{PublisherID: 900, PublisherName: "stranger"}, target))
	assert.Equal(t, g.doer.ID, target.PublisherID)
	assert.Equal(t, "stranger", target.OriginalAuthor)
}
