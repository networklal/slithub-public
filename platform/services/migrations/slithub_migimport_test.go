// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations // slithub: BR-MIG-04-015

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"gitea.dev/models/db"
	perm_model "gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	slithub_placeholder_model "gitea.dev/models/slithub/placeholder"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	base "gitea.dev/modules/migration"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	gitea_sdk "gitea.dev/sdk"
	repo_service "gitea.dev/services/repository"
	"gitea.dev/services/slithub/emailprivacy"
	slithub_migimport "gitea.dev/services/slithub/migimport"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// privateSource makes dir/src.git and, with a wiki address, dir/src.wiki.git, each with one commit of the address.
func privateSource(t *testing.T, codeEmail, wikiEmail string) string {
	dir := t.TempDir()
	build := func(path, email string) {
		require.NoError(t, exec.Command("git", "init", "-q", "--bare", "--initial-branch=main", path).Run())
		run := func(args ...string) string {
			cmd := exec.Command("git", append([]string{"-C", path}, args...)...)
			cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=a", "GIT_COMMITTER_NAME=c", "GIT_AUTHOR_EMAIL="+email, "GIT_COMMITTER_EMAIL="+email)
			out, err := cmd.Output()
			require.NoError(t, err, args)
			return strings.TrimSpace(string(out))
		}
		run("update-ref", "refs/heads/main", run("commit-tree", run("mktree"), "-m", "c"))
	}
	build(filepath.Join(dir, "src.git"), codeEmail)
	if wikiEmail != "" {
		build(filepath.Join(dir, "src.wiki.git"), wikiEmail)
	}
	return filepath.Join(dir, "src.git")
}

// importPrivate imports source as user5, whose email is hidden, into an own repository.
func importPrivate(t *testing.T, block bool, codeEmail, wikiEmail string, opts base.MigrateOptions) (*repo_model.Repository, error) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, repo_service.Init(ctx)) // the queues an import writes to
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	doer.KeepEmailPrivate, doer.AllowImportLocal = true, true
	require.NoError(t, emailprivacy.SetPushBlock(ctx, doer.ID, block))
	source := privateSource(t, strings.ReplaceAll(codeEmail, "MINE", doer.Email), strings.ReplaceAll(wikiEmail, "MINE", doer.Email))
	opts.CloneAddr, opts.RepoName = source, "imported"
	err := migrateRepository(ctx, doer, NewPlainGitDownloader("o", "r", source), NewGiteaLocalUploader(ctx, doer, doer.Name, "imported"), opts, nil)
	return unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{OwnerID: 5, LowerName: "imported"}), err
}

func gitData(t *testing.T, repo *repo_model.Repository) (code, wiki bool) {
	code, err := git.IsRepositoryExist(t.Context(), repo.CodeStorageRepo())
	require.NoError(t, err)
	wiki, err = git.IsRepositoryExist(t.Context(), repo.WikiStorageRepo())
	require.NoError(t, err)
	return code, wiki
}

func TestCreateRepoRefusesPrivateEmail(t *testing.T) { // slithub: BR-MIG-04-005
	defer test.MockVariableValue(&setting.ImportLocalPaths, true)()
	repo, err := importPrivate(t, true, "MINE", "", base.MigrateOptions{})
	var refusal *slithub_migimport.ErrPrivateEmail
	require.ErrorAs(t, err, &refusal)
	assert.True(t, strings.HasPrefix(err.Error(), `Import refused by the email-privacy setting "Block pushes that expose my private email address"`))
	assert.Equal(t, repo_model.RepositoryBeingMigrated, repo.Status)
	code, wiki := gitData(t, repo)
	assert.False(t, code)
	assert.False(t, wiki)
}

func TestCreateRepoRefusesPrivateEmailInWiki(t *testing.T) { // slithub: BR-MIG-04-005
	defer test.MockVariableValue(&setting.ImportLocalPaths, true)()
	repo, err := importPrivate(t, true, "o@example.com", "MINE", base.MigrateOptions{Wiki: true})
	var refusal *slithub_migimport.ErrPrivateEmail
	require.ErrorAs(t, err, &refusal)
	require.Len(t, refusal.Hits, 1)
	assert.Equal(t, "wiki author and committer", refusal.Hits[0].Role)
	code, wiki := gitData(t, repo)
	assert.False(t, code)
	assert.False(t, wiki)

	repo, err = importPrivate(t, true, "o@example.com", "MINE", base.MigrateOptions{}) // control: no wiki
	require.NoError(t, err)
	code, _ = gitData(t, repo)
	assert.True(t, code)
}

func TestCreateRepoRefusesPrivateEmailAfterFailure(t *testing.T) { // slithub: BR-MIG-04-005
	defer test.MockVariableValue(&setting.ImportLocalPaths, true)()
	mirror := base.MigrateOptions{Wiki: true, Mirror: true, MirrorInterval: "bad"}
	repo, err := importPrivate(t, true, "o@example.com", "MINE", mirror)
	var refusal *slithub_migimport.ErrPrivateEmail
	require.ErrorAs(t, err, &refusal)
	code, wiki := gitData(t, repo)
	assert.False(t, code)
	assert.False(t, wiki)

	repo, err = importPrivate(t, false, "o@example.com", "MINE", mirror) // control: the block is off
	require.Error(t, err)
	assert.NotErrorAs(t, err, &refusal)
	code, wiki = gitData(t, repo)
	assert.True(t, code)
	assert.True(t, wiki)
}

func TestPrecheckAddress(t *testing.T) { // slithub: BR-MIG-04-005
	var got []string
	defer test.MockVariableValue(&slithubPrecheck, func(_ context.Context, _ *user_model.User, addr string) error {
		got = append(got, addr)
		return nil
	})()
	doer := &user_model.User{ID: 5}
	for _, addr := range []string{"https://93.184.216.34/o/r.git", "file:///srv/r.git", "/srv/r.git", "https://169.254.169.254/o/r.git"} {
		require.NoError(t, PrecheckPrivateEmail(t.Context(), doer, MigrateOptions{CloneAddr: addr, AuthToken: "tok"}))
	}
	assert.Equal(t, []string{"https://oauth2:tok@93.184.216.34/o/r.git"}, got)
}

// teamSource is a source that lists collaborators, teams and team members.
type teamSource struct {
	collaborators map[string]string // name to permission
	collabStatus  int
	teams         []*gitea_sdk.Team
	teamsStatus   int
	members       map[int64][]string
	membersStatus map[int64]int
}

var sourceIDs = map[string]int64{"ann": 901, "bob": 902, "cid": 903, "user5": 5, "linked": 777}

func (s *teamSource) serve(w http.ResponseWriter, r *http.Request) {
	answer := func(status int, body any) {
		w.Header().Set("Content-Type", "application/json")
		if status != 0 {
			w.WriteHeader(status)
			return
		}
		_ = json.NewEncoder(w).Encode(body)
	}
	users := func(names []string) []map[string]any {
		out := []map[string]any{}
		for _, n := range names {
			out = append(out, map[string]any{"id": sourceIDs[n], "login": n})
		}
		return out
	}
	paged := func(names []string) []string { // the tests ask for one entry per page
		if page, _ := strconv.Atoi(r.URL.Query().Get("page")); r.URL.Query().Get("limit") == "1" {
			return names[min(page-1, len(names)):min(page, len(names))]
		}
		return names
	}
	path := strings.TrimPrefix(r.URL.Path, "/api/v1")
	switch {
	case path == "/repos/o/r/collaborators":
		var names []string
		for n := range s.collaborators {
			names = append(names, n)
		}
		slices.Sort(names)
		answer(s.collabStatus, users(paged(names)))
	case strings.HasSuffix(path, "/permission"):
		parts := strings.Split(path, "/")
		answer(0, map[string]any{"permission": s.collaborators[parts[len(parts)-2]]})
	case path == "/repos/o/r/teams":
		answer(s.teamsStatus, s.teams)
	case strings.HasPrefix(path, "/teams/"):
		id, _ := strconv.ParseInt(strings.Split(path, "/")[2], 10, 64)
		answer(s.membersStatus[id], users(paged(s.members[id])))
	default:
		answer(http.StatusNotFound, nil)
	}
}

func TestPlaceholderWiringTeamsAndSkip(t *testing.T) {
	defer test.MockVariableValue(&setting.Service.NoReplyAddress, "noreply.example.com")()
	team := func(id int64, permission gitea_sdk.AccessMode, units map[string]string) *gitea_sdk.Team {
		return &gitea_sdk.Team{ID: id, Name: fmt.Sprintf("t%d", id), Permission: permission, UnitsMap: units}
	}
	type result struct {
		records map[string]perm_model.AccessMode // source username to recorded mode
		role    perm_model.AccessMode            // collaboration of user5
	}
	run := func(t *testing.T, s *teamSource, opts base.MigrateOptions, sameApp bool, owner int64) (result, error) {
		require.NoError(t, unittest.PrepareTestDatabase())
		ctx := t.Context()
		require.NoError(t, db.Insert(ctx, &user_model.ExternalLoginUser{ExternalID: "777", UserID: 5, Provider: "gitea"}))
		server := httptest.NewServer(http.HandlerFunc(s.serve))
		defer server.Close()
		if sameApp {
			defer test.MockVariableValue(&setting.AppURL, server.URL+"/")()
		}
		client, err := gitea_sdk.NewClient(server.URL, gitea_sdk.SetHTTPClient(server.Client()), gitea_sdk.SetGiteaVersion("1.22.0"))
		require.NoError(t, err)
		g := slithubUploader(t)
		g.sameApp = sameApp
		if owner != 0 {
			g.repo = unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: owner})
		}
		d := base.NewRetryDownloader(&GiteaDownloader{ctx: ctx, client: client, baseURL: server.URL, repoOwner: "o", repoName: "r", maxPerPage: 1, pagination: true}, 1, 1)
		opts.CloneAddr = server.URL
		if err := slithubPlaceholders(ctx, opts, d, g); err != nil {
			return result{}, err
		}
		res := result{records: map[string]perm_model.AccessMode{}}
		var rows []*slithub_placeholder_model.Membership
		require.NoError(t, db.GetEngine(ctx).Find(&rows))
		for _, row := range rows {
			p := unittest.AssertExistsAndLoadBean(t, &slithub_placeholder_model.Placeholder{ID: row.PlaceholderID})
			res.records[p.SourceUsername] = perm_model.AccessMode(row.AccessMode)
		}
		c := &repo_model.Collaboration{}
		has, err := db.GetEngine(ctx).Where("repo_id = ? AND user_id = 5", g.repo.ID).Get(c)
		require.NoError(t, err)
		if has {
			res.role = c.Mode
		}
		if res.records["user5"] == 0 {
			unittest.AssertNotExistsBean(t, &slithub_placeholder_model.Placeholder{SourceUserID: 5})
		}
		return res, nil
	}
	read, write, admin := perm_model.AccessModeRead, perm_model.AccessModeWrite, perm_model.AccessModeAdmin
	one := func() *teamSource {
		return &teamSource{
			collaborators: map[string]string{"ann": "read"},
			teams:         []*gitea_sdk.Team{team(1, "write", nil)},
			members:       map[int64][]string{1: {"bob"}},
		}
	}

	for _, status := range []int{401, 405, 403} {
		s := one()
		s.teamsStatus = status
		got, err := run(t, s, base.MigrateOptions{}, false, 0)
		require.NoError(t, err)
		assert.Equal(t, map[string]perm_model.AccessMode{"ann": read}, got.records, status)
	}
	s := one()
	s.collabStatus = 401
	got, err := run(t, s, base.MigrateOptions{}, false, 0)
	require.NoError(t, err)
	assert.Empty(t, got.records)

	s = one()
	s.teamsStatus = 500
	_, err = run(t, s, base.MigrateOptions{}, false, 0)
	require.Error(t, err)

	s = &teamSource{
		collaborators: map[string]string{"ann": "read"},
		teams: []*gitea_sdk.Team{
			team(1, "write", nil), team(2, "none", map[string]string{"repo.code": "write"}),
			team(3, "none", map[string]string{"repo.issues": "write"}), team(4, "owner", nil),
		},
		members:       map[int64][]string{1: {"bob"}, 2: {"cid", "linked"}, 3: {"user5"}, 4: {"ann"}},
		membersStatus: map[int64]int{1: 403},
	}
	got, err = run(t, s, base.MigrateOptions{}, false, 0)
	require.NoError(t, err)
	// linked has an external sign-in link to user5: no record and no role
	assert.Equal(t, map[string]perm_model.AccessMode{"ann": admin, "cid": write}, got.records)
	assert.Zero(t, got.role)

	s = &teamSource{teams: []*gitea_sdk.Team{team(1, "write", nil)}, members: map[int64][]string{1: {"bob", "cid"}}} // two pages
	got, err = run(t, s, base.MigrateOptions{}, false, 0)
	require.NoError(t, err)
	assert.Equal(t, map[string]perm_model.AccessMode{"bob": write, "cid": write}, got.records)

	s = &teamSource{teams: []*gitea_sdk.Team{team(1, "write", nil)}, members: map[int64][]string{1: {"user5"}}}
	got, err = run(t, s, base.MigrateOptions{}, true, 0)
	require.NoError(t, err)
	assert.Empty(t, got.records)
	assert.Equal(t, write, got.role)

	for _, c := range []struct {
		opts  base.MigrateOptions
		owner int64
	}{{base.MigrateOptions{SlithubSkipMemberships: true}, 0}, {base.MigrateOptions{Mirror: true}, 0}, {base.MigrateOptions{}, 1}} { // repo 1 is personal
		got, err = run(t, one(), c.opts, false, c.owner)
		require.NoError(t, err)
		assert.Empty(t, got.records)
	}
}
