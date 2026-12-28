// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package cargoindex

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	repodeletion_model "gitea.dev/models/slithub/repodeletion"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git/gitrepo"
	"gitea.dev/modules/json"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/contenthost"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/system"
	"gitea.dev/modules/test"
	cargo_service "gitea.dev/services/packages/cargo"
	repo_service "gitea.dev/services/repository"
	files_service "gitea.dev/services/repository/files"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	mainURL = "https://example.test/"
	regURL  = "https://registry.example.test/"
)

var (
	scheduler = &user_model.User{ID: -1, Name: "(Cron)"}
	admin     = &user_model.User{ID: 1, Name: "user1", IsAdmin: true}
)

func setSwitch(on bool, at int64) {
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeySecuritySubdomainIsolation, Value: on, UpdatedUnix: at}})
}

func prepare(t *testing.T) {
	unittest.PrepareTestEnv(t)
	require.NoError(t, system.Init())
	t.Cleanup(test.MockVariableValue(&setting.AppDomain, "example.test"))
	t.Cleanup(test.MockVariableValue(&setting.AppURL, mainURL))
	t.Cleanup(func() { registry.Replace(nil) })
}

func hooksDir(repo *repo_model.Repository) string {
	return filepath.Join(gitrepo.RepoLocalPath(repo), "hooks")
}

// newRepo creates the _cargo-index repository of a user without server hooks: a unit test has no hook binary.
func newRepo(t *testing.T, uid int64) *repo_model.Repository {
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: uid})
	repo, err := repo_service.CreateRepositoryDirectly(t.Context(), owner, owner, repo_service.CreateRepoOptions{Name: cargo_service.IndexRepositoryName}, true)
	require.NoError(t, err)
	require.NoError(t, os.RemoveAll(hooksDir(repo)))
	return repo
}

// write commits config.json with the two addresses; base is what stands before "api/packages/".
func write(t *testing.T, repo *repo_model.Repository, dlBase, apiBase string) {
	ctx := t.Context()
	require.NoError(t, repo.LoadOwner(ctx))
	tmp, err := files_service.NewTemporaryUploadRepository(repo)
	require.NoError(t, err)
	defer tmp.Close()
	require.NoError(t, tmp.Init(ctx, repo.ObjectFormatName))
	content, err := json.Marshal(&cargo_service.Config{
		DownloadURL: dlBase + "api/packages/o/cargo/api/v1/crates", APIURL: apiBase + "api/packages/o/cargo",
	})
	require.NoError(t, err)
	hash, err := tmp.HashObjectAndWrite(ctx, strings.NewReader(string(content)))
	require.NoError(t, err)
	require.NoError(t, tmp.AddObjectToIndex(ctx, "100644", hash, cargo_service.ConfigFileName))
	tree, err := tmp.WriteTree(ctx)
	require.NoError(t, err)
	commit, err := tmp.CommitTree(ctx, &files_service.CommitTreeUserOptions{TreeHash: tree, CommitMessage: "config", DoerUser: repo.Owner})
	require.NoError(t, err)
	require.NoError(t, tmp.Push(ctx, repo.Owner, commit, repo.DefaultBranch, true))
}

func index(t *testing.T, uid int64, base string) *repo_model.Repository {
	repo := newRepo(t, uid)
	write(t, repo, base, base)
	return repo
}

func stored(t *testing.T, repo *repo_model.Repository) *cargo_service.Config {
	config, err := readConfig(t.Context(), repo)
	require.NoError(t, err)
	require.NotNil(t, config)
	return config
}

func assertAt(t *testing.T, repo *repo_model.Repository, base string) {
	t.Helper()
	config := stored(t, repo)
	assert.True(t, strings.HasPrefix(config.DownloadURL, base+"api/packages/"), config.DownloadURL)
	assert.True(t, strings.HasPrefix(config.APIURL, base+"api/packages/"), config.APIURL)
}

func events(t *testing.T) int64 {
	n, err := db.GetEngine(t.Context()).Where("action = ?", ActionRewrite).Count(new(audit_model.Event))
	require.NoError(t, err)
	return n
}

func last(t *testing.T) *State {
	state, err := Last(t.Context())
	require.NoError(t, err)
	return state
}

func TestRunDueRewritesAndReturns(t *testing.T) {
	prepare(t)
	repo := index(t, 2, mainURL)

	setSwitch(true, 1)
	require.NoError(t, RunDue(t.Context(), scheduler))
	assertAt(t, repo, regURL)
	assert.Equal(t, 1, last(t).Updated)
	assert.EqualValues(t, 1, events(t))

	setSwitch(false, 2)
	require.NoError(t, RunDue(t.Context(), scheduler))
	assertAt(t, repo, mainURL)
	assert.Equal(t, regURL, last(t).Previous)
	assert.EqualValues(t, 2, events(t))
}

func TestRunDueSkipsWhenUnchanged(t *testing.T) {
	prepare(t)
	setSwitch(true, 1)
	require.NoError(t, RunDue(t.Context(), scheduler))
	repo := index(t, 2, mainURL)
	require.NoError(t, RunDue(t.Context(), scheduler))
	require.NoError(t, RunDue(t.Context(), nil))
	assertAt(t, repo, mainURL)
}

func TestRunDueSwitchOffAndOnBetweenRuns(t *testing.T) {
	prepare(t)
	setSwitch(true, 1)
	require.NoError(t, RunDue(t.Context(), scheduler))
	repo := index(t, 2, mainURL) // created while the switch was off
	setSwitch(true, 3)
	require.NoError(t, RunDue(t.Context(), scheduler))
	assertAt(t, repo, regURL)
}

func TestRunDueSkipsForeignRepository(t *testing.T) {
	prepare(t)
	empty := newRepo(t, 2)
	foreign := newRepo(t, 4)
	write(t, foreign, "https://mirror.example/", mainURL)
	foreignAPI := newRepo(t, 5)
	write(t, foreignAPI, mainURL, "https://mirror.example/")
	before := []*cargo_service.Config{stored(t, foreign), stored(t, foreignAPI)}

	for at, on := range []bool{true, false} {
		setSwitch(on, int64(at+1))
		require.NoError(t, RunDue(t.Context(), scheduler))
		assert.Equal(t, before, []*cargo_service.Config{stored(t, foreign), stored(t, foreignAPI)})
		config, err := readConfig(t.Context(), empty)
		require.NoError(t, err)
		assert.Nil(t, config)
		assert.Zero(t, last(t).FailedCount)
	}
	assert.Zero(t, events(t))
}

func TestRunDueFirstRunOffWritesNothing(t *testing.T) {
	prepare(t)
	own := index(t, 2, mainURL)
	foreign := index(t, 4, "https://mirror.example/")
	renamed := newRepo(t, 5)
	write(t, renamed, mainURL, mainURL) // the path names "o", not the present owner
	before := []*cargo_service.Config{stored(t, own), stored(t, foreign), stored(t, renamed)}

	require.NoError(t, RunDue(t.Context(), scheduler))
	assert.Equal(t, before, []*cargo_service.Config{stored(t, own), stored(t, foreign), stored(t, renamed)})
	assert.Zero(t, events(t))
	assert.Equal(t, mainURL, last(t).URL)
}

func TestRunDueStopsWhenSwitchChanges(t *testing.T) {
	prepare(t)
	first, second := index(t, 2, mainURL), index(t, 4, mainURL)
	calls := 0
	restore := test.MockVariableValue(&registryState, func() (string, int64) {
		calls++
		if calls == 2 { // off and on again while the first repository was written
			setSwitch(false, 2)
			setSwitch(true, 3)
		}
		return contenthost.RegistryState()
	})
	setSwitch(true, 1)
	require.NoError(t, RunDue(t.Context(), scheduler))
	restore()
	assert.Empty(t, last(t).URL)
	assertAt(t, second, mainURL)

	require.NoError(t, RunDue(t.Context(), scheduler))
	assertAt(t, first, regURL)
	assertAt(t, second, regURL)
}

// an archived repository and one pending deletion are read-only: a task writes nothing to them
func TestRunDueSkipsReadOnlyRepository(t *testing.T) {
	prepare(t)
	archived, pending := index(t, 2, mainURL), index(t, 4, mainURL)
	require.NoError(t, repo_model.SetArchiveRepoState(t.Context(), archived, true))
	require.NoError(t, db.Insert(t.Context(), &repodeletion_model.RepoDeletion{RepoID: pending.ID, DeletedBy: 1, DeletedUnix: 1, DueUnix: 2}))

	setSwitch(true, 1)
	for _, doer := range []*user_model.User{scheduler, admin} {
		require.NoError(t, RunDue(t.Context(), doer))
		assertAt(t, archived, mainURL)
		assertAt(t, pending, mainURL)
		assert.Zero(t, last(t).Updated)
		assert.Zero(t, last(t).FailedCount)
	}
	assert.Equal(t, regURL, last(t).URL)
	assert.Zero(t, events(t))
}

// refuse makes every push to repo fail; the returned function allows them again.
func refuse(t *testing.T, repo *repo_model.Repository) func() {
	require.NoError(t, os.MkdirAll(hooksDir(repo), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(hooksDir(repo), "pre-receive"), []byte("#!/bin/sh\nexit 1\n"), 0o755))
	return func() { require.NoError(t, os.RemoveAll(hooksDir(repo))) }
}

func TestRunDueFailureKeepsOthers(t *testing.T) {
	prepare(t)
	refused := index(t, 2, mainURL)
	good := index(t, 4, mainURL)
	require.NoError(t, db.Insert(t.Context(), &repo_model.Repository{
		OwnerID: 5, OwnerName: "user5", Name: cargo_service.IndexRepositoryName, LowerName: cargo_service.IndexRepositoryName, DefaultBranch: "master",
	}))
	refuse(t, refused)

	setSwitch(true, 1)
	assert.Error(t, RunDue(t.Context(), scheduler))
	assertAt(t, good, regURL)
	assertAt(t, refused, mainURL)
	state := last(t)
	assert.Equal(t, 1, state.Updated)
	assert.Equal(t, 2, state.FailedCount)
	assert.ElementsMatch(t, []string{"user2/_cargo-index", "user5/_cargo-index"}, state.Failed)
	assert.Equal(t, regURL, state.URL)
	assert.EqualValues(t, 1, events(t))
	require.NoError(t, RunDue(t.Context(), scheduler), "the next tick does not try again")
}

func TestRunDueAdministratorRetries(t *testing.T) {
	prepare(t)
	repo := index(t, 2, mainURL)
	require.NoError(t, RunDue(t.Context(), scheduler))
	const newURL = "https://git.example.test/"
	t.Cleanup(test.MockVariableValue(&setting.AppURL, newURL))
	allow := refuse(t, repo)
	assert.Error(t, RunDue(t.Context(), scheduler))
	allow()
	require.NoError(t, RunDue(t.Context(), scheduler))
	assertAt(t, repo, mainURL)
	require.NoError(t, RunDue(t.Context(), admin))
	assertAt(t, repo, newURL)
}
