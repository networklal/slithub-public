// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package importer

import (
	"strings"
	"testing"
	"unicode/utf8"

	admin_model "gitea.dev/models/admin"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	base "gitea.dev/modules/migration"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/translation"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

func off(t *testing.T, key string) {
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyImportEnabled(key), Value: false}})
	t.Cleanup(func() { registry.Replace(nil) })
}

func TestSourceKey(t *testing.T) {
	for _, key := range registry.ImportSources {
		assert.Equal(t, key, SourceKey(key))
	}
	assert.Equal(t, "github", SourceKey("GitHub"))
	assert.Equal(t, "bitbucketcloud", SourceKey("BitbucketCloud"))
	assert.Equal(t, "git", SourceKey("nosuchhost"))
	assert.Equal(t, "git", SourceKey(""))
	want := map[int]string{0: "git", 1: "git", 2: "github", 3: "gitea", 4: "gitlab", 5: "gogs", 6: "onedev", 7: "gitbucket", 8: "codebase", 9: "codecommit", 99: "git"}
	for n, key := range want {
		assert.Equal(t, key, SourceKey(structs.GitServiceType(n).Name()), n)
	}
}

// the clone address is asserted after the two functions that build it (A-422)
func TestCredentials(t *testing.T) {
	address := func(key, user, password, token string) string {
		u, p, tok := Credentials(key, user, password, token)
		out, err := base.NullDownloader{}.FormatCloneURL(base.MigrateOptions{AuthUsername: u, AuthPassword: p, AuthToken: tok}, "https://h.example/r.git")
		require.NoError(t, err)
		return out
	}
	for _, key := range []string{"bitbucketserver", "bitbucketcloud"} {
		assert.Equal(t, "https://x-token-auth:tk@h.example/r.git", address(key, "", "", "tk"))
		assert.Equal(t, "https://bob:tk@h.example/r.git", address(key, "bob", "", "tk"))
		assert.Equal(t, "https://bob:pw@h.example/r.git", address(key, "bob", "pw", "tk"))
	}
	for _, key := range []string{"git", "gitea", "github"} {
		u, p, tok := Credentials(key, "", "", "tk")
		assert.Equal(t, []string{"", "", "tk"}, []string{u, p, tok}, key)
	}
}

func TestOriginalURL(t *testing.T) {
	for in, want := range map[string]string{
		"http://u:secret@h.example/x.git":     "http://h.example/x.git",
		"http://u@h.example/x.git":            "http://h.example/x.git",
		"http://h.example/x.git":              "http://h.example/x.git",
		"https://u:secret@h.example/x?ref=a":  "https://h.example/x?ref=a",
		"/srv/my repo":                        "/srv/my repo",
		"  http://u:secret@h.example/x.git  ": "http://h.example/x.git",
	} {
		assert.Equal(t, want, OriginalURL(in), in)
	}
	assert.NotContains(t, OriginalURL("http://u:secret@h.example/%zz"), "secret")
}

func TestCheckStart(t *testing.T) {
	for _, key := range registry.ImportSources {
		assert.NoError(t, CheckStart(key), key)
	}
	for _, key := range []string{"", "nosuchhost", "fogbugz"} {
		assert.ErrorContains(t, CheckStart(key), "rule import.source", key)
		assert.False(t, Enabled(key))
	}
	off(t, "git")
	assert.EqualError(t, CheckStart("git"), "rule import.git_enabled: the Repository URL importer is turned off by the site administrator")
	assert.NoError(t, CheckStart("gitea"))
}

func TestOfferedAndMatrix(t *testing.T) {
	var keys, groups, built []string
	for _, r := range Matrix() {
		keys, groups = append(keys, r.Key), append(groups, r.Group)
		if r.Builtin {
			built = append(built, r.Key)
		}
		assert.Equal(t, r.Key != "git" && r.Key != "bitbucketserver" && r.Key != "bitbucketcloud" && r.Key != "manifest" && r.Group != "legacy", r.Mapping, r.Key)
	}
	assert.Equal(t, []string{"github", "gitea", "gitlab", "gogs", "onedev", "gitbucket", "codebase", "codecommit", "git", "bitbucketserver", "bitbucketcloud", "fogbugz", "jira", "manifest", "csv", "subversion", "mercurial", "tfvc"}, keys)
	assert.Equal(t, []string{"hosts", "hosts", "hosts", "hosts", "hosts", "hosts", "hosts", "hosts", "url", "url", "url", "trackers", "trackers", "trackers", "trackers", "legacy", "legacy", "legacy"}, groups)
	assert.Equal(t, registry.ImportSources, built)

	off(t, "github")
	assert.Equal(t, []structs.GitServiceType{structs.GiteaService}, Offered([]structs.GitServiceType{structs.GithubService, structs.GiteaService}))
	rows := Matrix()
	assert.Len(t, rows, 17)
	for _, r := range rows {
		assert.NotContains(t, r.Title, "GitHub")
	}
}

func TestStatus(t *testing.T) {
	doer, other := &user_model.User{ID: 1}, &user_model.User{ID: 2}
	locale := translation.MockLocale{}
	task := func(s structs.TaskStatus, message string) *admin_model.Task {
		return &admin_model.Task{DoerID: 1, Status: s, Message: message, StartTime: 1000, EndTime: 2000}
	}
	for state, c := range map[structs.TaskStatus]struct {
		name           string
		started, ended bool
	}{
		structs.TaskStatusQueued:   {"queued", false, false},
		structs.TaskStatusRunning:  {"running", true, false},
		structs.TaskStatusFinished: {"finished", true, true},
		structs.TaskStatusFailed:   {"failed", true, true},
		structs.TaskStatusStopped:  {"cancelled", true, true},
	} {
		got := taskStatus(task(state, ""), doer, false, locale)
		assert.Equal(t, c.name, got.Status)
		assert.Equal(t, c.started, got.StartedAt != nil, c.name)
		assert.Equal(t, c.ended, got.FinishedAt != nil, c.name)
		if c.started {
			assert.Equal(t, "UTC", got.StartedAt.Location().String())
		}
	}
	zero := taskStatus(&admin_model.Task{Status: structs.TaskStatusFinished}, nil, false, locale)
	assert.Nil(t, zero.StartedAt)
	assert.Nil(t, zero.FinishedAt)

	failed := task(structs.TaskStatusFailed, "boom https://u:secret@h.example/x.git")
	for name, got := range map[string]string{
		"requester": taskStatus(failed, doer, false, locale).Message,
		"admin":     taskStatus(failed, other, true, locale).Message,
	} {
		assert.Contains(t, got, "boom", name)
		assert.NotContains(t, got, "secret", name)
	}
	for _, u := range []*user_model.User{other, nil} {
		assert.Equal(t, "repo.migrate.migrating_failed_no_addr", taskStatus(failed, u, false, locale).Message)
	}
	long := strings.Repeat("é", 5000)
	assert.Equal(t, maxMessageRunes, utf8.RuneCountInString(taskStatus(task(structs.TaskStatusFailed, long), doer, false, locale).Message))
	assert.Empty(t, taskStatus(task(structs.TaskStatusFinished, "progress"), doer, false, locale).Message)

	got := taskStatus(task(structs.TaskStatusRunning, `{"Format":"repo.migrate.migrating_git"}`), doer, false, locale)
	assert.Equal(t, "repo.migrate.migrating_git", got.Message)
}

func TestMailData(t *testing.T) {
	task := func(s structs.TaskStatus) *admin_model.Task {
		out := &admin_model.Task{Status: s, Message: "no https://u:secret@h.example/x.git", PayloadContent: `{"mirror":true,"clone_addr_encrypted":"enc"}`}
		out.Owner = &user_model.User{Name: "o"}
		out.Repo = repoNamed("n")
		return out
	}
	// a web-form pull mirror is a task with Mirror set and mails like an import
	key, data, ok := mailData(task(structs.TaskStatusFinished))
	assert.True(t, ok)
	assert.Equal(t, "slithub.mail.import_finished", key)
	assert.Equal(t, map[string]any{"Name": "o/n", "SubjectArg": "o/n"}, data)
	for _, s := range []structs.TaskStatus{structs.TaskStatusFailed, structs.TaskStatusStopped} {
		key, data, ok = mailData(task(s))
		assert.True(t, ok)
		assert.Equal(t, "slithub.mail.import_failed", key)
		assert.NotContains(t, data["Message"], "secret")
	}
	big := task(structs.TaskStatusFailed)
	big.Message = strings.Repeat("é", 5000)
	_, data, _ = mailData(big)
	assert.Equal(t, maxMessageRunes, utf8.RuneCountInString(data["Message"].(string)))
	for _, s := range []structs.TaskStatus{structs.TaskStatusQueued, structs.TaskStatusRunning} {
		_, _, ok = mailData(task(s))
		assert.False(t, ok)
	}
}

func TestCheckRetry(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	repoID := int64(9000)
	check := func(s structs.TaskStatus, payload string) error {
		repoID++
		require.NoError(t, db.Insert(t.Context(), &admin_model.Task{Type: structs.TaskTypeMigrateRepo, RepoID: repoID, Status: s, PayloadContent: payload, EndTime: timeutil.TimeStampNow()}))
		return CheckRetry(t.Context(), repoID)
	}
	payload := `{"GitServiceType":3}`
	for _, s := range []structs.TaskStatus{structs.TaskStatusFailed, structs.TaskStatusStopped, structs.TaskStatusQueued, structs.TaskStatusRunning} {
		assert.NoError(t, check(s, payload), s)
	}
	assert.Error(t, check(structs.TaskStatusFinished, payload))
	assert.Error(t, check(structs.TaskStatusFailed, "x"))
	assert.Error(t, CheckRetry(t.Context(), 424242), "no task")
	off(t, "gitea")
	assert.ErrorContains(t, check(structs.TaskStatusFailed, payload), "rule import.gitea_enabled")
}

func repoNamed(name string) *repo_model.Repository { return &repo_model.Repository{Name: name} }
