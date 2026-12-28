// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package snippet

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	slithub_role_model "gitea.dev/models/slithub/role"
	snippet_model "gitea.dev/models/slithub/snippet"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/git/gitrepo"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/translation"
	"gitea.dev/services/mailer"
	sender_service "gitea.dev/services/mailer/sender"
	"gitea.dev/services/slithub/pushrule"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var ghToken = "ghp_" + strings.Repeat("a1", 18)

type mails struct {
	sync.Mutex
	sent []*sender_service.Message
}

func (m *mails) len() int {
	m.Lock()
	defer m.Unlock()
	return len(m.sent)
}

// to are the messages of u.
func (m *mails) to(u *user_model.User) (got []*sender_service.Message) {
	m.Lock()
	defer m.Unlock()
	for _, msg := range m.sent {
		if msg.To == u.EmailTo() {
			got = append(got, msg)
		}
	}
	return got
}

func captureMail(t *testing.T) *mails {
	translation.InitLocales(t.Context())
	m := &mails{}
	t.Cleanup(test.MockVariableValue(&setting.MailService, &setting.Mailer{FromEmail: "noreply@example.com"}))
	t.Cleanup(test.MockVariableValue(&mailer.SendAsync, func(msgs ...*sender_service.Message) {
		m.Lock()
		defer m.Unlock()
		m.sent = append(m.sent, msgs...)
	}))
	return m
}

func findingsOf(t *testing.T, s *snippet_model.Snippet) []*snippet_model.Finding {
	list, _, err := snippet_model.ListFindings(t.Context(), s.ID, 1000)
	require.NoError(t, err)
	slices.Reverse(list) // oldest first
	return list
}

func createWith(t *testing.T, doer *user_model.User, opts CreateOptions) *snippet_model.Snippet {
	if opts.Title == "" {
		opts.Title = "title"
	}
	if opts.Content == "" {
		opts.Content = "clean"
	}
	s, err := Create(t.Context(), doer, opts)
	require.NoError(t, err)
	return s
}

// commit writes a commit that holds files (name, content, ...) over parent, and points ref at it.
func commit(t *testing.T, s *snippet_model.Snippet, ref, parent string, files ...string) string {
	var entries string
	for i := 0; i < len(files); i += 2 {
		entries += "100644 blob " + blob(t, s, files[i+1]) + "\t" + files[i] + "\n"
	}
	return commitTree(t, s, ref, parent, mktree(t, s, entries))
}

func mktree(t *testing.T, s *snippet_model.Snippet, entries string) string {
	tree, _, err := gitcmd.NewCommand("mktree").WithRepo(snippet_model.StorageRepo(s.ID)).WithStdinBytes([]byte(entries)).RunStdString(t.Context())
	require.NoError(t, err)
	return strings.TrimSpace(tree)
}

func commitTree(t *testing.T, s *snippet_model.Snippet, ref, parent, tree string) string {
	repo := snippet_model.StorageRepo(s.ID)
	env := append(os.Environ(), "GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@example.com", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@example.com")
	cmd := gitcmd.NewCommand("commit-tree", "-m", "c").AddDynamicArguments(tree)
	if parent != "" {
		cmd.AddOptionValues("-p", parent)
	}
	out, _, err := cmd.WithRepo(repo).WithEnv(env).RunStdString(t.Context())
	require.NoError(t, err)
	sha := strings.TrimSpace(out)
	gitOut(t, s, gitcmd.NewCommand("update-ref").AddDynamicArguments(ref, sha))
	return sha
}

func tip(t *testing.T, s *snippet_model.Snippet) string {
	return gitOut(t, s, gitcmd.NewCommand("rev-parse", "refs/heads/main"))
}

func tips(t *testing.T, s *snippet_model.Snippet) []string {
	list, err := RefTips(t.Context(), s)
	require.NoError(t, err)
	return list
}

func paths(rows []*snippet_model.Finding) (list []string) {
	for _, r := range rows {
		list = append(list, r.Path)
	}
	return list
}

func failScan() func() {
	return test.MockVariableValue(&scanCommits, func(context.Context, gitrepo.RepositoryFacade, []string, int) ([]pushrule.Finding, error) {
		return nil, errors.New("git failed")
	})
}

func audits(t *testing.T) int64 {
	n, err := db.GetEngine(t.Context()).Count(new(audit_model.Event))
	require.NoError(t, err)
	return n
}

func TestScanOnCreate(t *testing.T) {
	prepare(t)
	sent := captureMail(t)
	doer := load(t, 2)

	before := audits(t)
	clean := createWith(t, doer, CreateOptions{})
	perClean := audits(t) - before
	assert.Empty(t, findingsOf(t, clean))
	assert.Zero(t, sent.len())

	s := createWith(t, doer, CreateOptions{FileName: "leak.txt", Content: "key = " + ghToken})
	assert.Equal(t, perClean, audits(t)-before-perClean, "a finding records no audit event")
	found := findingsOf(t, s)
	require.Len(t, found, 1)
	assert.Equal(t, []string{tip(t, s), "leak.txt", "github_token"}, []string{found[0].CommitSHA, found[0].Path, found[0].Pattern})
	assert.Positive(t, sent.len())

	for name, opts := range map[string]CreateOptions{"description": {Description: "use " + ghToken}, "title": {Title: "t " + ghToken}} {
		found = findingsOf(t, createWith(t, doer, opts))
		require.Len(t, found, 1, name)
		assert.Equal(t, []string{"", "", "github_token"}, []string{found[0].CommitSHA, found[0].Path, found[0].Pattern}, name)
	}

	t.Run("secret_in_file_name", func(t *testing.T) {
		s := createWith(t, doer, CreateOptions{FileName: ghToken, Content: "key = " + ghToken})
		assert.Equal(t, []string{"(redacted)"}, paths(findingsOf(t, s)))
	})

	t.Run("refused", func(t *testing.T) {
		prepare(t)
		level := "public"
		_, err := Create(t.Context(), doer, CreateOptions{Title: "t", Content: ghToken, Visibility: &level})
		require.ErrorIs(t, err, ErrVisibilityLevel)
		assert.Zero(t, rows(t))
		unittest.AssertNotExistsBean(t, &snippet_model.Finding{Pattern: "github_token"})
	})

	t.Run("record_error_fails_create", func(t *testing.T) {
		prepare(t)
		require.NoError(t, unittest.GetXORMEngine().DropTables("slithub_snippet_finding"))
		defer func() { require.NoError(t, unittest.GetXORMEngine().Sync(new(snippet_model.Finding))) }()
		n := sent.len()
		s, err := Create(t.Context(), doer, CreateOptions{Title: "t", Content: ghToken})
		require.Error(t, err)
		assert.Zero(t, rows(t))
		assert.NoDirExists(t, gitrepo.RepoLocalPath(snippet_model.StorageRepo(s.ID)))
		assert.Equal(t, n, sent.len())
	})
}

func TestScanPushed(t *testing.T) {
	prepare(t)
	sent := captureMail(t)
	doer := load(t, 2)
	mainRef := "refs/heads/main"

	s := createWith(t, doer, CreateOptions{})
	before := tips(t, s)
	added := commit(t, s, mainRef, tip(t, s), "config.env", "k="+ghToken)
	commit(t, s, mainRef, added, "clean.txt", "nothing")
	require.NoError(t, ScanNew(t.Context(), doer, s, before))
	found := findingsOf(t, s)
	require.Len(t, found, 1)
	assert.Equal(t, added, found[0].CommitSHA)
	n := sent.len()
	assert.Positive(t, n)
	require.NoError(t, ScanNew(t.Context(), doer, s, tips(t, s)))
	require.NoError(t, ScanNew(t.Context(), doer, s, before)) // the same commits again
	assert.Len(t, findingsOf(t, s), 1)
	assert.Equal(t, n, sent.len(), "stored findings send no mail")

	// one push that updates two refs, one of them a changed file
	before = tips(t, s)
	onMain := commit(t, s, mainRef, tip(t, s), "clean.txt", "changed "+ghToken)
	onBranch := commit(t, s, "refs/heads/other", added, "b.txt", ghToken)
	require.NoError(t, ScanNew(t.Context(), doer, s, before))
	var commits []string
	for _, f := range findingsOf(t, s)[1:] {
		commits = append(commits, f.CommitSHA)
	}
	assert.ElementsMatch(t, []string{onMain, onBranch}, commits)

	t.Run("held_before", func(t *testing.T) {
		s := createWith(t, doer, CreateOptions{})
		commit(t, s, mainRef, tip(t, s), "old.txt", ghToken)
		before := tips(t, s)
		commit(t, s, mainRef, tip(t, s), "new.txt", "nothing")
		require.NoError(t, ScanNew(t.Context(), doer, s, before))
		assert.Empty(t, findingsOf(t, s))
	})

	t.Run("tips_with_tags", func(t *testing.T) {
		s := createWith(t, doer, CreateOptions{})
		id := blob(t, s, ghToken)
		env := append(os.Environ(), "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@example.com")
		for _, cmd := range []*gitcmd.Command{
			gitcmd.NewCommand("tag", "-a", "-m", "c", "on-commit").AddDynamicArguments(tip(t, s)),
			gitcmd.NewCommand("tag", "light-blob").AddDynamicArguments(id),
			gitcmd.NewCommand("tag", "-a", "-m", "b", "on-blob").AddDynamicArguments(id),
		} {
			_, _, err := cmd.WithRepo(snippet_model.StorageRepo(s.ID)).WithEnv(env).RunStdString(t.Context())
			require.NoError(t, err)
		}
		before := tips(t, s)
		require.Len(t, before, 4)
		added := commit(t, s, mainRef, tip(t, s), "a.txt", ghToken)
		require.NoError(t, ScanNew(t.Context(), doer, s, before))
		found := findingsOf(t, s)
		require.Len(t, found, 1)
		assert.Equal(t, added, found[0].CommitSHA)
	})

	t.Run("two_files_one_commit", func(t *testing.T) {
		s := createWith(t, doer, CreateOptions{})
		before := tips(t, s)
		commit(t, s, mainRef, tip(t, s), "a.txt", ghToken, "b.txt", ghToken)
		require.NoError(t, ScanNew(t.Context(), doer, s, before))
		assert.ElementsMatch(t, []string{"a.txt", "b.txt"}, paths(findingsOf(t, s)))
	})

	t.Run("secret_in_file_name", func(t *testing.T) {
		s := createWith(t, doer, CreateOptions{})
		before := tips(t, s)
		commit(t, s, mainRef, tip(t, s), ghToken, ghToken)
		require.NoError(t, ScanNew(t.Context(), doer, s, before))
		assert.Equal(t, []string{"(redacted)"}, paths(findingsOf(t, s)))
	})

	t.Run("invalid_utf8_path", func(t *testing.T) {
		s := createWith(t, doer, CreateOptions{})
		before := tips(t, s)
		commit(t, s, mainRef, tip(t, s), "a\xff", ghToken, "b.txt", ghToken)
		require.NoError(t, ScanNew(t.Context(), doer, s, before))
		assert.ElementsMatch(t, []string{"a\uFFFD", "b.txt"}, paths(findingsOf(t, s)))
	})

	t.Run("long_path", func(t *testing.T) {
		s := createWith(t, doer, CreateOptions{})
		before := tips(t, s)
		tree := mktree(t, s, "100644 blob "+blob(t, s, ghToken)+"\tleak.txt\n")
		for range 2 {
			tree = mktree(t, s, "040000 tree "+tree+"\t"+strings.Repeat("d", maxPathBytes/2+100)+"\n")
		}
		commitTree(t, s, mainRef, tip(t, s), tree)
		require.NoError(t, ScanNew(t.Context(), doer, s, before))
		found := findingsOf(t, s)
		require.Len(t, found, 1)
		assert.Len(t, found[0].Path, maxPathBytes)
	})

	t.Run("push_max", func(t *testing.T) {
		defer registry.Replace(nil)
		registry.Replace([]registry.Value{{Key: registry.KeySecretAlertsPushMax, ScopeKind: registry.ScopeInstance, Value: int64(1)}})
		s := createWith(t, doer, CreateOptions{})
		before := tips(t, s)
		commit(t, s, mainRef, tip(t, s), "a.txt", ghToken, "b.txt", ghToken)
		require.NoError(t, ScanNew(t.Context(), doer, s, before))
		assert.Len(t, findingsOf(t, s), 1)
	})

	t.Run("scan_error", func(t *testing.T) {
		s := createWith(t, doer, CreateOptions{})
		before := tips(t, s)
		commit(t, s, mainRef, tip(t, s), "a.txt", ghToken)
		n := sent.len()
		defer failScan()()
		require.ErrorContains(t, ScanNew(t.Context(), doer, s, before), "git failed")
		assert.Empty(t, findingsOf(t, s))
		assert.Equal(t, n, sent.len())
	})
}

func TestScanNewConcurrent(t *testing.T) {
	prepare(t)
	sent := captureMail(t)
	doer := load(t, 2)
	for range 5 {
		s := createWith(t, doer, CreateOptions{})
		before := tips(t, s)
		commit(t, s, "refs/heads/main", tip(t, s), "a.txt", ghToken)
		n := len(sent.to(doer))
		var wg sync.WaitGroup
		start := make(chan struct{})
		errs := make([]error, 6)
		for i := range errs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				errs[i] = ScanNew(context.Background(), doer, s, before)
			}()
		}
		close(start)
		wg.Wait()
		for _, err := range errs {
			require.NoError(t, err)
		}
		assert.Len(t, findingsOf(t, s), 1)
		assert.Len(t, sent.to(doer), n+1)
	}
}

func TestScanOnFork(t *testing.T) {
	prepare(t)
	sent := captureMail(t)
	owner, forker := load(t, 2), load(t, 4)
	src := createWith(t, owner, CreateOptions{Content: ghToken, Description: ghToken, Visibility: new(snippet_model.Internal)})
	require.Len(t, findingsOf(t, src), 2)

	fork, err := Fork(t.Context(), forker, src)
	require.NoError(t, err)
	found := findingsOf(t, fork)
	require.Len(t, found, 2)
	assert.Equal(t, []string{"", tip(t, src)}, []string{found[0].CommitSHA, found[1].CommitSHA})
	assert.Len(t, findingsOf(t, src), 2)
	assert.Len(t, sent.to(forker), 1)

	t.Run("client_gone", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		defer test.MockVariableValue(&scanCommits, func(scanCtx context.Context, _ gitrepo.RepositoryFacade, _ []string, _ int) ([]pushrule.Finding, error) {
			cancel()
			assert.NoError(t, scanCtx.Err(), "the scan of a fork outlives the request")
			return nil, nil
		})()
		_, err := Fork(ctx, forker, src)
		require.NoError(t, err)
		assert.Error(t, ctx.Err(), "the scan ran")
	})

	t.Run("meta_kept_when_scan_fails", func(t *testing.T) {
		defer failScan()()
		fork, err := Fork(t.Context(), forker, src)
		require.NoError(t, err)
		found := findingsOf(t, fork)
		require.Len(t, found, 1)
		assert.Equal(t, []string{"", ""}, []string{found[0].CommitSHA, found[0].Path})
		assert.Len(t, sent.to(forker), 3)
	})
}

func TestListFindingsOwnerOnly(t *testing.T) {
	prepare(t)
	owner := load(t, 2)
	s := createWith(t, owner, CreateOptions{Content: ghToken})
	list, total, err := ListFindings(t.Context(), owner, s)
	require.NoError(t, err)
	assert.Len(t, list, 1)
	assert.EqualValues(t, 1, total)
	for _, doer := range []*user_model.User{load(t, 4), load(t, 1), nil} {
		list, total, err = ListFindings(t.Context(), doer, s)
		require.NoError(t, err)
		assert.Empty(t, list)
		assert.Zero(t, total)
	}
}

func setUser(t *testing.T, id int64, cols string, u *user_model.User) {
	_, err := db.GetEngine(t.Context()).ID(id).Cols(cols).Update(u)
	require.NoError(t, err)
}

func securityManager(t *testing.T, id int64) {
	require.NoError(t, db.Insert(t.Context(), &slithub_role_model.Assignment{TargetType: slithub_role_model.ScopeInstance,
		PrincipalType: slithub_role_model.PrincipalUser, PrincipalID: id, RoleKey: slithub_role_model.KeySecurityManager}))
}

func TestSecurityContacts(t *testing.T) {
	prepare(t)
	setUser(t, 5, "is_admin", &user_model.User{IsAdmin: true})
	setUser(t, 8, "is_admin,is_active", &user_model.User{IsAdmin: true, IsActive: false})
	setUser(t, 9, "is_admin,prohibit_login", &user_model.User{IsAdmin: true, ProhibitLogin: true})
	setUser(t, 10, "is_admin,type", &user_model.User{IsAdmin: true, Type: user_model.UserTypeBot})
	setUser(t, 2, "is_admin", &user_model.User{IsAdmin: true})
	securityManager(t, 4)
	securityManager(t, 5) // already an administrator
	securityManager(t, 2) // the owner
	contacts, err := securityContacts(t.Context(), load(t, 2))
	require.NoError(t, err)
	var ids []int64
	for _, u := range contacts {
		ids = append(ids, u.ID)
	}
	assert.ElementsMatch(t, []int64{1, 4, 5}, ids)
}

func TestNotifyMails(t *testing.T) {
	prepare(t)
	sent := captureMail(t)
	owner, admin, manager := load(t, 2), load(t, 1), load(t, 4)
	securityManager(t, manager.ID)

	createWith(t, owner, CreateOptions{})
	assert.Zero(t, sent.len(), "no new finding, no mail")

	s := createWith(t, owner, CreateOptions{Title: "the title", Description: ghToken, FileName: "leak.txt", Content: ghToken})
	url := setting.AppURL + "-/snippets/" + s.Slug
	short := tip(t, s)[:10]
	require.Len(t, sent.to(owner), 1)
	mail := sent.to(owner)[0]
	assert.Equal(t, "Secret detected in your snippet", mail.Subject)
	for _, line := range []string{"Snippet: ", url, "Owner: " + owner.Name, "github_token in leak.txt (commit " + short + ")", "github_token in the title or description", "<p>Hi <b>"} {
		assert.Contains(t, mail.Body, line)
	}
	assert.NotContains(t, mail.Body, ghToken)
	for _, u := range []*user_model.User{admin, manager} {
		require.Len(t, sent.to(u), 1)
		mail := sent.to(u)[0]
		assert.Equal(t, "Secret detected in a snippet of "+owner.Name, mail.Subject)
		for _, line := range []string{url, "Owner: " + owner.Name, "github_token (commit " + short + ")", "github_token (title or description)", "<p>Hi <b>"} {
			assert.Contains(t, mail.Body, line)
		}
		for _, hidden := range []string{ghToken, "leak.txt", "the title"} {
			assert.NotContains(t, mail.Subject+mail.Body, hidden)
		}
	}

	t.Run("client_gone", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		n := len(sent.to(admin))
		notify(ctx, s, owner, findingsOf(t, s))
		assert.Len(t, sent.to(admin), n+1)
	})

	t.Run("owner_is_admin", func(t *testing.T) {
		n := len(sent.to(admin))
		createWith(t, admin, CreateOptions{Content: ghToken})
		require.Len(t, sent.to(admin), n+1)
		assert.Equal(t, "Secret detected in your snippet", sent.to(admin)[n].Subject)
	})

	t.Run("secret_in_file_name", func(t *testing.T) {
		n := sent.len()
		createWith(t, owner, CreateOptions{FileName: ghToken, Content: ghToken})
		require.Greater(t, sent.len(), n)
		for _, mail := range sent.sent[n:] {
			assert.NotContains(t, mail.Subject+mail.Body, ghToken)
		}
		assert.Contains(t, sent.to(owner)[len(sent.to(owner))-1].Body, "(redacted)")
	})

	t.Run("no_mail_service", func(t *testing.T) {
		defer test.MockVariableValue(&setting.MailService, nil)()
		n := sent.len()
		s := createWith(t, owner, CreateOptions{Content: ghToken})
		assert.Len(t, findingsOf(t, s), 1)
		assert.Equal(t, n, sent.len())
	})
}

func TestSecurityContactsPublicDisallowed(t *testing.T) {
	prepare(t)
	defer test.MockVariableValue(&setting.Service.AllowedUserVisibilityModesSlice, setting.AllowedVisibility{false, true, true})()
	contacts, err := securityContacts(t.Context(), load(t, 2))
	require.NoError(t, err)
	var ids []int64
	for _, u := range contacts {
		ids = append(ids, u.ID)
	}
	assert.Contains(t, ids, int64(1)) // the administrator stored as public
}
