// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package erasure

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	erasure_model "gitea.dev/models/slithub/erasure"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/structs"
	slithub_audit "gitea.dev/services/slithub/audit"
	user_service "gitea.dev/services/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The twenty-slice test debt of S5 (contract X8b 4.17 part K; cases of C2 section 6).

func lastRequest(t *testing.T) *erasure_model.Request {
	var r erasure_model.Request
	has, err := db.GetEngine(t.Context()).Desc("id").Get(&r)
	require.NoError(t, err)
	require.True(t, has)
	return &r
}

func hasStep(r *erasure_model.Request, name string) bool {
	for _, s := range r.GetReport().Irreversible {
		if s.Step == name {
			return true
		}
	}
	return false
}

// TestPurgeFailureCancel: a purge that disabled the account and then failed is irreversible in part; Cancel restores
// prohibit_login only (A-41 supersedes the C2 list of restored flags), asks for a password reset, and a new password works.
func TestPurgeFailureCancel(t *testing.T) {
	admin := prepare(t)
	u := newUser(t, "purgefail1")
	u.IsAdmin, u.MaxRepoCreation = true, 5 // user 1 stays an administrator, so u is not the last one
	require.NoError(t, user_model.UpdateUserCols(t.Context(), u, "is_admin", "max_repo_creation"))
	require.NoError(t, organization.AddOrgUser(t.Context(), 3, u.ID))

	restore := func() func() {
		prev := deleteUser
		deleteUser = func(ctx context.Context, u *user_model.User, _ bool) error {
			// upstream's purge prework (services/user/user.go DeleteUser), then a failure
			if err := user_model.UpdateUserCols(ctx, &user_model.User{ID: u.ID, IsActive: false, IsRestricted: true, IsAdmin: false, ProhibitLogin: true},
				"is_active", "is_restricted", "is_admin", "prohibit_login", "max_repo_creation", "passwd", "salt", "passwd_hash_algo"); err != nil {
				return err
			}
			return errors.New("injected after the purge prework")
		}
		return func() { deleteUser = prev }
	}()
	err := SubmitDelete(t.Context(), admin, u, true)
	restore()
	require.Error(t, err)
	r := lastRequest(t)
	assert.Equal(t, erasure_model.StateFailed, r.State)
	assert.True(t, hasStep(r, "memberships_removed"))
	assert.True(t, hasStep(r, "password_blanked"))
	assert.False(t, hasStep(r, "account_deleted"))

	c, err := Cancel(t.Context(), admin, r.ID)
	require.NoError(t, err)
	assert.Equal(t, erasure_model.StateCancelled, c.State)
	assert.True(t, c.GetReport().PasswordResetRequired)
	got := reload(t, u.ID)
	assert.False(t, got.ProhibitLogin)
	assert.False(t, got.IsAdmin, "A-41: Cancel never writes is_admin")

	// secret-scan:fixture
	const newPassword = "Password2!y"
	require.NoError(t, user_service.UpdateAuth(t.Context(), got, &user_service.UpdateAuthOptions{Password: optional.Some(newPassword), MustChangePassword: optional.Some(true)}))
	assert.True(t, reload(t, u.ID).ValidatePassword(newPassword))
}

// TestPostCommitError: upstream's post-commit work failing after the account transaction committed is a warning of a
// done request; a step-4 failure after the deletion leaves a failed request that cannot be cancelled.
func TestPostCommitError(t *testing.T) {
	admin := prepare(t)
	u := newUser(t, "postcommit1")
	restore := func() func() {
		prev := deleteUser
		deleteUser = func(ctx context.Context, u *user_model.User, purge bool) error {
			if err := user_service.DeleteUser(ctx, u, purge); err != nil {
				return err
			}
			return errors.New("rewriting authorized_keys failed")
		}
		return func() { deleteUser = prev }
	}()
	err := SubmitDelete(t.Context(), admin, u, false)
	restore()
	require.NoError(t, err)
	r := lastRequest(t)
	require.Equal(t, erasure_model.StateDone, r.State, r.Failure)
	rep := r.GetReport()
	assert.True(t, rep.AccountDeleted)
	require.Len(t, rep.Warnings, 1)
	assert.True(t, strings.HasPrefix(rep.Warnings[0], "authorized_keys:"), rep.Warnings[0])

	// erase: the context ends right after the deletion, so step 4 fails
	v := newUser(t, "postcommit2")
	sub, err := Submit(t.Context(), admin, SubmitOptions{Kind: "erase", UserID: v.ID})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	restore = func() func() {
		prev := deleteUser
		deleteUser = func(c context.Context, u *user_model.User, purge bool) error {
			err := user_service.DeleteUser(c, u, purge)
			cancel()
			return err
		}
		return func() { deleteUser = prev }
	}()
	_ = RunDue(ctx, user_model.NewGhostUser())
	restore()
	got, err := erasure_model.GetByID(t.Context(), sub.ID)
	require.NoError(t, err)
	assert.Equal(t, erasure_model.StateFailed, got.State)
	assert.True(t, hasStep(got, "account_deleted"))
	_, err = Cancel(t.Context(), admin, sub.ID)
	assert.Equal(t, http.StatusConflict, RefusalStatus(err))
	assert.True(t, strings.HasPrefix(err.Error(), "rule state"), err.Error())
}

type importedFixture struct {
	issue, otherHost, otherType, placeholder *issues_model.Issue
	release                                  *repo_model.Release
	comment                                  *issues_model.Comment
	review                                   *issues_model.Review
	reaction                                 *issues_model.Reaction
}

const importedAuthor = int64(4711)

func importedRepo(t *testing.T, name string, typ structs.GitServiceType, url string) *repo_model.Repository {
	r := &repo_model.Repository{OwnerID: 2, OwnerName: "user2", Name: name, LowerName: name, OriginalServiceType: typ, OriginalURL: url}
	require.NoError(t, db.Insert(t.Context(), r))
	return r
}

func importedIssue(t *testing.T, repoID, index int64, author string, authorID int64) *issues_model.Issue {
	i := &issues_model.Issue{RepoID: repoID, Index: index, PosterID: user_model.GhostUserID, Title: "imported", OriginalAuthor: author, OriginalAuthorID: authorID}
	require.NoError(t, db.Insert(t.Context(), i))
	return i
}

func newImportedFixture(t *testing.T) *importedFixture {
	a := importedRepo(t, "imp-a", structs.GithubService, "https://src.example.org/o/a")
	b := importedRepo(t, "imp-b", structs.GithubService, "https://other.example.org/o/b")
	c := importedRepo(t, "imp-c", structs.GitlabService, "https://src.example.org/o/c")
	f := &importedFixture{
		issue:       importedIssue(t, a.ID, 1, "octo", importedAuthor),
		placeholder: importedIssue(t, a.ID, 2, "unknown-author", 0),
		otherHost:   importedIssue(t, b.ID, 1, "octo", importedAuthor),
		otherType:   importedIssue(t, c.ID, 1, "octo", importedAuthor),
	}
	f.release = &repo_model.Release{RepoID: a.ID, TagName: "v1", LowerTagName: "v1", OriginalAuthor: "octo", OriginalAuthorID: importedAuthor}
	require.NoError(t, db.Insert(t.Context(), f.release))
	f.comment = &issues_model.Comment{IssueID: f.issue.ID, Content: "c", OriginalAuthor: "octo", OriginalAuthorID: importedAuthor}
	require.NoError(t, db.Insert(t.Context(), f.comment))
	f.review = &issues_model.Review{IssueID: f.issue.ID, OriginalAuthor: "octo", OriginalAuthorID: importedAuthor}
	require.NoError(t, db.Insert(t.Context(), f.review))
	f.reaction = &issues_model.Reaction{IssueID: f.issue.ID, Type: "+1", OriginalAuthor: "octo", OriginalAuthorID: importedAuthor}
	require.NoError(t, db.Insert(t.Context(), f.reaction))
	return f
}

func runImported(t *testing.T, admin *user_model.User) *erasure_model.Request {
	sub, err := Submit(t.Context(), admin, SubmitOptions{Kind: "erase", Imported: true, ServiceType: "github", OriginalHost: "src.example.org", OriginalAuthorID: importedAuthor})
	require.NoError(t, err)
	require.NoError(t, RunDue(t.Context(), user_model.NewGhostUser()))
	got, err := erasure_model.GetByID(t.Context(), sub.ID)
	require.NoError(t, err)
	require.Equal(t, erasure_model.StateDone, got.State, got.Failure)
	return got
}

// TestImportedIdentity: an imported erasure rewrites one row of each of the five tables of its service type and host only.
func TestImportedIdentity(t *testing.T) {
	admin := prepare(t)
	for _, id := range []int64{0, -1} {
		_, err := Submit(t.Context(), admin, SubmitOptions{Kind: "erase", Imported: true, ServiceType: "github", OriginalHost: "src.example.org", OriginalAuthorID: id})
		assert.Equal(t, http.StatusUnprocessableEntity, RefusalStatus(err))
		assert.True(t, strings.HasPrefix(err.Error(), "rule subject:"), err.Error())
	}
	assert.EqualValues(t, 0, requests(t))

	f := newImportedFixture(t)
	got := runImported(t, admin)
	assert.EqualValues(t, 5, got.GetReport().ImportedRowsPseudonymised)
	P := got.Pseudonym()

	i := &issues_model.Issue{ID: f.issue.ID}
	_, err := db.GetEngine(t.Context()).Get(i)
	require.NoError(t, err)
	assert.Equal(t, P, i.OriginalAuthor)
	assert.EqualValues(t, -1, i.OriginalAuthorID)
	rel := &repo_model.Release{ID: f.release.ID}
	_, err = db.GetEngine(t.Context()).Get(rel)
	require.NoError(t, err)
	assert.Equal(t, P, rel.OriginalAuthor)
	assert.EqualValues(t, -1, rel.OriginalAuthorID)
	cm := &issues_model.Comment{ID: f.comment.ID}
	_, err = db.GetEngine(t.Context()).Get(cm)
	require.NoError(t, err)
	assert.Equal(t, P, cm.OriginalAuthor)
	rv := &issues_model.Review{ID: f.review.ID}
	_, err = db.GetEngine(t.Context()).Get(rv)
	require.NoError(t, err)
	assert.Equal(t, P, rv.OriginalAuthor)
	re := &issues_model.Reaction{ID: f.reaction.ID}
	_, err = db.GetEngine(t.Context()).Get(re)
	require.NoError(t, err)
	assert.Equal(t, P, re.OriginalAuthor)

	for _, keep := range []*issues_model.Issue{f.otherHost, f.otherType} {
		k := &issues_model.Issue{ID: keep.ID}
		_, err = db.GetEngine(t.Context()).Get(k)
		require.NoError(t, err)
		assert.Equal(t, "octo", k.OriginalAuthor)
		assert.Equal(t, importedAuthor, k.OriginalAuthorID)
	}
	ph := &issues_model.Issue{ID: f.placeholder.ID}
	_, err = db.GetEngine(t.Context()).Get(ph)
	require.NoError(t, err)
	assert.Equal(t, "unknown-author", ph.OriginalAuthor)
	assert.EqualValues(t, 0, ph.OriginalAuthorID)
	assert.False(t, ph.HasOriginalAuthor())
}

// TestImportedLeavesAudit: an imported erasure changes no audit event and writes no redaction row; Redact and the change
// constructor refuse a subject at or below 0.
func TestImportedLeavesAudit(t *testing.T) {
	admin := prepare(t)
	other := reload(t, 2)
	require.NoError(t, db.WithTx(t.Context(), func(ctx context.Context) error {
		return slithub_audit.RecordTx(ctx, other, audit_model.UserCreate, audit_model.EntityRef{Type: audit_model.ScopeUser, ID: other.ID, Name: other.Name}, map[string]any{"email": other.Email}, nil)
	}))
	var before []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).Asc("id").Find(&before))
	require.NotEmpty(t, before)
	lastID := before[len(before)-1].ID

	newImportedFixture(t)
	runImported(t, admin)

	var after []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).Where("id <= ?", lastID).Asc("id").Find(&after))
	assert.Equal(t, before, after)
	var added []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).Where("id > ?", lastID).Asc("id").Find(&added))
	actions := []string{}
	for _, e := range added {
		actions = append(actions, string(e.Action))
	}
	assert.Equal(t, []string{string(ActionSubmit), string(ActionComplete)}, actions)
	n, err := db.GetEngine(t.Context()).Count(new(slithub_audit_model.Redaction))
	require.NoError(t, err)
	assert.Zero(t, n)

	for _, s := range []int64{0, -1} {
		_, _, err := slithub_audit_model.Redact(t.Context(), 1, s, func(*audit_model.Event) bool { return true })
		require.Error(t, err)
		assert.True(t, strings.HasPrefix(err.Error(), "rule subject:"), err.Error())
		_, err = newChange(s, "P", &nameSet{})
		require.Error(t, err)
		assert.True(t, strings.HasPrefix(err.Error(), "rule subject:"), err.Error())
	}
	n, err = db.GetEngine(t.Context()).Count(new(slithub_audit_model.Redaction))
	require.NoError(t, err)
	assert.Zero(t, n)
}
