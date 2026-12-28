// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package suggestion

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	issues_model "gitea.dev/models/issues"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	slithub_reviewcomment_model "gitea.dev/models/slithub/reviewcomment"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/lfs"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/util"
	pull_service "gitea.dev/services/pull"
	files_service "gitea.dev/services/repository/files"
)

// Refusal is a refused action: the HTTP status and the locale key of its message.
type Refusal struct {
	Status int
	Key    string
}

func (r *Refusal) Error() string { return r.Key }

var (
	refuseNotFound = &Refusal{http.StatusNotFound, ""}
	refuseApply    = &Refusal{http.StatusForbidden, "slithub.suggestion.apply_refused"}
	refuseReject   = &Refusal{http.StatusForbidden, "slithub.suggestion.reject_refused"}
	refuseNone     = &Refusal{http.StatusBadRequest, "slithub.suggestion.none"}
	refuseClosed   = &Refusal{http.StatusConflict, "slithub.suggestion.closed"}
	refuseRejected = &Refusal{http.StatusConflict, "slithub.suggestion.is_rejected"}
	refuseStale    = &Refusal{http.StatusConflict, "slithub.suggestion.stale"}
	refuseBranch   = &Refusal{http.StatusForbidden, "slithub.suggestion.branch_refused"}
)

// state is what the refusal order of D11 decides on.
type state struct {
	issueID, commentIssueID int64 // the change request of the route and of the comment
	code, pending           bool
	authorised              bool
	holds                   bool // a suggestion on a change request with a head branch
	closed, rejected, stale bool
}

// applyRefusal answers the first failing step of D11, or nil.
func applyRefusal(s state) *Refusal {
	switch {
	case s.commentIssueID != s.issueID || !s.code || s.pending:
		return refuseNotFound
	case !s.authorised:
		return refuseApply
	case !s.holds:
		return refuseNone
	case s.closed:
		return refuseClosed
	case s.rejected:
		return refuseRejected
	case s.stale:
		return refuseStale
	}
	return nil
}

// canWriteHead reports whether the doer may write the head branch (D11 step 2, A-414 item 11).
func canWriteHead(ctx context.Context, pr *issues_model.PullRequest, doer *user_model.User) bool {
	if doer == nil {
		return false
	}
	if err := pr.LoadHeadRepo(ctx); err != nil {
		log.Error("LoadHeadRepo: %v", err)
		return false
	}
	if pr.HeadRepo == nil || !pr.HeadRepo.CanContentChange() {
		return false
	}
	if pending, err := slithub_repodeletion_model.IsPending(ctx, pr.HeadRepoID); err != nil || pending {
		return false
	}
	perm, err := access_model.GetDoerRepoPermission(ctx, pr.HeadRepo, doer)
	if err != nil {
		log.Error("GetDoerRepoPermission: %v", err)
		return false
	}
	return issues_model.CanMaintainerWriteToBranch(ctx, perm, pr.HeadBranch, doer)
}

// canApply reports whether a doer may apply a suggestion of the change request: writesHead is its canWriteHead, the
// request is open and has a head branch (no AGit).
func canApply(issue *issues_model.Issue, pr *issues_model.PullRequest, writesHead bool) bool {
	return writesHead && !issue.IsClosed && pr.Flow == issues_model.PullRequestFlowGithub
}

// isStale is step 6 of D11: the comment is outdated, the head moved, or the text shown is not the stored one.
func isStale(comment *issues_model.Comment, anchor, head string, shownVersion *int) bool {
	return comment.Invalidated || anchor != head || (shownVersion != nil && *shownVersion != comment.ContentVersion)
}

// View is one suggestion as the files page shows it.
type View struct {
	Old, New       []string
	Rejected       bool
	RejectedBy     *user_model.User
	Stale          bool
	CanApply       bool
	CanReject      bool
	DefaultMessage string
	ContentVersion int
	ActionLink     string // the action name is appended
}

// errNoBlob is a file that holds no applicable suggestion: missing, too large or a LFS pointer.
var errNoBlob = errors.New("no text blob")

// readBlob returns the content and blob ID of path at the commit.
func readBlob(ctx context.Context, gitRepo *git.Repository, sha, path string) ([]byte, string, error) {
	commit, err := gitRepo.GetCommit(ctx, sha)
	if err != nil {
		return nil, "", err
	}
	blob, err := commit.GetBlobByPath(ctx, gitRepo, path)
	if git.IsErrNotExist(err) {
		return nil, "", errNoBlob
	} else if err != nil {
		return nil, "", err
	}
	if blob.Size(ctx) >= setting.UI.MaxDisplayFileSize {
		return nil, "", errNoBlob
	}
	reader, err := blob.DataAsync(ctx)
	if err != nil {
		return nil, "", err
	}
	defer reader.Close()
	content, err := io.ReadAll(reader)
	if err != nil {
		return nil, "", err
	}
	if p, err := lfs.ReadPointerFromBuffer(content); err == nil && p.IsValid() {
		return nil, "", errNoBlob
	}
	return content, blob.ID.String(), nil
}

// oldLines are the replaced lines as shown, each cut like a diff line (SEC-05). Only what is kept is copied.
func oldLines(content []byte) []string {
	var lines []string
	for _, line := range bytes.Split(bytes.TrimSuffix(content, []byte("\n")), []byte("\n")) {
		line = bytes.TrimSuffix(line, []byte("\r"))
		cut, mark := setting.Git.MaxGitDiffLineCharacters, ""
		if cut > 0 && len(line) > cut {
			for cut > 0 && !utf8.RuneStart(line[cut]) {
				cut--
			}
			line, mark = line[:cut], "…"
		}
		lines = append(lines, string(line)+mark)
	}
	return lines
}

func rangeOf(comment *issues_model.Comment, row *slithub_reviewcomment_model.ReviewComment) (start, end int64) {
	start, end = int64(row.LineStart), comment.Line
	if start == 0 {
		start = end
	}
	return start, end
}

// Views returns the suggestions among the comments, keyed by comment ID. A comment whose file cannot be read gets none
// and renders as a plain block. issue is the change request of the page; errors are logged.
func Views(ctx context.Context, doer *user_model.User, issue *issues_model.Issue, comments []*issues_model.Comment) map[int64]*View {
	var holding []*issues_model.Comment
	for _, c := range comments {
		if IsSuggestion(c, c.Slithub) {
			holding = append(holding, c)
		}
	}
	if len(holding) == 0 {
		return nil
	}
	views, err := views(ctx, doer, issue, holding)
	if err != nil {
		log.Error("suggestion.Views[issue %d]: %v", issue.ID, err)
	}
	return views
}

func views(ctx context.Context, doer *user_model.User, issue *issues_model.Issue, comments []*issues_model.Comment) (map[int64]*View, error) {
	if err := issue.LoadPullRequest(ctx); err != nil {
		return nil, err
	}
	if err := issue.LoadRepo(ctx); err != nil {
		return nil, err
	}
	pr := issue.PullRequest
	if err := pr.LoadBaseRepo(ctx); err != nil {
		return nil, err
	}
	// the old lines are file content: none for a viewer who cannot read the code
	perm, err := access_model.GetDoerRepoPermission(ctx, pr.BaseRepo, doer)
	if err != nil || !perm.CanRead(unit.TypeCode) {
		return nil, err
	}
	gitRepo, closer, err := git.RepositoryFromContextOrOpen(ctx, pr.BaseRepo)
	if err != nil {
		return nil, err
	}
	defer closer.Close()
	head, err := gitRepo.GetRefCommitID(ctx, pr.GetGitHeadRefName())
	if err != nil {
		return nil, err
	}
	canWrite := !issue.Repo.IsArchived && pr.Flow == issues_model.PullRequestFlowGithub && canWriteHead(ctx, pr, doer)
	offerApply := canApply(issue, pr, canWrite)

	// sorted by blob so that only the last one is kept and each is read once (D10, SEC-05)
	blobKey := func(c *issues_model.Comment) string { return c.Slithub.AnchorSHA + ":" + c.TreePath }
	slices.SortStableFunc(comments, func(a, b *issues_model.Comment) int { return strings.Compare(blobKey(a), blobKey(b)) })
	var lastKey string
	var content []byte
	out := map[int64]*View{}
	for _, c := range comments {
		row := c.Slithub
		key := blobKey(c)
		if key != lastKey {
			lastKey = key
			if content, _, err = readBlob(ctx, gitRepo, row.AnchorSHA, c.TreePath); err != nil {
				log.Warn("suggestion of comment %d is not shown: %v", c.ID, err)
				content = nil
			}
		}
		start, end := rangeOf(c, row)
		_, old, _, ok := sliceLines(content, start, end)
		if !ok {
			continue
		}
		lines, _ := Parse(c.Content)
		if err := c.LoadPoster(ctx); err != nil {
			return out, err
		}
		v := &View{
			Old: oldLines(old), New: lines,
			Stale:          c.Invalidated || row.AnchorSHA != head,
			CanApply:       offerApply,
			CanReject:      canWrite,
			DefaultMessage: defaultMessage(c),
			ContentVersion: c.ContentVersion,
			ActionLink:     issue.Link() + "/files/reviews/suggestions/" + strconv.FormatInt(c.ID, 10) + "/",
		}
		if row.RejectedBy != 0 {
			v.Rejected = true
			if _, v.RejectedBy, err = user_model.GetPossibleUserByID(ctx, row.RejectedBy); err != nil {
				return out, err
			}
		}
		out[c.ID] = v
	}
	return out, nil
}

func defaultMessage(c *issues_model.Comment) string {
	return "Apply suggestion from " + c.Poster.Name
}

// target is one comment of a change request with all that the refusal order needs.
type target struct {
	comment *issues_model.Comment
	row     *slithub_reviewcomment_model.ReviewComment
	state   state
}

func load(ctx context.Context, doer *user_model.User, issue *issues_model.Issue, commentID int64) (*target, error) {
	comment, err := issues_model.GetCommentByID(ctx, commentID)
	if issues_model.IsErrCommentNotExist(err) {
		return nil, refuseNotFound
	} else if err != nil {
		return nil, err
	}
	t := &target{comment: comment, state: state{
		issueID: issue.ID, commentIssueID: comment.IssueID, code: comment.Type == issues_model.CommentTypeCode,
	}}
	if t.state.commentIssueID != issue.ID || !t.state.code {
		return t, nil
	}
	if comment.ReviewID != 0 {
		if comment.Review, err = issues_model.GetReviewByID(ctx, comment.ReviewID); err != nil {
			return nil, err
		}
		t.state.pending = comment.Review.Type == issues_model.ReviewTypePending
	}
	if err := issue.LoadPullRequest(ctx); err != nil {
		return nil, err
	}
	pr := issue.PullRequest
	if err := pr.LoadBaseRepo(ctx); err != nil {
		return nil, err
	}
	if t.row, err = slithub_reviewcomment_model.Get(ctx, commentID); err != nil {
		return nil, err
	}
	t.state.authorised = canWriteHead(ctx, pr, doer)
	t.state.holds = pr.Flow == issues_model.PullRequestFlowGithub && IsSuggestion(comment, t.row)
	t.state.closed = issue.IsClosed
	t.state.rejected = t.row != nil && t.row.RejectedBy != 0
	return t, nil
}

// commitRefusal maps the errors of ChangeRepoFiles (A-414 item 16); nil means an unexpected error.
func commitRefusal(err error) *Refusal {
	var (
		cannot    files_service.ErrUserCannotCommit
		protected pull_service.ErrFilePathProtected
		rejected  *git.ErrPushRejected
		archived  repo_model.ErrRepoIsArchived
		commitID  files_service.ErrCommitIDDoesNotMatch
		sha       pull_service.ErrSHADoesNotMatch
		outOfDate *git.ErrPushOutOfDate
		badPath   files_service.ErrFilePathInvalid
		badName   files_service.ErrFilenameInvalid
	)
	switch {
	case errors.As(err, &cannot), errors.As(err, &protected), errors.As(err, &rejected):
		return refuseBranch
	case errors.As(err, &archived):
		return refuseApply
	case errors.As(err, &commitID), errors.As(err, &sha), errors.As(err, &outOfDate), errors.Is(err, util.ErrNotExist):
		return refuseStale
	case errors.As(err, &badPath), errors.As(err, &badName):
		return refuseNone
	}
	return nil
}

// Apply commits the suggestion of the comment to the head branch: the suggester is the author, the doer the committer
// (D11). The text applied is the stored one; contentVersion, when given, must be the one stored.
func Apply(ctx context.Context, doer *user_model.User, issue *issues_model.Issue, commentID int64, message string, contentVersion *int) error {
	t, err := load(ctx, doer, issue, commentID)
	if err != nil {
		return err
	}
	comment, row := t.comment, t.row
	pr := issue.PullRequest
	var anchor string
	if t.state.holds {
		gitRepo, closer, err := git.RepositoryFromContextOrOpen(ctx, pr.BaseRepo)
		if err != nil {
			return err
		}
		defer closer.Close()
		head, err := gitRepo.GetRefCommitID(ctx, pr.GetGitHeadRefName())
		if err != nil {
			return err
		}
		anchor = row.AnchorSHA
		t.state.stale = isStale(comment, anchor, head, contentVersion)
	}
	if r := applyRefusal(t.state); r != nil {
		return r
	}

	gitRepo, closer, err := git.RepositoryFromContextOrOpen(ctx, pr.BaseRepo)
	if err != nil {
		return err
	}
	defer closer.Close()
	content, blobID, err := readBlob(ctx, gitRepo, anchor, comment.TreePath)
	if errors.Is(err, errNoBlob) {
		return refuseNone
	} else if err != nil {
		return err
	}
	repl, _ := Parse(comment.Content)
	start, end := rangeOf(comment, row)
	changed, ok := replace(content, start, end, repl)
	if !ok {
		return refuseNone
	}
	if err := comment.LoadPoster(ctx); err != nil {
		return err
	}
	if message = strings.TrimSpace(message); message == "" {
		message = defaultMessage(comment)
	}
	_, err = files_service.ChangeRepoFiles(ctx, pr.HeadRepo, doer, &files_service.ChangeRepoFilesOptions{
		OldBranch:    pr.HeadBranch,
		NewBranch:    pr.HeadBranch,
		LastCommitID: anchor,
		Message:      message,
		Files: []*files_service.ChangeRepoFile{{
			Operation: "update", TreePath: comment.TreePath, SHA: blobID, ContentReader: strings.NewReader(string(changed)),
		}},
		Author:    &files_service.IdentityOptions{GitUserName: comment.Poster.GitName(), GitUserEmail: comment.Poster.GetEmail()},
		Committer: &files_service.IdentityOptions{GitUserName: doer.GitName(), GitUserEmail: doer.GetEmail()},
	})
	if err != nil {
		if r := commitRefusal(err); r != nil {
			log.Info("suggestion of comment %d not applied: %v", commentID, err)
			return r
		}
		return err
	}
	return nil
}

// Reject marks the suggestion rejected; Reopen clears the mark. Who may apply may do both (D12).
func Reject(ctx context.Context, doer *user_model.User, issue *issues_model.Issue, commentID int64) error {
	return setRejected(ctx, doer, issue, commentID, true)
}

// Reopen allows a rejected suggestion to be applied again.
func Reopen(ctx context.Context, doer *user_model.User, issue *issues_model.Issue, commentID int64) error {
	return setRejected(ctx, doer, issue, commentID, false)
}

func setRejected(ctx context.Context, doer *user_model.User, issue *issues_model.Issue, commentID int64, rejected bool) error {
	t, err := load(ctx, doer, issue, commentID)
	if err != nil {
		return err
	}
	// steps 1 to 3 only: a closed, rejected or outdated suggestion may be rejected and reopened
	s := t.state
	s.closed, s.rejected, s.stale = false, false, false
	if r := applyRefusal(s); r != nil {
		if r == refuseApply {
			return refuseReject
		}
		return r
	}
	if rejected == (t.row.RejectedBy != 0) {
		return nil
	}
	return slithub_reviewcomment_model.SetRejected(ctx, commentID, issue.RepoID, doer.ID, rejected)
}
