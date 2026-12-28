// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package history // slithub: BR-REPO-02-053

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/reqctx"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	pull_service "gitea.dev/services/pull"
	"gitea.dev/services/repository/files"
)

// ErrConflict is returned when the commit applies neither by three-way merge nor as a patch (409). Nothing was written.
type ErrConflict struct{ Branch string }

func (e ErrConflict) Error() string {
	return fmt.Sprintf("the commit does not apply cleanly to %s", e.Branch)
}

// isTypedFileError reports whether err is one of the errors the contents API maps to a status of its own
// (handleChangeRepoFilesError). Such an error is final: it is returned unchanged and never retried.
func isTypedFileError(err error) bool {
	return errors.As(err, new(*git.ErrPushRejected)) ||
		files.IsErrUserCannotCommit(err) || pull_service.IsErrFilePathProtected(err) ||
		git_model.IsErrBranchAlreadyExists(err) || files.IsErrFilenameInvalid(err) || pull_service.IsErrSHADoesNotMatch(err) ||
		files.IsErrFilePathInvalid(err) || files.IsErrRepoFileAlreadyExists(err) ||
		files.IsErrCommitIDDoesNotMatch(err) || files.IsErrSHAOrCommitIDNotProvided(err) ||
		errors.Is(err, util.ErrNotExist)
}

// defaultMessage follows git: cherry-pick keeps the picked commit's message and names it; revert names the reverted one.
func defaultMessage(c *git.Commit, revert bool) string {
	if revert {
		return fmt.Sprintf("Revert \"%s\"\n\nThis reverts commit %s.", c.MessageTitle(), c.ID.String())
	}
	return fmt.Sprintf("%s\n\n(cherry picked from commit %s)", strings.TrimSpace(c.MessageUTF8()), c.ID.String())
}

// CherryPick cherry-picks or reverts the commit sha onto opts.OldBranch (or opts.NewBranch, a new branch) through the
// same temporary repository, pre-receive hooks and push rules as the contents API. It first tries a three-way merge and
// falls back to applying the commit as a patch, as the web editor does.
func CherryPick(ctx reqctx.RequestContext, doer *user_model.User, perm access_model.Permission, repo *repo_model.Repository, gitRepo *git.Repository, sha string, revert bool, opts *files.ApplyDiffPatchOptions) (*api.FileResponse, error) {
	if !ValidSHA(sha) {
		return nil, ErrBadSHA{}
	}
	commit, err := gitRepo.GetCommit(ctx, sha)
	if err != nil {
		if git.IsErrNotExist(err) || errors.Is(err, util.ErrNotExist) {
			return nil, util.ErrNotExist
		}
		return nil, err
	}
	target := util.IfZero(opts.NewBranch, opts.OldBranch)
	if !issues_model.CanMaintainerWriteToBranch(ctx, perm, target, doer) {
		return nil, files.ErrUserCannotCommit{UserName: doer.LowerName}
	}
	if strings.TrimSpace(opts.Message) == "" {
		opts.Message = defaultMessage(commit, revert)
	}
	id := commit.ID.String()
	opts.Content = id
	res, err := files.CherryPick(ctx, repo, doer, revert, opts)
	if err == nil || isTypedFileError(err) {
		return res, err
	}
	// the three-way merge did not work: apply the commit's diff as a patch
	buf := &bytes.Buffer{}
	if revert {
		err = git.GetReverseRawDiff(ctx, repo, id, buf)
	} else {
		err = git.GetRawDiff(ctx, gitRepo, id, git.RawDiffPatch, buf)
	}
	if err != nil {
		return nil, fmt.Errorf("read the diff of %s: %w", id, err)
	}
	opts.Content = buf.String()
	res, err = files.ApplyDiffPatch(ctx, repo, doer, opts)
	if err != nil && !isTypedFileError(err) && strings.HasPrefix(err.Error(), "git apply error:") {
		return nil, ErrConflict{Branch: target}
	}
	return res, err
}
