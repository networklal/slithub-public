// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package conflict

import (
	"context"
	"encoding/base64"
	"fmt"
	"strconv"

	issues_model "gitea.dev/models/issues"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	repo_module "gitea.dev/modules/repository"
	"gitea.dev/modules/session"
	"gitea.dev/modules/setting"
	slithub_auditmeta "gitea.dev/modules/slithub/auditmeta"
	"gitea.dev/modules/slithub/gitconflict"
	"gitea.dev/modules/util"
	pull_service "gitea.dev/services/pull"
)

// Submission is the posted resolution, as posted: Contents[i] is the base64 of the file Paths[i].
type Submission struct {
	HeadCommitID, BaseCommitID string
	Paths, Contents            []string
}

// Result tells where the merge commit went.
type Result struct {
	Redirect string
	Branch   string // the branch that took the commit
	Into     string // set when Branch is new: the source branch it should be merged into
}

// Resolve commits the posted resolution of the conflicts of pr and pushes it as doer.
func Resolve(ctx context.Context, data map[string]any, sess session.RawStore, doer *user_model.User, pr *issues_model.PullRequest, sub Submission) (*Result, error) {
	view, m, cleanup, err := load(ctx, data, sess, doer, pr)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	if view.Complex {
		return nil, ErrComplex
	}
	if sub.HeadCommitID != view.HeadCommitID || sub.BaseCommitID != view.BaseCommitID {
		return nil, ErrStale
	}
	contents, err := checkFiles(view, sub)
	if err != nil {
		return nil, err
	}

	files := make([]gitconflict.File, 0, len(view.Files))
	for _, f := range view.Files {
		files = append(files, gitconflict.File{Path: f.Path, Mode: f.Mode, Content: contents[f.Path]})
	}
	message := fmt.Sprintf("Merge branch '%s' into %s", pr.BaseBranch, pr.HeadBranch)
	if pr.HeadRepoID != pr.BaseRepoID {
		message = fmt.Sprintf("Merge branch '%s' of %s into %s", pr.BaseBranch, pr.BaseRepo.FullName(), pr.HeadBranch)
	}
	commit, err := m.ws.Commit(ctx, m.tree, files, []string{view.HeadCommitID, view.BaseCommitID}, doer.NewGitSig(), message)
	if err != nil {
		return nil, err
	}

	res := &Result{Branch: pr.HeadBranch, Redirect: pr.Issue.Link()}
	if view.Mode == ModeNewBranch {
		res.Branch, res.Into = newBranchName(pr.Index, commit), pr.HeadBranch
	}
	// not forced: a source head that moved meanwhile refuses the push; the hooks check the doer again
	env := append(repo_module.PushingEnvironment(doer, pr.HeadRepo), slithub_auditmeta.PushEnv(ctx)...)
	if setting.LFS.StartServer && pr.HeadRepoID != pr.BaseRepoID {
		// as the base's update by merge: the fork gets the LFS records of the target's commits it receives
		if err := pull_service.LFSPush(ctx, m.ws.Path(), m.ws.Repo(), view.BaseCommitID, view.HeadCommitID, &issues_model.PullRequest{
			Index: pr.Index, HeadRepoID: pr.BaseRepoID, HeadRepo: pr.BaseRepo, BaseRepoID: pr.HeadRepoID, BaseRepo: pr.HeadRepo,
		}); err != nil {
			return nil, fmt.Errorf("LFS records of pull %d: %w", pr.ID, err)
		}
	}
	if err := git.PushFromLocal(ctx, m.ws.Path(), pr.HeadRepo, git.PushOptions{Branch: commit + ":" + git.BranchPrefix + res.Branch, Env: env}); err != nil {
		if git.IsErrPushOutOfDate(err) {
			return nil, ErrStale
		}
		return nil, err
	}
	if res.Into != "" {
		res.Redirect = pr.HeadRepo.Link() + "/compare/" + util.PathEscapeSegments(res.Into) + "..." + res.Branch + "?expand=1"
	}
	return res, nil
}

func newBranchName(index int64, commit string) string {
	return "resolve-conflicts-" + strconv.FormatInt(index, 10) + "-" + commit[:10]
}

// checkFiles decodes the posted files: exactly the conflicting files, bounded, without markers.
func checkFiles(view *View, sub Submission) (map[string][]byte, error) {
	if len(sub.Paths) != len(sub.Contents) || len(sub.Paths) != len(view.Files) {
		return nil, ErrFiles
	}
	posted := make(map[string]string, len(sub.Paths))
	for i, p := range sub.Paths {
		posted[p] = sub.Contents[i]
	}
	for _, f := range view.Files { // equal counts and every path present: no duplicate and no extra path
		if _, ok := posted[f.Path]; !ok {
			return nil, ErrFiles
		}
	}
	res := make(map[string][]byte, len(posted))
	for _, f := range view.Files {
		content := posted[f.Path]
		if base64.StdEncoding.DecodedLen(len(content)) > maxFileBytes+2 {
			return nil, ErrTooLarge{f.Path}
		}
		data, err := base64.StdEncoding.DecodeString(content)
		if err != nil {
			return nil, ErrFiles
		}
		if len(data) > maxFileBytes {
			return nil, ErrTooLarge{f.Path}
		}
		if gitconflict.HasMarkerLine(string(data)) {
			return nil, ErrMarkers{f.Path}
		}
		res[f.Path] = data
	}
	return res, nil
}
