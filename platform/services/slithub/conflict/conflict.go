// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package conflict holds the rules of the web conflict resolution and of the merge box of a conflicting
// change request (BR-CR-05-025, -026).
package conflict

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	issues_model "gitea.dev/models/issues"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitrepo"
	"gitea.dev/modules/log"
	repo_module "gitea.dev/modules/repository"
	"gitea.dev/modules/session"
	"gitea.dev/modules/slithub/gitconflict"
	"gitea.dev/modules/util"
)

const (
	// maxFiles is the most conflicted paths the web tool shows; more are resolved on the command line.
	maxFiles = 20
	// maxFileBytes bounds one conflicted file and one posted result, so one page and one post stay small.
	maxFileBytes = 200 << 10
)

// The refusals of Load and Resolve.
var (
	ErrNotAllowed    = errors.New("the user may not resolve the conflicts of this change request")
	ErrNotConflicted = errors.New("the change request has no conflicts")
	ErrComplex       = errors.New("the conflicts cannot be resolved in the web interface")
	ErrStale         = errors.New("the branches changed")
	ErrFiles         = errors.New("the posted files do not match the conflicting files")
)

// ErrTooLarge refuses a posted file above the size bound.
type ErrTooLarge struct{ Path string }

func (e ErrTooLarge) Error() string { return "file too large: " + e.Path }

// ErrMarkers refuses a posted file that keeps a conflict marker.
type ErrMarkers struct{ Path string }

func (e ErrMarkers) Error() string { return "file keeps conflict markers: " + e.Path }

// BoxView is the merge box block of a conflicting change request.
type BoxView struct {
	ShowMerge   bool
	ResolveLink string
	Steps       Steps
}

// Box returns the merge box block, or nil when the request is not an open conflicting one.
func Box(ctx context.Context, data map[string]any, sess session.RawStore, doer *user_model.User, issue *issues_model.Issue, hasPermToMerge, broken bool) *BoxView {
	pr := issue.PullRequest
	if broken || issue.IsClosed || pr == nil || pr.HasMerged || !pr.IsFilesConflicted() {
		return nil
	}
	pr.Issue = issue
	if err := pr.LoadHeadRepo(ctx); err != nil {
		log.Error("LoadHeadRepo of pull %d: %v", pr.ID, err)
		return nil
	}
	view := &BoxView{ShowMerge: hasPermToMerge, Steps: cliSteps(ctx, pr, pr.ConflictedFiles)}
	if ModeFor(ctx, data, sess, doer, pr) != ModeNone {
		view.ResolveLink = issue.Link() + "/conflicts"
	}
	return view
}

// ViewFile is one conflicted file of the resolver page.
type ViewFile struct {
	Path, Mode string
	Segments   []gitconflict.Segment
	Blocks     int
}

// View is the resolver page.
type View struct {
	Mode                       Mode
	HeadCommitID, BaseCommitID string
	HeadBranch, BaseBranch     string
	Complex                    bool
	Files                      []ViewFile
	Steps                      Steps
}

// Load returns the conflicts of pr at the current heads.
func Load(ctx context.Context, data map[string]any, sess session.RawStore, doer *user_model.User, pr *issues_model.PullRequest) (*View, error) {
	view, _, cleanup, err := load(ctx, data, sess, doer, pr)
	if err != nil {
		return nil, err
	}
	cleanup()
	return view, nil
}

type merged struct {
	ws   *gitconflict.Workspace
	tree string
}

func load(ctx context.Context, data map[string]any, sess session.RawStore, doer *user_model.User, pr *issues_model.PullRequest) (_ *View, _ *merged, cleanup func(), err error) {
	mode := ModeFor(ctx, data, sess, doer, pr)
	if mode == ModeNone {
		return nil, nil, nil, ErrNotAllowed
	}
	head, err := git.GetBranchCommitID(ctx, pr.HeadRepo, pr.HeadBranch)
	if err != nil {
		return nil, nil, nil, missingBranch(err)
	}
	base, err := git.GetBranchCommitID(ctx, pr.BaseRepo, pr.BaseBranch)
	if err != nil {
		return nil, nil, nil, missingBranch(err)
	}

	ws, remove, err := openWorkspace(ctx, pr)
	if err != nil {
		return nil, nil, nil, err
	}
	// remove, not the result cleanup: a failing return has already set that to nil
	defer func() {
		if err != nil {
			remove()
		}
	}()

	mergeBase, err := git.MergeBase(ctx, ws.Repo(), base, head)
	if errors.Is(err, util.ErrNotExist) {
		return nil, nil, nil, ErrNotConflicted
	} else if err != nil {
		return nil, nil, nil, err
	}
	scan, err := ws.Scan(ctx, head, base, maxFiles)
	if err != nil {
		return nil, nil, nil, err
	}
	view := &View{
		Mode: mode, HeadCommitID: head, BaseCommitID: base, HeadBranch: pr.HeadBranch, BaseBranch: pr.BaseBranch,
		Steps: cliSteps(ctx, pr, pr.ConflictedFiles),
	}
	if scan.Clean {
		// the platform's own check merges with one merge base and can still report a conflict
		_, conflicted, _, err := git.MergeTree(ctx, ws.Repo(), base, head, mergeBase)
		if err != nil {
			return nil, nil, nil, err
		}
		if !conflicted {
			return nil, nil, nil, ErrNotConflicted
		}
		view.Complex = true
	} else {
		files, ok, err := classify(ctx, ws, scan)
		if err != nil {
			return nil, nil, nil, err
		}
		view.Complex, view.Files = !ok, files
	}
	return view, &merged{ws: ws, tree: scan.Tree}, remove, nil
}

func missingBranch(err error) error {
	if errors.Is(err, util.ErrNotExist) {
		return ErrNotConflicted
	}
	return err
}

func openWorkspace(ctx context.Context, pr *issues_model.PullRequest) (*gitconflict.Workspace, func(), error) {
	path, _, remove, err := repo_module.CreateTemporaryGitRepo("slithub-conflict")
	if err != nil {
		return nil, nil, err
	}
	dirs := []string{filepath.Join(gitrepo.RepoLocalPath(pr.BaseRepo.CodeStorageRepo()), "objects")}
	if pr.HeadRepoID != pr.BaseRepoID {
		dirs = append(dirs, filepath.Join(gitrepo.RepoLocalPath(pr.HeadRepo.CodeStorageRepo()), "objects"))
	}
	ws, err := gitconflict.NewWorkspace(ctx, path, pr.BaseRepo.ObjectFormatName, dirs...)
	if err != nil {
		remove()
		return nil, nil, fmt.Errorf("conflict workspace of pull %d: %w", pr.ID, err)
	}
	return ws, func() { ws.Close(); remove() }, nil
}

// classify returns the files of a conflicting scan; ok is false when any conflict is not a plain line conflict.
func classify(ctx context.Context, ws *gitconflict.Workspace, scan *gitconflict.Scan) (_ []ViewFile, ok bool, _ error) {
	if len(scan.Entries) == 0 || len(scan.Entries) > maxFiles {
		return nil, false, nil
	}
	// paths and modes first: no blob is read for a conflict that is already complex
	for _, e := range scan.Entries {
		if !utf8.ValidString(e.Path) || strings.ContainsFunc(e.Path, unicode.IsControl) {
			return nil, false, nil // a browser changes such a path in a form field
		}
		if e.Stages[2] == "" || e.Stages[3] == "" || e.Mode2 != e.Mode3 || (e.Mode2 != "100644" && e.Mode2 != "100755") {
			return nil, false, nil
		}
	}
	tree, err := ws.Git().GetTree(ctx, scan.Tree)
	if err != nil {
		return nil, false, err
	}
	read := func(blob *git.Blob, err error) ([]byte, bool, error) {
		if err != nil {
			return nil, false, err
		}
		return ws.Read(ctx, blob, maxFileBytes)
	}
	files := make([]ViewFile, 0, len(scan.Entries))
	for _, e := range scan.Entries {
		ours, ok, err := read(ws.Git().GetBlob(e.Stages[2]))
		if err != nil || !ok {
			return nil, false, err
		}
		theirs, ok, err := read(ws.Git().GetBlob(e.Stages[3]))
		if err != nil || !ok {
			return nil, false, err
		}
		result, ok, err := read(tree.GetBlobByPath(ctx, ws.Git(), e.Path))
		if err != nil || !ok {
			return nil, false, err
		}
		if !plainSide(ours) || !plainSide(theirs) || !utf8.Valid(result) {
			return nil, false, nil
		}
		segments, ok := gitconflict.Parse(result)
		if !ok {
			return nil, false, nil
		}
		f := ViewFile{Path: e.Path, Mode: e.Mode2, Segments: segments}
		for _, s := range segments {
			if s.Conflict {
				f.Blocks++
			}
		}
		if last := &segments[len(segments)-1]; last.Conflict {
			last.Ours = trimAddedLineEnd(last.Ours, ours)
			last.Theirs = trimAddedLineEnd(last.Theirs, theirs)
		}
		files = append(files, f)
	}
	return files, true, nil
}

// plainSide reports a side that is no LFS pointer, no binary and holds no marker of any length (git writes
// longer markers into a side that already holds an inner conflict).
func plainSide(side []byte) bool {
	if bytes.HasPrefix(side, []byte("version https://git-lfs.github.com/spec/v1")) || bytes.IndexByte(side, 0) >= 0 {
		return false
	}
	for line := range bytes.SplitSeq(side, []byte("\n")) {
		if bytes.HasPrefix(line, []byte("<<<<<<<")) || bytes.HasPrefix(line, []byte(">>>>>>>")) {
			return false
		}
	}
	return true
}

// trimAddedLineEnd removes the line end git adds to a side that has none at the end of the file.
func trimAddedLineEnd(text string, side []byte) string {
	if text == "" || bytes.HasSuffix(side, []byte("\n")) {
		return text
	}
	t := strings.TrimSuffix(text, "\n")
	if !bytes.HasSuffix(side, []byte(t)) {
		t = strings.TrimSuffix(t, "\r")
	}
	return t
}
