// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package reviewcomment

import (
	"bufio"
	"context"
	"errors"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	slithub_pullversion_model "gitea.dev/models/slithub/pullversion"
	slithub_reviewcomment_model "gitea.dev/models/slithub/reviewcomment"
	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
)

// maxMoveAttempts bounds the re-reads when concurrent syncs move the same thread (D3, A-414 item 6); a robustness
// constant, not a policy limit (R9, A-50).
const maxMoveAttempts = 3

var errMoved = errors.New("thread moved by another run")

var hunkHeader = regexp.MustCompile(`^@@ -(\d+)(?:,(\d+))? \+\d+(?:,(\d+))? @@`)

// mapRange moves the lines [start, end] through the hunks of a -U0 diff; ok is false when a line of the range changed
// or a line was inserted strictly inside it. It keeps no hunk: a diff can have millions of them (SEC-05).
func mapRange(diff io.Reader, start, end int64) (newStart, newEnd int64, ok bool, err error) {
	num := func(s []byte) int64 {
		if len(s) == 0 {
			return 1
		}
		n, _ := strconv.ParseInt(string(s), 10, 64)
		return n
	}
	var shift int64
	lost := false
	br := bufio.NewReader(diff)
	for atStart := true; ; {
		part, err := br.ReadSlice('\n') // a long line comes in several parts
		if atStart && !lost {
			if m := hunkHeader.FindSubmatch(part); m != nil {
				oldStart, oldCount, newCount := num(m[1]), num(m[2]), num(m[3])
				switch last := oldStart + oldCount - 1; {
				case oldCount == 0: // insertion after line oldStart
					lost = oldStart >= start && oldStart < end
					if oldStart < start {
						shift += newCount
					}
				case oldStart <= end && last >= start:
					lost = true
				case last < start:
					shift += newCount - oldCount
				}
			}
		}
		atStart = err == nil
		switch {
		case err == io.EOF: // read to the end even when lost, or git ends with a broken pipe
			if lost {
				return 0, 0, false, nil
			}
			return start + shift, end + shift, true, nil
		case err != nil && err != bufio.ErrBufferFull:
			return 0, 0, false, err
		}
	}
}

// nameList is git diff --name-status between a merge base and a head, renames as the files page shows them.
type nameList struct {
	deleted    map[string]bool
	oldOfNew   map[string]string
	renamedOld map[string]bool
}

func readNames(ctx context.Context, gitRepo *git.Repository, from, to string) (*nameList, error) {
	out, _, err := gitcmd.NewCommand("diff", "--name-status", "-z", "--no-ext-diff").
		AddOptionFormat("--find-renames=%s", setting.Git.DiffRenameSimilarityThreshold).
		AddDynamicArguments(from, to).WithRepo(gitRepo).RunStdString(ctx)
	if err != nil {
		return nil, err
	}
	l := &nameList{deleted: map[string]bool{}, oldOfNew: map[string]string{}, renamedOld: map[string]bool{}}
	fields := strings.Split(out, "\x00")
	for i := 0; i+1 < len(fields); i += 2 {
		status, path := fields[i], fields[i+1]
		switch {
		case strings.HasPrefix(status, "R") || strings.HasPrefix(status, "C"):
			if i+2 >= len(fields) {
				return l, nil
			}
			if status[0] == 'R' {
				l.oldOfNew[fields[i+2]], l.renamedOld[path] = path, true
			}
			i++
		case status == "D":
			l.deleted[path] = true
		}
	}
	return l, nil
}

func pathExists(ctx context.Context, gitRepo *git.Repository, rev, path string) (bool, error) {
	commit, err := gitRepo.GetCommit(ctx, rev)
	if err != nil {
		return false, err
	}
	if _, err := commit.GetTreeEntryByPath(ctx, gitRepo, path); err != nil {
		if git.IsErrNotExist(err) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// position is the place of a thread root: its path, signed last line (0: file comment) and first line.
type position struct {
	path        string
	line, start int64
}

// mapPosition maps a thread from the version "from" to the version "to": heads for the new side and file comments,
// merge bases for the old side. base and head are the current merge base and head. ok false means outdated.
func mapPosition(ctx context.Context, gitRepo *git.Repository, p position, from, to, base, head string, names func() (*nameList, error)) (position, bool, error) {
	old := p.path
	if p.line < 0 {
		l, err := names()
		if err != nil {
			return p, false, err
		}
		if l.renamedOld[p.path] {
			return p, false, nil // a push renamed the file
		}
		if renamed, ok := l.oldOfNew[p.path]; ok {
			old = renamed
		}
		inFrom, err := pathExists(ctx, gitRepo, from, old)
		if err != nil {
			return p, false, err
		}
		inTo, err := pathExists(ctx, gitRepo, to, old)
		if err != nil {
			return p, false, err
		}
		if !inFrom && !inTo {
			return p, false, nil
		}
	}
	if from == to {
		return p, true, nil
	}
	if p.line == 0 {
		exists, err := pathExists(ctx, gitRepo, head, p.path)
		if err != nil || exists {
			return p, exists, err
		}
		l, err := names()
		if err != nil {
			return p, false, err
		}
		return p, l.deleted[p.path], nil // the change request itself deletes the file
	}
	// ":(literal)": a path like a[1].txt is a path, not a pattern
	cmd := gitcmd.NewCommand("diff", "-U0", "--no-renames", "--no-color", "--text", "--no-ext-diff", "--no-textconv").
		AddDynamicArguments(from, to).AddDashesAndList(":(literal)" + old)
	stdout, closeStdout := cmd.MakeStdoutPipe()
	defer closeStdout()
	end := max(p.line, -p.line)
	start := p.start
	if start == 0 {
		start = end
	}
	var newStart, newEnd int64
	var ok bool
	if err := cmd.WithRepo(gitRepo).WithPipelineFunc(func(gitcmd.Context) (err error) {
		newStart, newEnd, ok, err = mapRange(stdout, start, end)
		return err
	}).RunWithStderr(ctx); err != nil {
		return p, false, err
	}
	if !ok {
		return p, false, nil
	}
	if p.line < 0 {
		newEnd = -newEnd
	}
	if p.start == 0 {
		newStart = 0
	}
	return position{p.path, newEnd, newStart}, true, nil
}

// request is what the mapping needs of one change request.
type request struct {
	gitRepo    *git.Repository
	close      func()
	head, base string
	names      func() (*nameList, error)
}

func openRequest(ctx context.Context, issue *issues_model.Issue) (*request, error) {
	if err := issue.LoadPullRequest(ctx); err != nil {
		return nil, err
	}
	pr := issue.PullRequest
	if err := pr.LoadBaseRepo(ctx); err != nil {
		return nil, err
	}
	gitRepo, closer, err := git.RepositoryFromContextOrOpen(ctx, pr.BaseRepo)
	if err != nil {
		return nil, err
	}
	r := &request{gitRepo: gitRepo, close: func() { _ = closer.Close() }}
	if r.head, err = gitRepo.GetRefCommitID(ctx, pr.GetGitHeadRefName()); err == nil {
		r.base, err = git.MergeBase(ctx, gitRepo, git.BranchPrefix+pr.BaseBranch, r.head)
	}
	if err != nil {
		r.close()
		return nil, err
	}
	var cached *nameList
	r.names = func() (l *nameList, err error) {
		if cached == nil {
			cached, err = readNames(ctx, r.gitRepo, r.base, r.head)
		}
		return cached, err
	}
	return r, nil
}

// Record anchors a new thread root right after the upstream comment is created (D2, A-414 item 2). A failure is
// logged and leaves the comment with the upstream behaviour (RD-20).
func Record(ctx context.Context, issue *issues_model.Issue, comment *issues_model.Comment, latestCommitID string) {
	if err := record(ctx, issue, comment, latestCommitID); err != nil {
		log.Error("reviewcomment.Record[comment %d]: %v", comment.ID, err)
	}
}

func record(ctx context.Context, issue *issues_model.Issue, comment *issues_model.Comment, latestCommitID string) error {
	r, err := openRequest(ctx, issue)
	if err != nil {
		return err
	}
	defer r.close()
	pr := issue.PullRequest

	// from: the version the page showed; "" means the comment cannot be mapped and is outdated
	from, to := r.head, r.head
	if latestCommitID != "" && latestCommitID != r.head {
		from = ""
		if commit, err := r.gitRepo.GetCommit(ctx, latestCommitID); err == nil {
			headCommit, err := r.gitRepo.GetCommit(ctx, r.head)
			if err != nil {
				return err
			}
			known, err := headCommit.HasPreviousCommit(ctx, r.gitRepo, commit.ID)
			if err != nil {
				return err
			}
			if !known {
				if known, err = slithub_pullversion_model.IsRecorded(ctx, pr.ID, commit.ID.String(), false); err != nil {
					return err
				}
			}
			if known || commit.ID.String() == r.head {
				from = commit.ID.String()
			}
		}
	}
	mappable := from != ""
	if comment.Line < 0 {
		to = pr.MergeBase
		from = to
		if mappable && latestCommitID != "" && latestCommitID != r.head {
			versions, err := slithub_pullversion_model.ListByHead(ctx, pr.ID, latestCommitID)
			if err != nil {
				return err
			}
			if len(versions) > 0 {
				from = versions[len(versions)-1].MergeBaseSHA
			}
		}
	}

	was := position{path: comment.TreePath, line: comment.Line}
	if comment.Line != 0 {
		was.start = startFrom(ctx)
	}
	now, ok := was, mappable // the same version needs no mapping (A-414 item 2)
	if mappable && from != to {
		if now, ok, err = mapPosition(ctx, r.gitRepo, was, from, to, r.base, r.head, r.names); err != nil {
			return err
		}
	}

	row := &slithub_reviewcomment_model.ReviewComment{
		CommentID: comment.ID, RepoID: issue.RepoID, AnchorSHA: to, LineStart: uint64(now.start),
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		if err := slithub_reviewcomment_model.Upsert(ctx, row); err != nil {
			return err
		}
		if now.line != comment.Line {
			if err := slithub_reviewcomment_model.MoveLine(ctx, comment.ID, now.line, now.start, to); err != nil {
				return err
			}
		}
		if comment.Invalidated == ok {
			if err := issues_model.UpdateCommentInvalidate(ctx, &issues_model.Comment{ID: comment.ID, Invalidated: !ok}); err != nil {
				return err
			}
		}
		comment.Line, comment.Invalidated, comment.Slithub = now.line, !ok, row
		return nil
	})
}

// RecordReply gives a reply the anchor and root of its thread when the thread has one (D2, A-370 N2).
func RecordReply(ctx context.Context, comment *issues_model.Comment) {
	if err := recordReply(ctx, comment); err != nil {
		log.Error("reviewcomment.RecordReply[comment %d]: %v", comment.ID, err)
	}
}

func recordReply(ctx context.Context, comment *issues_model.Comment) error {
	candidate := new(issues_model.Comment)
	// the conditions are explicit: FindCommentsOptions skips line 0
	has, err := db.GetEngine(ctx).
		Where("issue_id = ? AND review_id = ? AND type = ? AND tree_path = ? AND line = ? AND id <> ?",
			comment.IssueID, comment.ReviewID, issues_model.CommentTypeCode, comment.TreePath, comment.Line, comment.ID).
		OrderBy("invalidated ASC, id ASC").Get(candidate)
	if err != nil || !has {
		return err
	}
	root, err := slithub_reviewcomment_model.Get(ctx, candidate.ID)
	if err != nil || root == nil || root.AnchorSHA == "" {
		return err
	}
	row := &slithub_reviewcomment_model.ReviewComment{
		CommentID: comment.ID, RepoID: root.RepoID, AnchorSHA: root.AnchorSHA, RootID: root.RootID,
	}
	if row.RootID == 0 {
		row.RootID = candidate.ID
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		if err := slithub_reviewcomment_model.Upsert(ctx, row); err != nil {
			return err
		}
		if comment.Invalidated != candidate.Invalidated {
			if err := issues_model.UpdateCommentInvalidate(ctx, &issues_model.Comment{ID: comment.ID, Invalidated: candidate.Invalidated}); err != nil {
				return err
			}
		}
		comment.Invalidated, comment.Slithub = candidate.Invalidated, row
		return nil
	})
}

// RecheckThreads moves or outdates the anchored threads of the comments after a push, each thread as one unit, and
// returns the comments without an anchor for the upstream check (D3).
func RecheckThreads(ctx context.Context, comments []*issues_model.Comment) (upstream []*issues_model.Comment, err error) {
	ids := make([]int64, len(comments))
	for i, c := range comments {
		ids[i] = c.ID
	}
	rows, err := slithub_reviewcomment_model.ByComments(ctx, ids)
	if err != nil {
		return nil, err
	}
	// group before any write: lines move while the threads are handled
	threads := map[int64][]*issues_model.Comment{}
	var order []int64
	for _, c := range comments {
		row := rows[c.ID]
		if row == nil || row.AnchorSHA == "" {
			upstream = append(upstream, c)
			continue
		}
		key := row.RootID
		if key == 0 {
			key = c.ID
		}
		if threads[key] == nil {
			order = append(order, key)
		}
		threads[key] = append(threads[key], c)
	}

	requests := map[int64]*request{}
	defer func() {
		for _, r := range requests {
			r.close()
		}
	}()
	for _, key := range order {
		thread := threads[key]
		slices.SortFunc(thread, func(a, b *issues_model.Comment) int { return int(a.ID - b.ID) })
		// a git or database error leaves this thread as it is; the other threads go on
		for attempt := 1; ; attempt++ {
			err := recheckThread(ctx, key, thread, rows, requests)
			if errors.Is(err, errMoved) && attempt < maxMoveAttempts {
				if rows, thread, err = reload(ctx, thread, rows); err == nil {
					if r := requests[thread[0].IssueID]; r != nil {
						r.close()
						delete(requests, thread[0].IssueID)
					}
					continue
				}
			}
			if err != nil {
				log.Error("reviewcomment.RecheckThreads[thread %d]: %v", key, err)
			}
			break
		}
	}
	return upstream, nil
}

func reload(ctx context.Context, thread []*issues_model.Comment, rows map[int64]*slithub_reviewcomment_model.ReviewComment) (map[int64]*slithub_reviewcomment_model.ReviewComment, []*issues_model.Comment, error) {
	fresh := make([]*issues_model.Comment, 0, len(thread))
	for _, c := range thread {
		latest, err := issues_model.GetCommentByID(ctx, c.ID)
		if err != nil {
			return rows, thread, err
		}
		row, err := slithub_reviewcomment_model.Get(ctx, c.ID)
		if err != nil || row == nil {
			return rows, thread, err
		}
		rows[c.ID] = row
		fresh = append(fresh, latest)
	}
	return rows, fresh, nil
}

func recheckThread(ctx context.Context, key int64, thread []*issues_model.Comment, rows map[int64]*slithub_reviewcomment_model.ReviewComment, requests map[int64]*request) error {
	// the root leads; replies of a deleted root are led by the lowest ID and map as a single line
	lead, rootOutdated := thread[0], false
	for _, c := range thread {
		if c.ID == key {
			lead = c
		}
	}
	if lead.ID != key {
		root, err := issues_model.GetCommentByID(ctx, key)
		switch {
		case err == nil:
			rootOutdated = root.Invalidated // the hook sees live comments only; a reply follows its outdated root
		case !issues_model.IsErrCommentNotExist(err):
			return err
		}
	}
	if err := lead.LoadIssue(ctx); err != nil {
		return err
	}
	r := requests[lead.IssueID]
	if r == nil {
		var err error
		if r, err = openRequest(ctx, lead.Issue); err != nil {
			return err
		}
		requests[lead.IssueID] = r
	}

	row := rows[lead.ID]
	was := position{path: lead.TreePath, line: lead.Line}
	if lead.ID == key {
		was.start = int64(row.LineStart)
	}
	target := r.head
	if was.line < 0 {
		target = r.base
	}
	now, ok := was, false
	// a missing anchor commit outdates the whole thread (A-370 N3)
	if !rootOutdated && r.gitRepo.IsObjectExist(ctx, row.AnchorSHA) {
		var err error
		if now, ok, err = mapPosition(ctx, r.gitRepo, was, row.AnchorSHA, target, r.base, r.head, r.names); err != nil {
			return err
		}
	}
	anchor := row.AnchorSHA
	if ok {
		if row.AnchorSHA == target && now == was {
			return nil
		}
		anchor = target
	}
	// shortcut: claiming an unchanged anchor counts the matched row on SQLite and PostgreSQL, not on MySQL.
	return db.WithTx(ctx, func(ctx context.Context) error {
		claimed, err := slithub_reviewcomment_model.Claim(ctx, lead.ID, row.AnchorSHA, anchor)
		if err != nil {
			return err
		}
		if !claimed {
			return errMoved
		}
		for _, c := range thread {
			if !ok {
				c.Invalidated = true
				if err := issues_model.UpdateCommentInvalidate(ctx, c); err != nil {
					return err
				}
				continue
			}
			var start int64
			if c.ID == key {
				start = now.start
			}
			if err := slithub_reviewcomment_model.MoveLine(ctx, c.ID, now.line, start, anchor); err != nil {
				return err
			}
		}
		return nil
	})
}
