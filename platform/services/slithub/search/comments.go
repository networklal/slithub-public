// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package search

import (
	"context"
	"strconv"
	"strings"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/slithub/refsearch"
	"gitea.dev/models/unit"

	"xorm.io/builder"
)

// visibleComments are the comments of the repository's items doer may read; another user's pending review stays
// private (A-414 4).
func visibleComments(r *Request) builder.Cond {
	var doerID int64
	if r.Doer != nil {
		doerID = r.Doer.ID
	}
	kinds := builder.NewCond()
	if r.Scope.Perm.CanRead(unit.TypeIssues) && !unit.TypeIssues.UnitGlobalDisabled() {
		kinds = kinds.Or(builder.Eq{"issue.is_pull": false})
	}
	if r.Scope.Perm.CanRead(unit.TypePullRequests) && !unit.TypePullRequests.UnitGlobalDisabled() {
		kinds = kinds.Or(builder.Eq{"issue.is_pull": true})
	}
	if !kinds.IsValid() {
		kinds = never()
	}
	return builder.And(builder.Eq{"issue.repo_id": r.Scope.Repo.ID}, kinds,
		builder.Expr("NOT EXISTS (SELECT 1 FROM review WHERE review.id = comment.review_id AND review.type = ? AND review.reviewer_id <> ?)",
			issues_model.ReviewTypePending, doerID))
}

func comments(ctx context.Context, r *Request, page int) (result, error) {
	var out result
	cond := visibleComments(r).And(
		builder.In("comment.type", issues_model.CommentTypeComment, issues_model.CommentTypeCode, issues_model.CommentTypeReview),
		refsearch.Contains("comment.content", r.Text))
	var err error
	if out.total, err = db.GetEngine(ctx).Table("comment").Join("INNER", "issue", "issue.id = comment.issue_id").
		Where(cond).Count(); err != nil {
		return out, err
	}
	var list issues_model.CommentList
	if err := db.GetEngine(ctx).Table("comment").Join("INNER", "issue", "issue.id = comment.issue_id").Where(cond).
		Select("comment.*").Desc("comment.created_unix", "comment.id").Limit(pageSize(), (page-1)*pageSize()).Find(&list); err != nil {
		return out, err
	}
	for _, c := range list {
		issue, err := issues_model.GetIssueByID(ctx, c.IssueID)
		if err != nil {
			return out, err
		}
		issue.Repo = r.Scope.Repo
		out.items = append(out.items, Item{Title: issue.Title, URL: issue.Link() + "#issuecomment-" + strconv.FormatInt(c.ID, 10), Lines: []string{snippet(c.Content)}})
	}
	return out, nil
}

// thread is the key of one discussion thread (A-414 5).
type thread struct {
	IssueID, ReviewID int64
	TreePath          string
	Line              int64
	Invalidated       bool
}

// threads groups the comments of code into threads and keeps those that hold text in any of them, newest first. It
// reads the key columns only, so neither a comment text nor a list of IDs grows with the repository.
func threads(ctx context.Context, code builder.Cond, text string) ([]thread, error) {
	where, args, err := builder.ToSQL(code)
	if err != nil {
		return nil, err
	}
	having, more, err := builder.ToSQL(refsearch.Contains("comment.content", text))
	if err != nil {
		return nil, err
	}
	const key = "comment.issue_id, comment.review_id, comment.tree_path, comment.line, comment.invalidated"
	var list []thread
	return list, db.GetEngine(ctx).SQL("SELECT "+key+" FROM comment INNER JOIN issue ON issue.id = comment.issue_id WHERE "+where+
		" GROUP BY "+key+" HAVING SUM(CASE WHEN "+having+" THEN 1 ELSE 0 END) > 0"+
		" ORDER BY MIN(comment.created_unix) DESC, MIN(comment.id) DESC LIMIT "+strconv.Itoa(maxThreads), append(args, more...)...).Find(&list)
}

// rootComment is the first comment of t: it gives the link, the text and the state.
func rootComment(ctx context.Context, code builder.Cond, t thread) (*issues_model.Comment, error) {
	var list issues_model.CommentList
	if err := db.GetEngine(ctx).Table("comment").Join("INNER", "issue", "issue.id = comment.issue_id").
		Where(code.And(builder.Eq{"comment.issue_id": t.IssueID, "comment.tree_path": t.TreePath, "comment.line": t.Line})).
		Select("comment.id, comment.review_id, comment.invalidated").Asc("comment.created_unix", "comment.id").Find(&list); err != nil {
		return nil, err
	}
	for _, c := range list {
		if c.ReviewID == t.ReviewID && c.Invalidated == t.Invalidated {
			return issues_model.GetCommentByID(ctx, c.ID)
		}
	}
	return nil, nil
}

// discussions lists the code comment threads of change requests that hold the words in any comment (SA-8).
func discussions(ctx context.Context, r *Request, page int) (result, error) {
	var out result
	code := visibleComments(r).And(builder.Eq{"comment.type": issues_model.CommentTypeCode, "issue.is_pull": true})
	found, err := threads(ctx, code, r.Text)
	if err != nil {
		return out, err
	}
	out.total = int64(len(found))
	for _, t := range pageOf(found, page) {
		c, err := rootComment(ctx, code, t)
		if err != nil {
			return out, err
		} else if c == nil {
			continue
		}
		issue, err := issues_model.GetIssueByID(ctx, t.IssueID)
		if err != nil {
			return out, err
		}
		issue.Repo = r.Scope.Repo
		line, state := strconv.FormatInt(max(c.Line, -c.Line), 10), "unresolved"
		if c.ResolveDoerID != 0 {
			state = "resolved"
		}
		out.items = append(out.items, Item{
			Title: strings.ToValidUTF8(c.TreePath, "") + ":" + line, URL: issue.Link() + "/files#issuecomment-" + strconv.FormatInt(c.ID, 10),
			Lines: []string{snippet(c.Content)}, State: state,
		})
	}
	return out, nil
}
