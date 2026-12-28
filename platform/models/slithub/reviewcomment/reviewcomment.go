// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package reviewcomment keeps the slithub data of a code comment: anchor commit, range start, thread root, resolve
// time and suggestion rejection (contract W18-CR03a D1, BR-CR-03-001). models/issues imports this package, so it
// never imports models/issues.
package reviewcomment

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/models/slithub/erasure"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/timeutil"
)

// ReviewComment is the side row of one upstream code comment. The range end is comment.line.
type ReviewComment struct {
	ID           int64              `xorm:"pk autoincr"`
	CommentID    int64              `xorm:"UNIQUE NOT NULL"`
	RepoID       int64              `xorm:"INDEX NOT NULL"`
	AnchorSHA    string             `xorm:"VARCHAR(64) NOT NULL DEFAULT ''"` // empty: not anchored
	LineStart    uint64             `xorm:"NOT NULL DEFAULT 0"`              // 0: single line, file comment or reply
	RootID       int64              `xorm:"NOT NULL DEFAULT 0"`              // 0: thread root
	ResolvedUnix timeutil.TimeStamp `xorm:"NOT NULL DEFAULT 0"`
	RejectedBy   int64              `xorm:"NOT NULL DEFAULT 0"`
	RejectedUnix timeutil.TimeStamp `xorm:"NOT NULL DEFAULT 0"`
}

func (ReviewComment) TableName() string { return "slithub_review_comment" }

func init() {
	db.RegisterModel(new(ReviewComment))
	erasure.RegisterCleaner("slithub_review_comment", forgetRejecter) // slithub: BR-CR-03-005 (R12)
}

// forgetRejecter erases the account from rejected_by and keeps the suggestion rejected: 0 would reopen it.
func forgetRejecter(ctx context.Context, userID int64) (int64, error) {
	return db.GetEngine(ctx).Where("rejected_by = ?", userID).Cols("rejected_by").Update(&ReviewComment{RejectedBy: user_model.GhostUserID})
}

// Get returns the row of the comment, or nil.
func Get(ctx context.Context, commentID int64) (*ReviewComment, error) {
	row := new(ReviewComment)
	has, err := db.GetEngine(ctx).Where("comment_id = ?", commentID).Get(row)
	if err != nil || !has {
		return nil, err
	}
	return row, nil
}

// ByComments returns the rows of the comments, keyed by comment ID.
func ByComments(ctx context.Context, ids []int64) (map[int64]*ReviewComment, error) {
	out := make(map[int64]*ReviewComment, len(ids))
	for len(ids) > 0 {
		n := min(len(ids), db.DefaultMaxInSize)
		var rows []*ReviewComment
		if err := db.GetEngine(ctx).In("comment_id", ids[:n]).Find(&rows); err != nil {
			return nil, err
		}
		for _, row := range rows {
			out[row.CommentID] = row
		}
		ids = ids[n:]
	}
	return out, nil
}

// Upsert writes the whole row of row.CommentID.
func Upsert(ctx context.Context, row *ReviewComment) error {
	old, err := Get(ctx, row.CommentID)
	if err != nil {
		return err
	}
	if old == nil {
		_, err = db.GetEngine(ctx).Insert(row)
		return err
	}
	row.ID = old.ID
	_, err = db.GetEngine(ctx).ID(old.ID).AllCols().Update(row)
	return err
}

// Claim moves the anchor of a row from "from" to "to"; false means another run moved it first (D3, A-414 item 6).
func Claim(ctx context.Context, commentID int64, from, to string) (bool, error) {
	n, err := db.GetEngine(ctx).Where("comment_id = ? AND anchor_sha = ?", commentID, from).
		Cols("anchor_sha").Update(&ReviewComment{AnchorSHA: to})
	return n > 0, err
}

// MoveLine sets the line of the upstream comment and the range start and anchor of its row.
func MoveLine(ctx context.Context, commentID, line, start int64, anchor string) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		if _, err := db.GetEngine(ctx).Exec("UPDATE `comment` SET line=? WHERE id=?", line, commentID); err != nil {
			return err
		}
		_, err := db.GetEngine(ctx).Where("comment_id = ?", commentID).Cols("line_start", "anchor_sha").
			Update(&ReviewComment{LineStart: uint64(start), AnchorSHA: anchor})
		return err
	})
}

// ensure inserts an unanchored row for the comment when it has none.
func ensure(ctx context.Context, commentID, repoID int64) error {
	old, err := Get(ctx, commentID)
	if err != nil || old != nil {
		return err
	}
	_, err = db.GetEngine(ctx).Insert(&ReviewComment{CommentID: commentID, RepoID: repoID})
	return err
}

// SetResolved records the time a thread was resolved, or clears it.
func SetResolved(ctx context.Context, commentID, repoID int64, resolved bool) error {
	row := new(ReviewComment)
	if resolved {
		if err := ensure(ctx, commentID, repoID); err != nil {
			return err
		}
		row.ResolvedUnix = timeutil.TimeStampNow()
	}
	_, err := db.GetEngine(ctx).Where("comment_id = ?", commentID).Cols("resolved_unix").Update(row)
	return err
}

// SetRejected records who rejected the suggestion of a comment, or reopens it.
func SetRejected(ctx context.Context, commentID, repoID, doerID int64, rejected bool) error {
	row := new(ReviewComment)
	if rejected {
		if err := ensure(ctx, commentID, repoID); err != nil {
			return err
		}
		row.RejectedBy, row.RejectedUnix = doerID, timeutil.TimeStampNow()
	}
	_, err := db.GetEngine(ctx).Where("comment_id = ?", commentID).Cols("rejected_by", "rejected_unix").Update(row)
	return err
}

// DeleteIssueRows removes the rows of the comments of a deleted issue; call it before the comments go. It names the
// table comment, because models/issues imports this package (BR-CR-03-001).
func DeleteIssueRows(ctx context.Context, issueID int64) error {
	_, err := db.GetEngine(ctx).Where("comment_id IN (SELECT id FROM comment WHERE issue_id = ?)", issueID).Delete(new(ReviewComment))
	return err
}

// DeleteRepoRows removes the rows of a deleted repository (D14).
func DeleteRepoRows(ctx context.Context, repoID int64) error {
	_, err := db.GetEngine(ctx).Where("repo_id = ?", repoID).Delete(new(ReviewComment))
	return err
}
