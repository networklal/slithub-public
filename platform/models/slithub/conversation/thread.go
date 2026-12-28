// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package conversation stores the timeline threads of issues and change requests (contract W18-COLLAB02 D5).
package conversation // slithub: BR-COLLAB-02-001

import (
	"context"
	"fmt"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/slithub/erasure"
	"gitea.dev/modules/globallock"
	"gitea.dev/modules/timeutil"
)

// CommentThread is one member of a thread; the root's row has CommentID == RootID and holds the resolution. A
// thread is resolved when ResolvedUnix > 0 (erasure may zero ResolvedBy).
type CommentThread struct {
	ID           int64              `xorm:"pk autoincr"`
	CommentID    int64              `xorm:"UNIQUE NOT NULL"`
	RootID       int64              `xorm:"INDEX NOT NULL"`
	IssueID      int64              `xorm:"INDEX NOT NULL"`
	RepoID       int64              `xorm:"INDEX NOT NULL"`
	ResolvedBy   int64              `xorm:"NOT NULL DEFAULT 0"`
	ResolvedUnix timeutil.TimeStamp `xorm:"NOT NULL DEFAULT 0"`
	CreatedUnix  timeutil.TimeStamp `xorm:"created"`
}

// TableName of CommentThread
func (CommentThread) TableName() string { return "slithub_comment_thread" }

func init() {
	db.RegisterModel(new(CommentThread))
	erasure.RegisterActorColumn("slithub_comment_thread", "resolved_by")
}

// Thread is a root with its replies, oldest row first.
type Thread struct {
	RootID       int64
	ReplyIDs     []int64
	ResolvedBy   int64
	ResolvedUnix timeutil.TimeStamp
}

// RecordReply adds reply to the thread of root, creating the root's row first. A lock, not insert-and-retry,
// serialises two first replies: a unique violation would abort a PostgreSQL transaction.
func RecordReply(ctx context.Context, root, reply *issues_model.Comment) error {
	if err := root.LoadIssue(ctx); err != nil {
		return err
	}
	return globallock.LockAndDo(ctx, fmt.Sprintf("slithub_comment_thread_%d", root.ID), func(ctx context.Context) error {
		return db.WithTx(ctx, func(ctx context.Context) error {
			has, err := db.GetEngine(ctx).Where("comment_id = ?", root.ID).Exist(new(CommentThread))
			if err != nil {
				return err
			}
			row := func(id int64) *CommentThread {
				return &CommentThread{CommentID: id, RootID: root.ID, IssueID: root.IssueID, RepoID: root.Issue.RepoID}
			}
			if !has {
				if err := db.Insert(ctx, row(root.ID)); err != nil {
					return err
				}
			}
			return db.Insert(ctx, row(reply.ID))
		})
	})
}

// ListByIssue returns the threads of an issue.
func ListByIssue(ctx context.Context, issueID int64) ([]*Thread, error) {
	var rows []*CommentThread
	if err := db.GetEngine(ctx).Where("issue_id = ?", issueID).OrderBy("id ASC").Find(&rows); err != nil {
		return nil, err
	}
	byRoot := map[int64]*Thread{}
	var threads []*Thread
	for _, r := range rows {
		t := byRoot[r.RootID]
		if t == nil {
			t = &Thread{RootID: r.RootID}
			byRoot[r.RootID] = t
			threads = append(threads, t)
		}
		if r.CommentID == r.RootID {
			t.ResolvedBy, t.ResolvedUnix = r.ResolvedBy, r.ResolvedUnix
		} else {
			t.ReplyIDs = append(t.ReplyIDs, r.CommentID)
		}
	}
	return threads, nil
}

// RootOf is the root ID of a reply, else commentID itself.
func RootOf(ctx context.Context, commentID int64) (int64, error) {
	row := new(CommentThread)
	has, err := db.GetEngine(ctx).Where("comment_id = ?", commentID).Get(row)
	if err != nil || !has {
		return commentID, err
	}
	return row.RootID, nil
}

// HasReply reports whether the thread holds a reply whose comment still exists.
func HasReply(ctx context.Context, rootID int64) (bool, error) {
	return db.GetEngine(ctx).Table("slithub_comment_thread").
		Join("INNER", "comment", "comment.id = slithub_comment_thread.comment_id").
		Where("slithub_comment_thread.root_id = ? AND slithub_comment_thread.comment_id <> ?", rootID, rootID).
		Exist()
}

// SetResolved resolves or reopens the thread of the root's row; repeating a resolve keeps the first resolver.
func SetResolved(ctx context.Context, rootID, doerID int64, resolved bool) error {
	sess := db.GetEngine(ctx).Where("comment_id = ? AND root_id = ?", rootID, rootID).Cols("resolved_by", "resolved_unix")
	row := &CommentThread{}
	if resolved {
		sess = sess.And("resolved_unix = 0")
		row.ResolvedBy, row.ResolvedUnix = doerID, timeutil.TimeStampNow()
	}
	_, err := sess.Update(row)
	return err
}

// CountOpenThreads counts the unresolved threads of an issue that have an existing root and an existing reply.
func CountOpenThreads(ctx context.Context, issueID int64) (int, error) {
	n, err := db.GetEngine(ctx).Table("slithub_comment_thread").
		Join("INNER", "comment", "comment.id = slithub_comment_thread.comment_id").
		Where("slithub_comment_thread.issue_id = ? AND slithub_comment_thread.resolved_unix = 0", issueID).
		And("slithub_comment_thread.comment_id = slithub_comment_thread.root_id").
		And("slithub_comment_thread.root_id IN (SELECT m.root_id FROM slithub_comment_thread m INNER JOIN comment c ON c.id = m.comment_id WHERE m.issue_id = ? AND m.comment_id <> m.root_id)", issueID).
		Count()
	return int(n), err
}

// DeleteRepoRows removes the rows of a deleted repository.
func DeleteRepoRows(ctx context.Context, repoID int64) error {
	_, err := db.GetEngine(ctx).Where("repo_id = ?", repoID).Delete(new(CommentThread))
	return err
}
