// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package mergequeue stores the merge queue of a target branch (contract W18-CR05a D1, BR-CR-05-017).
// models/git and models/slithub/runner import it, so it imports neither them nor models/issues or models/actions.
package mergequeue

import (
	"context"
	"strings"

	"gitea.dev/models/db"
	"gitea.dev/models/slithub/erasure"
	"gitea.dev/modules/git"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"

	"xorm.io/builder"
)

// QueueBranchPrefix is the namespace the platform keeps for queue branches.
const QueueBranchPrefix = "slithub-queue/"

// NotQueueBranches stands before "--branches" in a rev-list: a queue branch holds the commits of forks, which no push
// check has read, so it does not make a commit known.
const NotQueueBranches = "--exclude=" + QueueBranchPrefix + "*"

// Entry states.
const (
	StateQueued  = "queued"
	StateBlocked = "blocked"
	StateMerging = "merging"
	StateMerged  = "merged"
	StateDropped = "dropped"
	StateRemoved = "removed"
)

var liveStates = []string{StateQueued, StateBlocked, StateMerging}

// Branch is a target branch with an enabled queue.
type Branch struct {
	ID          int64              `xorm:"pk autoincr"`
	RepoID      int64              `xorm:"UNIQUE(repo_branch) INDEX NOT NULL"`
	BranchName  string             `xorm:"VARCHAR(255) UNIQUE(repo_branch) NOT NULL"`
	CreatedUnix timeutil.TimeStamp `xorm:"created"`
}

func (Branch) TableName() string { return "slithub_merge_queue_branch" }

// Entry is one request in a queue. Position is 0 once the entry has ended.
type Entry struct {
	ID            int64              `xorm:"pk autoincr"`
	RepoID        int64              `xorm:"INDEX(repo_base) NOT NULL"`
	BaseBranch    string             `xorm:"VARCHAR(255) INDEX(repo_base) NOT NULL"`
	PullID        int64              `xorm:"INDEX NOT NULL"`
	Position      int                `xorm:"INT NOT NULL DEFAULT 0"`
	DoerID        int64              `xorm:"NOT NULL"`
	HeadCommitID  string             `xorm:"VARCHAR(64) NOT NULL"`
	QueueBranch   string             `xorm:"VARCHAR(255) NOT NULL DEFAULT ''"`
	QueueCommitID string             `xorm:"VARCHAR(64) INDEX NOT NULL DEFAULT ''"`
	BaseTreeID    string             `xorm:"VARCHAR(64) NOT NULL DEFAULT ''"`
	State         string             `xorm:"VARCHAR(10) NOT NULL"`
	Reason        string             `xorm:"TEXT"`
	CreatedUnix   timeutil.TimeStamp `xorm:"created"`
	UpdatedUnix   timeutil.TimeStamp `xorm:"updated"`
}

func (Entry) TableName() string { return "slithub_merge_queue_entry" }

// IsLive reports whether the entry is still in its queue.
func (e *Entry) IsLive() bool {
	return e.State == StateQueued || e.State == StateBlocked || e.State == StateMerging
}

func init() {
	db.RegisterModel(new(Branch))
	db.RegisterModel(new(Entry))
	erasure.RegisterActorColumn("slithub_merge_queue_entry", "doer_id")
}

// IsQueueBranch is true for the whole kept namespace, "slithub-queue" itself included.
func IsQueueBranch(name string) bool {
	return name+"/" == QueueBranchPrefix || strings.HasPrefix(name, QueueBranchPrefix)
}

// IsQueueRef is IsQueueBranch for a full ref.
func IsQueueRef(ref git.RefName) bool {
	return ref.IsBranch() && IsQueueBranch(ref.BranchName())
}

// HasQueue reports whether any branch of the repository has a queue.
func HasQueue(ctx context.Context, repoID int64) (bool, error) {
	return db.GetEngine(ctx).Where("repo_id = ?", repoID).Exist(new(Branch))
}

// Branches lists the queue-enabled branches of a repository by name.
func Branches(ctx context.Context, repoID int64) ([]*Branch, error) {
	var list []*Branch
	return list, db.GetEngine(ctx).Where("repo_id = ?", repoID).Asc("branch_name").Find(&list)
}

// IsQueueBranchEnabled reports whether the exact branch has a queue.
func IsQueueBranchEnabled(ctx context.Context, repoID int64, branch string) (bool, error) {
	b := new(Branch)
	has, err := db.GetEngine(ctx).Where("repo_id = ? AND branch_name = ?", repoID, branch).Get(b)
	// a case-insensitive column collation must not widen the queue to another branch
	return has && b.BranchName == branch, err
}

// GetBranchByRepoAndID reads a queue only through its own repository; there is no lookup by ID alone.
func GetBranchByRepoAndID(ctx context.Context, repoID, id int64) (*Branch, error) {
	b := new(Branch)
	has, err := db.GetEngine(ctx).Where("repo_id = ? AND id = ?", repoID, id).Get(b)
	if err != nil {
		return nil, err
	} else if !has {
		return nil, util.NewNotExistErrorf("merge queue not found")
	}
	return b, nil
}

// InsertBranch enables a queue.
func InsertBranch(ctx context.Context, b *Branch) error { return db.Insert(ctx, b) }

// DeleteBranch removes the queue row of a repository.
func DeleteBranch(ctx context.Context, repoID, id int64) error {
	_, err := db.GetEngine(ctx).Where("repo_id = ? AND id = ?", repoID, id).Delete(new(Branch))
	return err
}

// LiveEntries lists the queue of a branch in position order.
func LiveEntries(ctx context.Context, repoID int64, branch string) ([]*Entry, error) {
	var list []*Entry
	return list, db.GetEngine(ctx).Where("repo_id = ? AND base_branch = ?", repoID, branch).In("state", liveStates).Asc("position", "id").Find(&list)
}

// AllLiveEntries lists the live entries of every repository.
func AllLiveEntries(ctx context.Context) ([]*Entry, error) {
	var list []*Entry
	return list, db.GetEngine(ctx).In("state", liveStates).Find(&list)
}

// LivePullIDs selects the requests that wait in a queue, for the search qualifier is:queued (W18-SEARCH01b SR-8).
func LivePullIDs() *builder.Builder {
	return builder.Select("pull_id").From("slithub_merge_queue_entry").Where(builder.In("state", liveStates))
}

func getEntry(has bool, err error, e *Entry) (*Entry, error) {
	if err != nil || !has {
		return nil, err
	}
	return e, nil
}

// LiveEntryByPull returns nil when the request is not queued.
func LiveEntryByPull(ctx context.Context, pullID int64) (*Entry, error) {
	e := new(Entry)
	has, err := db.GetEngine(ctx).Where("pull_id = ?", pullID).In("state", liveStates).Get(e)
	return getEntry(has, err, e)
}

// LatestEntryByPull returns the newest entry of the request, or nil.
func LatestEntryByPull(ctx context.Context, pullID int64) (*Entry, error) {
	e := new(Entry)
	has, err := db.GetEngine(ctx).Where("pull_id = ?", pullID).Desc("id").Get(e)
	return getEntry(has, err, e)
}

// LiveEntryByQueueCommit returns the live entry built as sha, or nil.
func LiveEntryByQueueCommit(ctx context.Context, repoID int64, sha string) (*Entry, error) {
	if sha == "" {
		return nil, nil
	}
	e := new(Entry)
	has, err := db.GetEngine(ctx).Where("repo_id = ? AND queue_commit_id = ?", repoID, sha).In("state", liveStates).Get(e)
	return getEntry(has, err, e)
}

// StatusCommitFor returns the commit whose statuses gate the request: its queue commit while it is queued and built.
func StatusCommitFor(ctx context.Context, pullID int64) (string, error) {
	e, err := LiveEntryByPull(ctx, pullID)
	if err != nil || e == nil {
		return "", err
	}
	return e.QueueCommitID, nil
}

// BranchNames lists the queue branches that live entries of the repository hold.
func BranchNames(ctx context.Context, repoID int64) ([]string, error) {
	var names []string
	err := db.GetEngine(ctx).Table("slithub_merge_queue_entry").Where("repo_id = ? AND queue_branch <> ''", repoID).
		In("state", liveStates).Cols("queue_branch").Find(&names)
	return names, err
}

// UpdateLive writes the named columns of an entry that is still live. It reports false when the entry has ended
// meanwhile, so a finished entry is never written again.
func UpdateLive(ctx context.Context, e *Entry, cols ...string) (bool, error) {
	n, err := db.GetEngine(ctx).ID(e.ID).In("state", liveStates).Cols(cols...).Update(e)
	return n > 0, err
}

// EndSkipped ends an entry that waits for the queue, not one the queue is merging (contract D6, lock rule).
func EndSkipped(ctx context.Context, id int64, reason string) (bool, error) {
	n, err := db.GetEngine(ctx).ID(id).In("state", StateQueued, StateBlocked).Cols("state", "reason", "position").
		Update(&Entry{State: StateRemoved, Reason: reason})
	return n > 0, err
}

// PurgeBranchRow deletes the row of the branch table, so a queue branch leaves no deleted-branch record.
func PurgeBranchRow(ctx context.Context, repoID int64, name string) error {
	_, err := db.GetEngine(ctx).Exec("DELETE FROM branch WHERE repo_id = ? AND name = ?", repoID, name)
	return err
}

// DeleteRepoRows removes the queues of a deleted repository.
func DeleteRepoRows(ctx context.Context, repoID int64) error {
	if _, err := db.GetEngine(ctx).Where("repo_id = ?", repoID).Delete(new(Entry)); err != nil {
		return err
	}
	_, err := db.GetEngine(ctx).Where("repo_id = ?", repoID).Delete(new(Branch))
	return err
}
