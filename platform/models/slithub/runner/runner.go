// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package runner holds the runner and job limit data that models and the stop path need (contract S10 section 3,
// decision contract C6): the slithub_task_stop reasons, the registry scope of a runner or token and the secret
// gate. models/secret imports it, so it imports no services package.
package runner

import (
	"context"
	"time"

	actions_model "gitea.dev/models/actions"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_branchrule_model "gitea.dev/models/slithub/branchrule"
	slithub_mergequeue_model "gitea.dev/models/slithub/mergequeue" // slithub: BR-CR-05-017
	policy_model "gitea.dev/models/slithub/policy"
	"gitea.dev/modules/git"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/timeutil"
	webhook_module "gitea.dev/modules/webhook" // slithub: BR-CR-05-017
)

// Rule of a job cancelled by upstream CancelAbandonedJobs (queue and approval wait, S10 section 4).
const RuleAbandonedJob = "ABANDONED_JOB_TIMEOUT"

// TaskStop names the limit that stopped a job (BR-PLANS-06-010, C6 Q9). The first reason wins.
type TaskStop struct {
	JobID       int64  `xorm:"pk"`
	TaskID      int64  `xorm:"INDEX NOT NULL DEFAULT 0"`
	Rule        string `xorm:"VARCHAR(64) NOT NULL"`
	CreatedUnix int64  `xorm:"NOT NULL"`
}

func (TaskStop) TableName() string { return "slithub_task_stop" }

func init() {
	db.RegisterModel(new(TaskStop))
}

func insertStop(ctx context.Context, jobID, taskID int64, rule string) error {
	has, err := db.GetEngine(ctx).Exist(&TaskStop{JobID: jobID})
	if err != nil || has {
		return err
	}
	_, err = db.GetEngine(ctx).Insert(&TaskStop{JobID: jobID, TaskID: taskID, Rule: rule, CreatedUnix: time.Now().Unix()})
	if err != nil {
		// a parallel stop inserted the row first: a duplicate key counts as "row exists" (X8-17)
		if has, xerr := db.GetEngine(ctx).Exist(&TaskStop{JobID: jobID}); xerr == nil && has {
			return nil
		}
	}
	return err
}

// MarkStopped writes a row with rule for every running task started before cutoff; existing rows are kept.
func MarkStopped(ctx context.Context, cutoff timeutil.TimeStamp, rule string) error {
	tasks, err := db.Find[actions_model.ActionTask](ctx, actions_model.FindTaskOptions{Status: actions_model.StatusRunning, StartedBefore: cutoff})
	if err != nil {
		return err
	}
	for _, t := range tasks {
		if err := insertStop(ctx, t.JobID, t.ID, rule); err != nil {
			return err
		}
	}
	return nil
}

// MarkRunStops writes a row with rule for every running task whose run started before cutoff and returns those tasks.
func MarkRunStops(ctx context.Context, cutoff timeutil.TimeStamp, rule string) ([]*actions_model.ActionTask, error) {
	var tasks []*actions_model.ActionTask
	err := db.GetEngine(ctx).Table("action_task").Select("action_task.*").
		Join("INNER", "action_run_job", "action_run_job.id = action_task.job_id").
		Join("INNER", "action_run", "action_run.id = action_run_job.run_id").
		Where("action_task.status = ? AND action_run.started > 0 AND action_run.started < ?", actions_model.StatusRunning, cutoff).
		Find(&tasks)
	if err != nil {
		return nil, err
	}
	for _, t := range tasks {
		if err := insertStop(ctx, t.JobID, t.ID, rule); err != nil {
			return nil, err
		}
	}
	return tasks, nil
}

// MarkJobs writes a row with rule and task 0 for every job; existing rows are kept.
func MarkJobs(ctx context.Context, jobs []*actions_model.ActionRunJob, rule string) error {
	for _, j := range jobs {
		if err := insertStop(ctx, j.ID, j.TaskID, rule); err != nil {
			return err
		}
	}
	return nil
}

// GetStop returns the stop row of the job, nil when no limit stopped it.
func GetStop(ctx context.Context, jobID int64) (*TaskStop, error) {
	s := &TaskStop{}
	has, err := db.GetEngine(ctx).ID(jobID).Get(s)
	if err != nil || !has {
		return nil, err
	}
	return s, nil
}

// IsStopped reports whether a limit stopped the job; a read error counts as not stopped (upstream status then).
func IsStopped(ctx context.Context, jobID int64) bool {
	s, err := GetStop(ctx, jobID)
	if err != nil {
		log.Warn("slithub task stop %d: %v", jobID, err)
	}
	return s != nil
}

// ScopeOf is the registry scope of a runner or registration token (C6 section 2): instance when both IDs are 0,
// the owner's scope for an owner, the repository owner's scope for a repository.
func ScopeOf(ctx context.Context, ownerID, repoID int64) (registry.Scope, error) {
	if repoID != 0 {
		repo, err := repo_model.GetRepositoryByID(ctx, repoID)
		if err != nil {
			return registry.Scope{}, err
		}
		ownerID = repo.OwnerID
	}
	if ownerID == 0 {
		return registry.Scope{Kind: registry.ScopeInstance}, nil
	}
	return policy_model.OwnerScope(ownerID), nil
}

// RegistrationEnabled reports actions.runner_registration_enabled at ScopeOf(ownerID, repoID); errors count as off.
func RegistrationEnabled(ctx context.Context, ownerID, repoID int64) bool {
	s, err := ScopeOf(ctx, ownerID, repoID)
	if err != nil {
		log.Warn("slithub runner scope %d/%d: %v", ownerID, repoID, err)
		return false
	}
	return registry.Bool(registry.KeyActionsRunnerRegistrationEnabled, s)
}

// SecretsAllowed reports whether secrets other than the job token reach the run (C6 4.5): its ref is a protected
// branch, or actions.secrets_unprotected_refs is true at the repository. Fork pull requests are refused by the caller.
func SecretsAllowed(ctx context.Context, run *actions_model.ActionRun) bool {
	if ref := git.RefName(run.Ref); slithub_mergequeue_model.IsQueueRef(ref) { // slithub: BR-CR-05-017
		if run.Event != webhook_module.HookEventMergeQueue { // slithub: BR-CR-05-017 e.g. a workflow dispatched by hand
			return false // slithub: BR-CR-05-017
		} // slithub: BR-CR-05-017 no protected-branch check: only the switch decides
	} else if ref.IsBranch() { // slithub: BR-CR-05-017
		ok, err := slithub_branchrule_model.GuardedBranch(ctx, run.RepoID, ref.BranchName()) // slithub: BR-REPO-05-001
		if err != nil {
			log.Warn("slithub secrets of run %d: %v", run.ID, err)
			return false
		}
		if ok {
			return true
		}
	}
	return registry.Bool(registry.KeyActionsSecretsUnprotectedRefs,
		registry.Scope{Kind: registry.ScopeRepo, ID: run.RepoID, OrgID: run.OwnerID, Groups: grouptree.Ancestors(run.OwnerID)})
}
