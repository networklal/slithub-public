// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package environment holds deployment environments, their rules and secrets, and the gate that decides whether a job
// of an environment may start (contract W18-PLANS01, BR-PLANS-01-011). The gate and the secret release live in a model
// package because models/actions and models/secret, which run them, cannot import a service.
package environment

import (
	"context"
	"strings"

	"gitea.dev/models/db"
	"gitea.dev/models/slithub/erasure"
	"gitea.dev/modules/timeutil"

	"xorm.io/builder"
)

// Branch policies of an environment.
const (
	PolicyAll       = ""
	PolicyProtected = "protected"
	PolicyCustom    = "custom"
)

// States of a deployment review.
const (
	StateApproved = "approved"
	StateRejected = "rejected"
)

// Environment is one deployment environment of a repository.
type Environment struct {
	ID               int64              `xorm:"pk autoincr"`
	RepoID           int64              `xorm:"INDEX UNIQUE(name) NOT NULL"`
	Name             string             `xorm:"VARCHAR(255) NOT NULL"`
	LowerName        string             `xorm:"VARCHAR(255) UNIQUE(name) NOT NULL"`
	BranchPolicy     string             `xorm:"VARCHAR(16) NOT NULL DEFAULT ''"`
	RequireReviewers bool               `xorm:"NOT NULL DEFAULT false"`
	CreatedUnix      timeutil.TimeStamp `xorm:"created"`
	UpdatedUnix      timeutil.TimeStamp `xorm:"updated"`
}

func (Environment) TableName() string { return "slithub_environment" }

// Reviewer is one named approver.
type Reviewer struct {
	ID            int64 `xorm:"pk autoincr"`
	EnvironmentID int64 `xorm:"INDEX UNIQUE(entry) NOT NULL"`
	UserID        int64 `xorm:"INDEX UNIQUE(entry) NOT NULL"`
}

func (Reviewer) TableName() string { return "slithub_environment_reviewer" }

// Branch is one branch name pattern of a custom policy.
type Branch struct {
	ID            int64  `xorm:"pk autoincr"`
	EnvironmentID int64  `xorm:"INDEX UNIQUE(entry) NOT NULL"`
	Name          string `xorm:"VARCHAR(255) UNIQUE(entry) NOT NULL"`
}

func (Branch) TableName() string { return "slithub_environment_branch" }

// Secret is one environment secret, Data encrypted with SECRET_KEY.
type Secret struct {
	ID            int64              `xorm:"pk autoincr"`
	EnvironmentID int64              `xorm:"INDEX UNIQUE(entry) NOT NULL"`
	Name          string             `xorm:"VARCHAR(255) UNIQUE(entry) NOT NULL"`
	Data          string             `xorm:"LONGTEXT NOT NULL"`
	CreatedUnix   timeutil.TimeStamp `xorm:"created"`
	UpdatedUnix   timeutil.TimeStamp `xorm:"updated"`
}

func (Secret) TableName() string { return "slithub_environment_secret" }

// Review is one decision about one environment of one run attempt.
type Review struct {
	ID            int64              `xorm:"pk autoincr"`
	RunID         int64              `xorm:"UNIQUE(entry) NOT NULL"`
	RunAttemptID  int64              `xorm:"UNIQUE(entry) NOT NULL"`
	EnvironmentID int64              `xorm:"INDEX UNIQUE(entry) NOT NULL"`
	UserID        int64              `xorm:"NOT NULL"`
	State         string             `xorm:"VARCHAR(16) NOT NULL"`
	Comment       string             `xorm:"TEXT"`
	CreatedUnix   timeutil.TimeStamp `xorm:"created"`
}

func (Review) TableName() string { return "slithub_deployment_review" }

func init() {
	db.RegisterModel(new(Environment))
	db.RegisterModel(new(Reviewer))
	db.RegisterModel(new(Branch))
	db.RegisterModel(new(Secret))
	db.RegisterModel(new(Review))
	erasure.RegisterCleaner("slithub_environment_reviewer", DeleteUserRows)
	erasure.RegisterActorColumn("slithub_deployment_review", "user_id")
}

// Get returns the repository's environment of that name without regard to case, or nil.
func Get(ctx context.Context, repoID int64, name string) (*Environment, error) {
	env := &Environment{}
	has, err := db.GetEngine(ctx).Where("repo_id = ? AND lower_name = ?", repoID, strings.ToLower(name)).Get(env)
	if err != nil || !has {
		return nil, err
	}
	return env, nil
}

// List returns the repository's environments ordered by name, and their total; a zero opts lists all.
func List(ctx context.Context, repoID int64, opts db.ListOptions) ([]*Environment, int64, error) {
	sess := db.GetEngine(ctx).Where("repo_id = ?", repoID).Asc("lower_name")
	if opts.PageSize > 0 {
		db.SetSessionPagination(sess, &opts)
	}
	var list []*Environment
	total, err := sess.FindAndCount(&list)
	return list, total, err
}

func rows[T any](ctx context.Context, envID int64, order string) ([]*T, error) {
	var list []*T
	err := db.GetEngine(ctx).Where("environment_id = ?", envID).Asc(order).Find(&list)
	return list, err
}

// ReviewerIDs returns the user IDs of the named reviewers.
func ReviewerIDs(ctx context.Context, envID int64) ([]int64, error) {
	list, err := rows[Reviewer](ctx, envID, "user_id")
	ids := make([]int64, len(list))
	for i, r := range list {
		ids[i] = r.UserID
	}
	return ids, err
}

// Branches returns the branch patterns of the environment.
func Branches(ctx context.Context, envID int64) ([]*Branch, error) {
	return rows[Branch](ctx, envID, "id")
}

// Secrets returns the secret rows of the environment, still encrypted.
func Secrets(ctx context.Context, envID int64) ([]*Secret, error) {
	return rows[Secret](ctx, envID, "name")
}

// GetReview returns the decision of a run attempt for an environment, or nil.
func GetReview(ctx context.Context, runID, attemptID, envID int64) (*Review, error) {
	r := &Review{}
	has, err := db.GetEngine(ctx).Where("run_id = ? AND run_attempt_id = ? AND environment_id = ?", runID, attemptID, envID).Get(r)
	if err != nil || !has {
		return nil, err
	}
	return r, nil
}

func deleteRows(ctx context.Context, cond builder.Cond) error {
	for _, bean := range []any{new(Reviewer), new(Branch), new(Secret), new(Review)} {
		if _, err := db.GetEngine(ctx).Where(cond).Delete(bean); err != nil {
			return err
		}
	}
	return nil
}

// Delete removes one environment with its child rows; call it in a transaction.
func Delete(ctx context.Context, envID int64) error {
	if err := deleteRows(ctx, builder.Eq{"environment_id": envID}); err != nil {
		return err
	}
	_, err := db.GetEngine(ctx).ID(envID).Delete(new(Environment))
	return err
}

// DeleteRepoRows removes every environment of a purged repository.
func DeleteRepoRows(ctx context.Context, repoID int64) error {
	ids := builder.Select("id").From("slithub_environment").Where(builder.Eq{"repo_id": repoID})
	if err := deleteRows(ctx, builder.In("environment_id", ids)); err != nil {
		return err
	}
	_, err := db.GetEngine(ctx).Where("repo_id = ?", repoID).Delete(new(Environment))
	return err
}

// DeleteUserRows makes an erased account stop being a reviewer. RequireReviewers stays set, so the rule fails closed.
func DeleteUserRows(ctx context.Context, userID int64) (int64, error) {
	return db.GetEngine(ctx).Where("user_id = ?", userID).Delete(new(Reviewer))
}
