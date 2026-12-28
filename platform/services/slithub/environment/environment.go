// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package environment manages deployment environments and their reviews (contract W18-PLANS01, BR-PLANS-01-011).
// Every write checks the doer itself, holds the repository's environment lock and records one audit event.
package environment

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	actions_model "gitea.dev/models/actions"
	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	secret_model "gitea.dev/models/secret"
	model "gitea.dev/models/slithub/environment"
	"gitea.dev/models/slithub/grouprole" // slithub: BR-GOV-02-008
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/glob"
	"gitea.dev/modules/globallock"
	secret_module "gitea.dev/modules/secret"
	"gitea.dev/modules/setting"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	"gitea.dev/services/secrets"
	slithub_audit "gitea.dev/services/slithub/audit"
)

var (
	ActionCreate       = audit_model.Define("environment_create", "Created a deployment environment in {scope}.")
	ActionUpdate       = audit_model.Define("environment_update", "Changed a deployment environment in {scope}.")
	ActionDelete       = audit_model.Define("environment_delete", "Deleted a deployment environment in {scope}.")
	ActionSecretSet    = audit_model.Define("environment_secret_set", "Stored an environment secret in {scope}.")
	ActionSecretDelete = audit_model.Define("environment_secret_delete", "Deleted an environment secret in {scope}.")
	ActionReview       = audit_model.Define("deployment_review", "Reviewed a deployment in {scope}.")
)

const (
	// maxPerRequest bounds the permission queries of one request, and the branch patterns of one environment: the
	// gate compiles them on every runner pick (A-50; no BRD row sets it).
	maxPerRequest = 100
	maxName       = 255
	maxComment    = 65535 // the column
	maxValue      = secret_model.SecretDataMaxLength
)

var namePattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,255}$`)

func invalid(format string, args ...any) error {
	return util.ErrorWrap(util.ErrUnprocessableContent, format, args...)
}

var (
	errEnvNotFound    = util.NewNotExistErrorf("environment not found")
	errBranchNotFound = util.NewNotExistErrorf("branch policy not found")
	errSecretNotFound = util.NewNotExistErrorf("secret not found")
	errRunNotFound    = util.NewNotExistErrorf("run not found")
)

func requireAdmin(ctx context.Context, doer *user_model.User, repo *repo_model.Repository) error {
	if doer != nil {
		perm, err := access_model.GetDoerRepoPermission(ctx, repo, doer)
		if err != nil {
			return err
		}
		if perm.IsAdmin() {
			return nil
		}
	}
	return util.NewPermissionDeniedErrorf("only repository administrators can change environments")
}

// locked serialises the writes of one repository; the lock is taken before any transaction opens.
func locked(ctx context.Context, repo *repo_model.Repository, f func(context.Context) error) error {
	return globallock.LockAndDo(ctx, fmt.Sprintf("slithub_environment_%d", repo.ID), f)
}

func record(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, action audit_model.Action, before, after any) error {
	return slithub_audit.RecordTx(ctx, doer, action, audit.ScopeFromRepository(repo), before, after)
}

// write runs one change in a transaction and wakes the runners: a change can release or refuse a waiting job.
func write(ctx context.Context, repo *repo_model.Repository, f func(context.Context) error) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		if err := f(ctx); err != nil {
			return err
		}
		return actions_model.IncreaseTaskVersion(ctx, repo.OwnerID, repo.ID)
	})
}

// Get returns one environment of the repository.
func Get(ctx context.Context, repo *repo_model.Repository, name string) (*model.Environment, error) {
	env, err := model.Get(ctx, repo.ID, name)
	if err == nil && env == nil {
		err = errEnvNotFound
	}
	return env, err
}

// admin is the check of every write below an environment: administrator first, then the environment.
func admin(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, name string, f func(context.Context, *model.Environment) error) error {
	if err := requireAdmin(ctx, doer, repo); err != nil {
		return err
	}
	return locked(ctx, repo, func(ctx context.Context) error {
		env, err := Get(ctx, repo, name)
		if err != nil {
			return err
		}
		return f(ctx, env)
	})
}

func state(ctx context.Context, env *model.Environment) (map[string]any, error) {
	ids, err := model.ReviewerIDs(ctx, env.ID)
	if err != nil {
		return nil, err
	}
	branches, err := model.Branches(ctx, env.ID)
	if err != nil {
		return nil, err
	}
	names := make([]string, len(branches))
	for i, b := range branches {
		names[i] = b.Name
	}
	return map[string]any{"environment": env.Name, "require_reviewers": env.RequireReviewers, "reviewers": ids, "branch_policy": env.BranchPolicy, "branches": names}, nil
}

func checkReviewer(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, id int64) error {
	refused := invalid("reviewers: user %d cannot read this repository", id)
	u, err := user_model.GetUserByID(ctx, id)
	if user_model.IsErrUserNotExist(err) {
		return refused
	} else if err != nil {
		return err
	}
	if !u.IsIndividual() || !u.IsActive || u.ProhibitLogin {
		return refused
	}
	if !user_model.IsUserVisibleToViewer(ctx, u, doer) {
		collaborator, err := repo_model.IsCollaborator(ctx, repo.ID, u.ID)
		if err != nil {
			return err
		}
		if !collaborator {
			return refused
		}
	}
	perm, err := access_model.GetIndividualUserRepoPermission(ctx, repo, u)
	if err != nil {
		return err
	}
	if !perm.CanRead(unit.TypeActions) {
		return refused
	}
	return nil
}

func unique(ids []int64) []int64 {
	ids = slices.Clone(ids)
	slices.Sort(ids)
	return slices.Compact(ids)
}

func checkOption(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, name string, opt *api.SlithubEnvironmentOption) (ids []int64, policy string, err error) {
	switch {
	case !namePattern.MatchString(name):
		return nil, "", invalid(`environment name: use 1 to 255 letters, digits, ".", "_" or "-"`)
	case opt.WaitTimer != 0:
		return nil, "", invalid("wait_timer: not supported")
	case opt.PreventSelfReview:
		return nil, "", invalid("prevent_self_review: not supported")
	case opt.CanAdminsBypass:
		return nil, "", invalid("can_admins_bypass: not supported")
	}
	for _, r := range opt.Reviewers {
		if r == nil || r.Type != "User" {
			return nil, "", invalid("reviewers: only type User is supported")
		}
		ids = append(ids, r.ID)
	}
	if ids = unique(ids); len(ids) > maxPerRequest {
		return nil, "", invalid("reviewers: at most %d", maxPerRequest)
	}
	for _, id := range ids {
		if err := checkReviewer(ctx, doer, repo, id); err != nil {
			return nil, "", err
		}
	}
	if p := opt.DeploymentBranchPolicy; p != nil {
		if p.ProtectedBranches == p.CustomBranchPolicies {
			return nil, "", invalid("deployment_branch_policy: set exactly one of protected_branches and custom_branch_policies")
		}
		policy = model.PolicyProtected
		if p.CustomBranchPolicies {
			policy = model.PolicyCustom
		}
	}
	return ids, policy, nil
}

// Put creates an environment or replaces its whole rule set.
func Put(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, name string, opt *api.SlithubEnvironmentOption) (env *model.Environment, err error) {
	if err := requireAdmin(ctx, doer, repo); err != nil {
		return nil, err
	}
	err = locked(ctx, repo, func(ctx context.Context) error {
		ids, policy, err := checkOption(ctx, doer, repo, name, opt)
		if err != nil {
			return err
		}
		return write(ctx, repo, func(ctx context.Context) error {
			if env, err = model.Get(ctx, repo.ID, name); err != nil {
				return err
			}
			action, before := ActionCreate, map[string]any(nil)
			if env != nil {
				action = ActionUpdate
				if before, err = state(ctx, env); err != nil {
					return err
				}
				env.BranchPolicy, env.RequireReviewers = policy, len(ids) > 0
				if _, err := db.GetEngine(ctx).ID(env.ID).Cols("branch_policy", "require_reviewers").Update(env); err != nil {
					return err
				}
				if _, err := db.GetEngine(ctx).Where("environment_id = ?", env.ID).Delete(new(model.Reviewer)); err != nil {
					return err
				}
				if policy != model.PolicyCustom {
					if _, err := db.GetEngine(ctx).Where("environment_id = ?", env.ID).Delete(new(model.Branch)); err != nil {
						return err
					}
				}
			} else {
				env = &model.Environment{RepoID: repo.ID, Name: name, LowerName: strings.ToLower(name), BranchPolicy: policy, RequireReviewers: len(ids) > 0}
				if err := db.Insert(ctx, env); err != nil {
					return err
				}
			}
			for _, id := range ids {
				if err := db.Insert(ctx, &model.Reviewer{EnvironmentID: env.ID, UserID: id}); err != nil {
					return err
				}
			}
			after, err := state(ctx, env)
			if err != nil {
				return err
			}
			return record(ctx, doer, repo, action, before, after)
		})
	})
	if err != nil {
		return nil, err
	}
	return env, nil
}

// Delete removes an environment; its waiting jobs are released at the next poll.
func Delete(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, name string) error {
	return admin(ctx, doer, repo, name, func(ctx context.Context, env *model.Environment) error {
		return write(ctx, repo, func(ctx context.Context) error {
			before, err := state(ctx, env)
			if err != nil {
				return err
			}
			if err := model.Delete(ctx, env.ID); err != nil {
				return err
			}
			return record(ctx, doer, repo, ActionDelete, before, nil)
		})
	})
}

// changeBranches records a branch change as an update of the environment.
func changeBranches(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, env *model.Environment, change func(context.Context) error) error {
	return write(ctx, repo, func(ctx context.Context) error {
		before, err := state(ctx, env)
		if err != nil {
			return err
		}
		if err := change(ctx); err != nil {
			return err
		}
		after, err := state(ctx, env)
		if err != nil {
			return err
		}
		return record(ctx, doer, repo, ActionUpdate, before, after)
	})
}

// AddBranch adds a branch name pattern to a custom policy.
func AddBranch(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, envName, name, typ string) (branch *model.Branch, err error) {
	err = admin(ctx, doer, repo, envName, func(ctx context.Context, env *model.Environment) error {
		switch {
		case env.BranchPolicy != model.PolicyCustom:
			return invalid("deployment branch policies: environment %s does not use custom branch policies", env.Name)
		case typ != "" && typ != "branch":
			return invalid("type: only branch is supported")
		case name == "" || utf8.RuneCountInString(name) > maxName:
			return invalid("name: use 1 to 255 characters")
		}
		if _, err := glob.Compile(name, '/'); err != nil || strings.ContainsRune(name, 0) {
			return invalid("name: invalid pattern")
		}
		branches, err := model.Branches(ctx, env.ID)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(branches, func(b *model.Branch) bool { return b.Name == name }) {
			return util.NewAlreadyExistErrorf("branch policy %s already exists", name)
		}
		if len(branches) >= maxPerRequest {
			return invalid("deployment branch policies: at most %d", maxPerRequest)
		}
		branch = &model.Branch{EnvironmentID: env.ID, Name: name}
		return changeBranches(ctx, doer, repo, env, func(ctx context.Context) error { return db.Insert(ctx, branch) })
	})
	if err != nil {
		return nil, err
	}
	return branch, nil
}

// GetBranch returns one branch pattern of the environment.
func GetBranch(ctx context.Context, env *model.Environment, id int64) (*model.Branch, error) {
	branches, err := model.Branches(ctx, env.ID)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(branches, func(b *model.Branch) bool { return b.ID == id })
	if i < 0 {
		return nil, errBranchNotFound
	}
	return branches[i], nil
}

// DeleteBranch removes a branch name pattern.
func DeleteBranch(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, envName string, id int64) error {
	return admin(ctx, doer, repo, envName, func(ctx context.Context, env *model.Environment) error {
		branch, err := GetBranch(ctx, env, id)
		if err != nil {
			return err
		}
		return changeBranches(ctx, doer, repo, env, func(ctx context.Context) error {
			_, err := db.GetEngine(ctx).ID(branch.ID).Delete(new(model.Branch))
			return err
		})
	})
}

// ListSecrets returns the secret rows for their names; values are never decrypted here.
func ListSecrets(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, envName string) ([]*model.Secret, error) {
	if err := requireAdmin(ctx, doer, repo); err != nil {
		return nil, err
	}
	env, err := Get(ctx, repo, envName)
	if err != nil {
		return nil, err
	}
	return model.Secrets(ctx, env.ID)
}

func secretByName(ctx context.Context, envID int64, name string) (*model.Secret, error) {
	list, err := model.Secrets(ctx, envID)
	if err != nil {
		return nil, err
	}
	if i := slices.IndexFunc(list, func(s *model.Secret) bool { return s.Name == strings.ToUpper(name) }); i >= 0 {
		return list[i], nil
	}
	return nil, nil
}

// SetSecret creates or replaces an environment secret; names are stored upper case, as repository secrets.
func SetSecret(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, envName, name, value string) (created bool, err error) {
	err = admin(ctx, doer, repo, envName, func(ctx context.Context, env *model.Environment) error {
		if err := secrets.ValidateName(name); err != nil {
			return invalid("%s", err.Error())
		}
		switch {
		case len(name) > maxName:
			return invalid("name: at most 255 characters")
		case value == "":
			return invalid("value: required")
		case len(value) > maxValue:
			return invalid("value: at most 65536 bytes")
		}
		data, err := secret_module.EncryptSecret(setting.SecretKey, value)
		if err != nil {
			return err
		}
		return write(ctx, repo, func(ctx context.Context) error {
			s, err := secretByName(ctx, env.ID, name)
			if err != nil {
				return err
			}
			if created = s == nil; created {
				s = &model.Secret{EnvironmentID: env.ID, Name: strings.ToUpper(name), Data: data}
				err = db.Insert(ctx, s)
			} else {
				s.Data = data
				_, err = db.GetEngine(ctx).ID(s.ID).Cols("data").Update(s)
			}
			if err != nil {
				return err
			}
			return record(ctx, doer, repo, ActionSecretSet, nil, map[string]any{"environment": env.Name, "name": s.Name})
		})
	})
	return created, err
}

// DeleteSecret removes an environment secret.
func DeleteSecret(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, envName, name string) error {
	return admin(ctx, doer, repo, envName, func(ctx context.Context, env *model.Environment) error {
		s, err := secretByName(ctx, env.ID, name)
		if err != nil {
			return err
		}
		if s == nil {
			return errSecretNotFound
		}
		return write(ctx, repo, func(ctx context.Context) error {
			if _, err := db.GetEngine(ctx).ID(s.ID).Delete(new(model.Secret)); err != nil {
				return err
			}
			return record(ctx, doer, repo, ActionSecretDelete, map[string]any{"environment": env.Name, "name": s.Name}, nil)
		})
	})
}

// PendingDeployment is an environment a run waits for.
type PendingDeployment struct {
	Environment *model.Environment
	CanApprove  bool
	ReviewerIDs []int64
}

// pending is the environments for which the gate answers Wait for a job of the run's latest attempt, by name.
func pending(ctx context.Context, run *actions_model.ActionRun) (map[int64]*model.Environment, int64, error) {
	jobs, err := actions_model.GetLatestAttemptJobsByRun(ctx, run)
	if err != nil {
		return nil, 0, err
	}
	envs := map[int64]*model.Environment{}
	var attempt int64
	for _, job := range jobs {
		attempt = job.RunAttemptID
		if job.IsReusableCaller || (job.Status != actions_model.StatusWaiting && job.Status != actions_model.StatusBlocked) {
			continue
		}
		d, env, err := model.Decide(ctx, job)
		if err != nil {
			return nil, 0, err
		}
		if d == model.Wait {
			envs[env.ID] = env
		}
	}
	return envs, attempt, nil
}

func getRun(ctx context.Context, repo *repo_model.Repository, runID int64) (*actions_model.ActionRun, error) {
	run, err := actions_model.GetRunByRepoAndID(ctx, repo.ID, runID)
	if err != nil {
		return nil, util.Iif(errors.Is(err, util.ErrNotExist), errRunNotFound, err)
	}
	return run, nil
}

// Pending lists what the run waits for; doer may be nil.
func Pending(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, runID int64) ([]*PendingDeployment, error) {
	run, err := getRun(ctx, repo, runID)
	if err != nil {
		return nil, err
	}
	envs, _, err := pending(ctx, run)
	if err != nil {
		return nil, err
	}
	list := make([]*PendingDeployment, 0, len(envs))
	for _, env := range envs {
		ids, err := model.ReviewerIDs(ctx, env.ID)
		if err != nil {
			return nil, err
		}
		can, err := mayReview(ctx, doer, repo, ids) // slithub: BR-GOV-02-008
		if err != nil {                             // slithub: BR-GOV-02-008
			return nil, err // slithub: BR-GOV-02-008
		} // slithub: BR-GOV-02-008
		list = append(list, &PendingDeployment{Environment: env, CanApprove: can, ReviewerIDs: ids}) // slithub: BR-GOV-02-008
	}
	slices.SortFunc(list, func(a, b *PendingDeployment) int {
		return strings.Compare(a.Environment.LowerName, b.Environment.LowerName)
	})
	return list, nil
}

// mayReview: a named reviewer in person; a delegated request cannot decide a deployment (BR-GOV-02-008). // slithub: BR-GOV-02-008
func mayReview(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, reviewers []int64) (bool, error) { // slithub: BR-GOV-02-008
	if doer == nil || !slices.Contains(reviewers, doer.ID) { // slithub: BR-GOV-02-008
		return false, nil // slithub: BR-GOV-02-008
	} // slithub: BR-GOV-02-008
	sa, err := grouprole.Acting(ctx, repo.OwnerID, doer.ID) // slithub: BR-GOV-02-008
	return err == nil && sa == nil, err                     // slithub: BR-GOV-02-008
} // slithub: BR-GOV-02-008

// Reviewed is one stored decision with its environment.
type Reviewed struct {
	Environment *model.Environment
	Review      *model.Review
}

// Review approves or rejects the pending deployments of a run. Nothing is written unless every environment passes.
func Review(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, runID int64, envIDs []int64, decision, comment string) (out []*Reviewed, err error) {
	err = locked(ctx, repo, func(ctx context.Context) error {
		out = nil
		run, err := getRun(ctx, repo, runID)
		if err != nil {
			return err
		}
		ids := unique(envIDs)
		switch {
		case decision != model.StateApproved && decision != model.StateRejected:
			return invalid("state: use approved or rejected")
		case len(ids) == 0:
			return invalid("environment_ids: required")
		case len(ids) > maxPerRequest:
			return invalid("environment_ids: at most %d", maxPerRequest)
		case len(comment) > maxComment:
			return invalid("comment: at most 65535 bytes")
		case strings.ContainsRune(comment, 0):
			return invalid("comment: invalid character")
		}
		envs := make([]*model.Environment, 0, len(ids))
		for _, id := range ids {
			env, has, err := db.GetByID[model.Environment](ctx, id)
			if err != nil {
				return err
			}
			if !has || env.RepoID != repo.ID {
				return errEnvNotFound
			}
			envs = append(envs, env)
		}
		for _, env := range envs {
			reviewers, err := model.ReviewerIDs(ctx, env.ID)
			if err != nil {
				return err
			}
			if can, err := mayReview(ctx, doer, repo, reviewers); err != nil { // slithub: BR-GOV-02-008
				return err // slithub: BR-GOV-02-008
			} else if !can { // slithub: BR-GOV-02-008
				return util.NewPermissionDeniedErrorf("you are not a required reviewer of environment %s", env.Name)
			}
		}
		waiting, attempt, err := pending(ctx, run)
		if err != nil {
			return err
		}
		for _, env := range envs {
			if waiting[env.ID] == nil {
				return invalid("environment %s has no pending deployment in this run", env.Name)
			}
		}
		return write(ctx, repo, func(ctx context.Context) error {
			for _, env := range envs {
				r := &model.Review{RunID: run.ID, RunAttemptID: attempt, EnvironmentID: env.ID, UserID: doer.ID, State: decision, Comment: comment}
				if err := db.Insert(ctx, r); err != nil {
					return err
				}
				if err := record(ctx, doer, repo, ActionReview, nil, map[string]any{"run_id": run.ID, "run_attempt_id": attempt, "environment": env.Name, "state": decision}); err != nil {
					return err
				}
				out = append(out, &Reviewed{Environment: env, Review: r})
			}
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// RenameBranch moves the exact custom patterns of a renamed branch (BR-PLANS-01-011). The repository's rename has
// decided the permission; it calls this inside its transaction, so the environment lock is not taken.
func RenameBranch(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, from, to string) error {
	old, name := glob.QuoteMeta(from), glob.QuoteMeta(to)
	envs, _, err := model.List(ctx, repo.ID, db.ListOptions{})
	if err != nil {
		return err
	}
	for _, env := range envs {
		branches, err := model.Branches(ctx, env.ID)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(branches, func(b *model.Branch) bool { return b.Name == old })
		if i < 0 {
			continue
		}
		branch := branches[i]
		if err := changeBranches(ctx, doer, repo, env, func(ctx context.Context) (err error) {
			if slices.ContainsFunc(branches, func(b *model.Branch) bool { return b.Name == name }) {
				_, err = db.GetEngine(ctx).ID(branch.ID).Delete(new(model.Branch))
			} else {
				_, err = db.GetEngine(ctx).ID(branch.ID).Cols("name").Update(&model.Branch{Name: name})
			}
			return err
		}); err != nil {
			return err
		}
	}
	return nil
}
