// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package environment

import (
	"context"
	"strings"

	actions_model "gitea.dev/models/actions"
	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	slithub_branchrule_model "gitea.dev/models/slithub/branchrule"
	slithub_mergequeue_model "gitea.dev/models/slithub/mergequeue"
	"gitea.dev/modules/git"
	"gitea.dev/modules/glob"
	"gitea.dev/modules/log"
	secret_module "gitea.dev/modules/secret"
	"gitea.dev/modules/setting"
	webhook_module "gitea.dev/modules/webhook"

	"go.yaml.in/yaml/v4"
	"xorm.io/builder"
)

// Decision is what the environment of a job allows.
type Decision int

const (
	None   Decision = iota // the job names no environment of the repository
	Start                  // the rules pass
	Wait                   // a named reviewer has to decide
	Refuse                 // the job must not run
)

func init() {
	actions_model.SlithubEnvironmentGate = gate
}

func gate(ctx context.Context, job *actions_model.ActionRunJob) (wait, refuse bool, err error) {
	d, _, err := Decide(ctx, job)
	return d == Wait, d == Refuse, err
}

// parseName reads a job's "environment" key: a name, or a mapping with a name. Every other shape counts as an expression.
func parseName(node *yaml.Node) (name string, expr bool) {
	for node.Kind == yaml.AliasNode {
		node = node.Alias
	}
	switch node.Kind {
	case 0:
		return "", false
	case yaml.ScalarNode:
	case yaml.MappingNode:
		var value *yaml.Node
		for i := 0; i+1 < len(node.Content); i += 2 {
			if node.Content[i].Value == "name" {
				value = node.Content[i+1]
			}
		}
		for value != nil && value.Kind == yaml.AliasNode {
			value = value.Alias
		}
		if value == nil || value.Kind != yaml.ScalarNode {
			return "", true
		}
		node = value
	default:
		return "", true
	}
	if node.Tag == "!!null" {
		return "", false
	}
	if strings.Contains(node.Value, "${{") || strings.ContainsRune(node.Value, 0) { // PostgreSQL refuses a NUL in a query
		return "", true
	}
	return node.Value, false
}

// NameOfJob returns the environment a job targets: its own key, else the key of the nearest calling job (own false).
// expr is set when the value cannot be read as a name.
func NameOfJob(ctx context.Context, job *actions_model.ActionRunJob) (name string, expr, own bool, err error) {
	for j := job; ; {
		if len(j.WorkflowPayload) > 0 { // a job without a payload has no key; secrets and log masking must still work for it
			parsed, err := j.ParseJob()
			if err != nil {
				return "", false, false, err
			}
			if name, expr = parseName(&parsed.RawEnvironment); name != "" || expr {
				return name, expr, j == job, nil
			}
		}
		if j.ParentJobID == 0 {
			return "", false, false, nil
		}
		if j, err = actions_model.GetRunJobByRunAndID(ctx, j.RunID, j.ParentJobID); err != nil {
			return "", false, false, err
		}
	}
}

// BranchAllowed applies the branch policy to the run's ref. Under a policy only an existing branch can pass, so a tag,
// a pull ref or revision text given as a branch name never does.
func BranchAllowed(ctx context.Context, env *Environment, run *actions_model.ActionRun) (bool, error) {
	if env.BranchPolicy == PolicyAll {
		return true, nil
	}
	ref := git.RefName(run.Ref)
	if !ref.IsBranch() {
		return false, nil
	}
	branch := ref.BranchName()
	if exists, err := git_model.IsBranchExist(ctx, run.RepoID, branch); err != nil || !exists {
		return false, err
	}
	switch env.BranchPolicy {
	case PolicyProtected:
		if slithub_mergequeue_model.IsQueueRef(ref) { // never protected: it holds unmerged content (BR-CR-05-017)
			return false, nil
		}
		return slithub_branchrule_model.GuardedBranch(ctx, run.RepoID, branch)
	case PolicyCustom:
		patterns, err := Branches(ctx, env.ID)
		if err != nil {
			return false, err
		}
		for _, p := range patterns {
			if g, err := glob.Compile(p.Name, '/'); err == nil && g.Match(branch) {
				return true, nil
			}
		}
	}
	return false, nil
}

// Decide tells whether the job may run now. It only reads.
func Decide(ctx context.Context, job *actions_model.ActionRunJob) (Decision, *Environment, error) {
	name, expr, _, err := NameOfJob(ctx, job)
	if err != nil || (name == "" && !expr) {
		return None, nil, err
	}
	if expr { // it could resolve to a protected environment
		has, err := db.Exist[Environment](ctx, builder.Eq{"repo_id": job.RepoID})
		if err != nil || !has {
			return None, nil, err
		}
		return Refuse, nil, nil
	}
	env, err := Get(ctx, job.RepoID, name)
	if err != nil || env == nil {
		return None, nil, err
	}
	if err := job.LoadRun(ctx); err != nil {
		return None, nil, err
	}
	allowed, err := BranchAllowed(ctx, env, job.Run)
	if err != nil {
		return None, nil, err
	}
	if !allowed {
		return Refuse, env, nil
	}
	if !env.RequireReviewers {
		return Start, env, nil
	}
	ids, err := ReviewerIDs(ctx, env.ID)
	if err != nil {
		return None, nil, err
	}
	if len(ids) == 0 { // every named reviewer was erased: wait until an administrator changes the rule
		return Wait, env, nil
	}
	review, err := GetReview(ctx, job.RunID, job.RunAttemptID, env.ID)
	switch {
	case err != nil:
		return None, nil, err
	case review == nil:
		return Wait, env, nil
	case review.State == StateApproved:
		return Start, env, nil
	}
	return Refuse, env, nil
}

func decrypted(ctx context.Context, envID int64) (map[string]string, error) {
	list, err := Secrets(ctx, envID)
	if err != nil {
		return nil, err
	}
	values := make(map[string]string, len(list))
	for _, s := range list {
		v, err := secret_module.DecryptSecret(setting.SecretKey, s.Data)
		if err != nil {
			log.Error("Unable to decrypt environment secret %v %q, maybe SECRET_KEY is wrong: %v", s.ID, s.Name, err)
			continue
		}
		values[s.Name] = v
	}
	return values, nil
}

// ownEnvironment is the environment the job's own key names, or nil; a fork pull request run has none, nor has a workflow
// started by hand on a merge queue branch, which holds unmerged content (BR-CR-05-017).
func ownEnvironment(ctx context.Context, job *actions_model.ActionRunJob) (*Environment, error) {
	if err := job.LoadRun(ctx); err != nil || job.Run.IsForkPullRequest {
		return nil, err
	}
	if slithub_mergequeue_model.IsQueueRef(git.RefName(job.Run.Ref)) && job.Run.Event != webhook_module.HookEventMergeQueue {
		return nil, nil
	}
	name, _, own, err := NameOfJob(ctx, job)
	if err != nil || !own || name == "" {
		return nil, err
	}
	return Get(ctx, job.RepoID, name)
}

// SecretsOfJob returns the environment secrets the job's task may carry. repoAllowed says whether the ref gets
// repository secrets; an environment with a rule of its own releases its secrets also where it does not.
func SecretsOfJob(ctx context.Context, job *actions_model.ActionRunJob, repoAllowed bool) (map[string]string, error) {
	env, err := ownEnvironment(ctx, job)
	if err != nil || env == nil {
		return nil, err
	}
	d, env, err := Decide(ctx, job)
	if err != nil || d != Start {
		return nil, err
	}
	if !repoAllowed && !env.RequireReviewers && env.BranchPolicy == PolicyAll {
		return nil, nil
	}
	return decrypted(ctx, env.ID)
}

// MaskValuesOfJob returns every secret value to mask in the job's log: rules can change while the job runs, so the
// gate is not asked. Masking more is safe.
func MaskValuesOfJob(ctx context.Context, job *actions_model.ActionRunJob) ([]string, error) {
	env, err := ownEnvironment(ctx, job)
	if err != nil || env == nil {
		return nil, err
	}
	byName, err := decrypted(ctx, env.ID)
	if err != nil {
		return nil, err
	}
	values := make([]string, 0, len(byName))
	for _, v := range byName {
		values = append(values, v)
	}
	return values, nil
}
