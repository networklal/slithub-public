// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package checksource pins required status checks to the account that reports them (contract W18-REPO05b D1 to D4,
// BR-REPO-05-007). It must never import services/pull, which imports it.
package checksource

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	actions_model "gitea.dev/models/actions"
	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	repo_model "gitea.dev/models/repo"
	checksource_model "gitea.dev/models/slithub/checksource"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/commitstatus" // slithub: BR-REPO-05-007
	"gitea.dev/modules/glob"
	"gitea.dev/modules/log"
	"gitea.dev/modules/structs"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
)

// ActionStatusCheckSourceSet is recorded once per Set; before and after hold user IDs (-2 for gitea-actions), never logins.
var ActionStatusCheckSourceSet = audit_model.Define("status_check_source_set", "Set the pinned check sources of branch rule {rule}.")

// ActionsLogin is the pin value that stands for the built-in pipelines.
const ActionsLogin = "gitea-actions"

// InvalidError is a refused pin; the API answers 422 with its text.
type InvalidError struct{ Reason string }

func (e *InvalidError) Error() string { return "status_check_source: " + e.Reason }

// Validate resolves the logins of a pin map to account IDs. Every key must be one of contexts; every value an
// existing user or bot login, or gitea-actions; an organisation login is refused (it never posts a status).
func Validate(ctx context.Context, contexts []string, sources map[string]string) (map[string]int64, error) {
	ids := make(map[string]int64, len(sources))
	for c, login := range sources {
		if !slices.Contains(contexts, c) {
			return nil, &InvalidError{fmt.Sprintf("context %s is not a required check", c)}
		}
		if su := user_model.GetSystemUserByName(login); su != nil && su.ID == user_model.ActionsUserID {
			ids[c] = user_model.ActionsUserID
			continue
		}
		u, err := user_model.GetUserByName(ctx, login)
		if err != nil {
			if user_model.IsErrUserNotExist(err) {
				return nil, &InvalidError{fmt.Sprintf("unknown account %s", login)}
			}
			return nil, err
		}
		if u.IsOrganization() {
			return nil, &InvalidError{fmt.Sprintf("account %s is an organisation", login)}
		}
		ids[c] = u.ID
	}
	return ids, nil
}

// Map returns the pins of a rule as context to login (gitea-actions for -2, Ghost for an erased or deleted account).
func Map(ctx context.Context, ruleID int64) (map[string]string, error) {
	rows, err := checksource_model.ListByRule(ctx, ruleID)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	res := make(map[string]string, len(rows))
	for _, r := range rows {
		res[r.Context] = login(ctx, r.SourceUserID)
	}
	return res, nil
}

func login(ctx context.Context, id int64) string {
	if id == user_model.ActionsUserID {
		return ActionsLogin
	}
	_, u, err := user_model.GetPossibleUserByID(ctx, id)
	if err != nil || id <= 0 {
		return user_model.GhostUserName
	}
	return u.Name
}

func idMap(rows []*checksource_model.Source) map[string]int64 {
	m := make(map[string]int64, len(rows))
	for _, r := range rows {
		m[r.Context] = r.SourceUserID
	}
	return m
}

// Set replaces the pins of a rule and records one status_check_source_set event in the same transaction.
func Set(ctx context.Context, doer *user_model.User, pb *git_model.ProtectedBranch, ids map[string]int64) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		old, err := checksource_model.ListByRule(ctx, pb.ID)
		if err != nil {
			return err
		}
		if err := checksource_model.Replace(ctx, pb.RepoID, pb.ID, ids); err != nil {
			return err
		}
		repo := pb.Repo
		if repo == nil {
			if repo, err = repo_model.GetRepositoryByID(ctx, pb.RepoID); err != nil {
				return err
			}
		}
		scope := audit.ScopeFromRepository(repo)
		return slithub_audit.RecordTxWith(ctx, doer, ActionStatusCheckSourceSet, scope, idMap(old), ids, map[string]any{"rule": pb.RuleName})
	})
}

// Retain drops the pins whose context the rule no longer lists. It records no event of its own (RV-17).
func Retain(ctx context.Context, pb *git_model.ProtectedBranch) error {
	return checksource_model.DeleteNotIn(ctx, pb.ID, pb.StatusCheckContexts)
}

// Prune drops every pin of a deleted rule.
func Prune(ctx context.Context, ruleID int64) error {
	return checksource_model.DeleteByRule(ctx, ruleID)
}

// validSource reports whether pinned status rows of this account may count: -2 (the pipelines) or a user row that exists.
func validSource(ctx context.Context, id int64) bool {
	if id == user_model.ActionsUserID {
		return true
	}
	if id <= 0 {
		return false // erased (0), ghost (-1) and other system accounts
	}
	_, err := user_model.GetUserByID(ctx, id)
	return err == nil
}

// Filter applies the pins of rule pb to the newest status per context hash of a commit (D2, RV-2): every status whose
// context matches a pinned pattern is dropped, and the pinned account's own newest status per hash is added. Where a
// required scoped workflow also demands the context, a status of another source stays only while it is not passing, so
// it can block but never satisfy the check. With no pin the input is returned unchanged and no further query runs. On
// an error the pinned contexts are dropped and the error returned (fail closed).
func Filter(ctx context.Context, repoID int64, sha string, pb *git_model.ProtectedBranch, statuses []*git_model.CommitStatus) ([]*git_model.CommitStatus, error) {
	if pb == nil || !pb.EnableStatusCheck {
		return statuses, nil
	}
	pins, err := checksource_model.ListByRule(ctx, pb.ID)
	if err != nil {
		return nil, err // the pins are unknown: nothing may count
	}
	if len(pins) == 0 {
		return statuses, nil
	}
	pinGlobs := make([]glob.Glob, len(pins))
	for i, p := range pins {
		if g, err := glob.Compile(p.Context); err != nil {
			log.Error("glob.Compile %s failed. Error: %v", p.Context, err)
		} else {
			pinGlobs[i] = g
		}
	}
	scoped, err := scopedPatterns(ctx, repoID)
	if err != nil {
		return nil, err
	}
	pinned := func(c string) bool {
		for _, g := range pinGlobs {
			if g != nil && g.Match(c) {
				return true
			}
		}
		return false
	}
	out := make([]*git_model.CommitStatus, 0, len(statuses))
	have := make(map[int64]bool, len(statuses))
	for _, s := range statuses {
		if pinned(s.Context) && !(matchesAny(scoped, s.Context) && !commitstatus.CommitStatusStates{s.State}.Combine().IsSuccess()) { // slithub: BR-REPO-05-007 a scoped overlap keeps only non-passing rows of other sources
			continue
		}
		out = append(out, s)
		have[s.ID] = true
	}
	all, err := db.Find[git_model.CommitStatus](ctx, &git_model.CommitStatusOptions{ListOptions: db.ListOptionsAll, RepoID: repoID, SHA: sha, SortType: "leastindex"})
	if err != nil {
		return out, err
	}
	for i, p := range pins {
		if pinGlobs[i] == nil || !validSource(ctx, p.SourceUserID) {
			continue
		}
		seen := map[string]bool{}
		for _, s := range all { // newest first
			if s.CreatorID != p.SourceUserID || !pinGlobs[i].Match(s.Context) || seen[s.ContextHash] {
				continue
			}
			seen[s.ContextHash] = true
			if !have[s.ID] {
				out = append(out, s)
				have[s.ID] = true
			}
		}
	}
	return out, nil
}

func scopedPatterns(ctx context.Context, repoID int64) ([]glob.Glob, error) {
	repo, err := repo_model.GetRepositoryByID(ctx, repoID)
	if err != nil {
		return nil, err
	}
	sources, err := actions_model.GetEffectiveScopedWorkflowSources(ctx, repo.OwnerID)
	if err != nil {
		return nil, err
	}
	var res []glob.Glob
	for _, src := range sources {
		for _, cfg := range src.WorkflowConfigs {
			if !cfg.Required {
				continue
			}
			for _, p := range cfg.Patterns {
				if g, err := glob.Compile(p); err == nil {
					res = append(res, g)
				}
			}
		}
	}
	return res, nil
}

func matchesAny(gs []glob.Glob, c string) bool {
	for _, g := range gs {
		if g.Match(c) {
			return true
		}
	}
	return false
}

// RenderEvent rewrites the user IDs of a status_check_source_set event as the current logins (A-362 B1); an
// erased, ghost or deleted ID shows as Ghost. The stored metadata is not changed.
func RenderEvent(ctx context.Context, v *structs.AuditEventV1) {
	if v == nil || v.Action != string(ActionStatusCheckSourceSet) {
		return
	}
	v.Before = renderIDs(ctx, v.Before)
	v.After = renderIDs(ctx, v.After)
}

func renderIDs(ctx context.Context, in any) any {
	b, err := json.Marshal(in)
	if err != nil {
		return in
	}
	var ids map[string]int64
	if err := json.Unmarshal(b, &ids); err != nil {
		return in
	}
	out := make(map[string]string, len(ids))
	for c, id := range ids {
		out[c] = login(ctx, id)
	}
	return out
}
