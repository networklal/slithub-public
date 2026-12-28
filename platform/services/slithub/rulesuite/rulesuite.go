// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package rulesuite records and reads rule suites: one row per evaluation of a branch or tag rule for a ref update
// (contract W18-REPO05b D7, D8, D12, BR-REPO-05-030). It imports neither services/slithub/approval nor
// services/pull: the approval predicate reaches Finish as a function value from routers/private.
package rulesuite

import (
	"context"
	"net/http"
	"strings"
	"time"

	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	rulesuite_model "gitea.dev/models/slithub/rulesuite"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
)

// Suite is a started evaluation; Finish records it. A nil *Suite does nothing.
type Suite struct {
	row   rulesuite_model.Suite
	merge bool
	prID  int64

	bypassed bool // a direct push let through by the bypass list (W18-REPO05a)
	recorded bool // Finish wrote the row
}

// MarkBypass makes Finish record bypass for this push although it is not a merge. Safe on a nil *Suite.
func (s *Suite) MarkBypass() {
	if s != nil {
		s.bypassed = true
	}
}

// MergeBypassed reports whether Finish recorded bypass for the merge of a change request. Safe on a nil *Suite.
func (s *Suite) MergeBypassed() bool {
	return s != nil && s.merge && s.recorded && s.row.Result == rulesuite_model.ResultBypass
}

// Start begins the evaluation of a branch rule. merge is true only for the merge of change request prID into its own
// base branch; an update-branch or fork-sync push carries the ID too but is a direct push (B2).
func Start(ctx context.Context, repoID int64, kind string, ruleID int64, ruleName string, ref git.RefName, before, after string, actor *user_model.User, merge bool, prID int64) *Suite {
	s := &Suite{merge: merge, prID: prID}
	s.row = rulesuite_model.Suite{RepoID: repoID, RuleKind: kind, RuleID: ruleID, RuleName: ruleName, Ref: string(ref), BeforeSHA: before, AfterSHA: after}
	if actor != nil {
		s.row.ActorID = actor.ID
	}
	return s
}

// StartTag begins the evaluation of the protected tag rules for a tag update; it returns nil when no rule matches or the
// matcher fails (the base check then answers for the push).
func StartTag(ctx context.Context, repoID int64, tags []*git_model.ProtectedTag, ref git.RefName, before, after string, userID int64) *Suite {
	pt, err := MatchTag(ctx, tags, ref.TagName(), userID)
	if err != nil {
		log.Warn("slithub rule suite: tag %s of repository %d: %v", ref, repoID, err)
		return nil
	}
	if pt == nil {
		return nil
	}
	return &Suite{row: rulesuite_model.Suite{RepoID: repoID, RuleKind: rulesuite_model.KindTag, RuleID: pt.ID, RuleName: pt.NamePattern,
		Ref: string(ref), BeforeSHA: before, AfterSHA: after, ActorID: userID}}
}

// MatchTag returns the first matching rule that allows userID, else the first matching rule, else nil, as
// IsUserAllowedToControlTag decides (RV-16). The patterns are compiled first: GetProtectedTags returns them uncompiled.
func MatchTag(ctx context.Context, tags []*git_model.ProtectedTag, name string, userID int64) (*git_model.ProtectedTag, error) {
	var first *git_model.ProtectedTag
	for _, pt := range tags {
		if err := pt.EnsureCompiledPattern(); err != nil {
			return nil, err
		}
		matched := false
		if pt.RegexPattern != nil {
			matched = pt.RegexPattern.MatchString(name)
		} else if pt.GlobPattern != nil {
			matched = pt.GlobPattern.Match(name)
		}
		if !matched {
			continue
		}
		if first == nil {
			first = pt
		}
		ok, err := git_model.IsUserAllowedModifyTag(ctx, pt, userID)
		if err != nil {
			return nil, err
		}
		if ok {
			return pt, nil
		}
	}
	return first, nil
}

// Finish records the verdict of the hook's response status: fail for 403, pass or bypass for 0 (nothing written), nothing
// for any other status. It logs its own errors and never writes to the response. unmet lists the unmet requirements of a
// change request (W18-CR04a Unmet); it is called only for a merge. Safe on a nil *Suite.
func (s *Suite) Finish(ctx context.Context, status int, unmet func(context.Context, *issues_model.PullRequest) ([]string, error)) {
	if s == nil {
		return
	}
	switch status {
	case http.StatusForbidden:
		s.row.Result = rulesuite_model.ResultFail
	case 0:
		s.row.Result = s.passOrBypass(ctx, unmet)
		if s.bypassed {
			s.row.Result = rulesuite_model.ResultBypass
		}
	default:
		return
	}
	if err := rulesuite_model.Insert(ctx, &s.row); err != nil {
		log.Error("slithub rule suite: insert for repository %d: %v", s.row.RepoID, err)
		return
	}
	s.recorded = true
	keep := int(registry.Int(registry.KeyRepoRuleSuitesKept, registry.Scope{Kind: registry.ScopeInstance}))
	if err := keepNewest(ctx, s.row.RepoID, keep); err != nil {
		log.Error("slithub rule suite: prune repository %d: %v", s.row.RepoID, err)
	}
}

// passOrBypass is bypass when a merge leaves a requirement unmet; an error or an unloadable change request counts as
// unmet (conservative).
func (s *Suite) passOrBypass(ctx context.Context, unmet func(context.Context, *issues_model.PullRequest) ([]string, error)) string {
	if !s.merge || unmet == nil {
		return rulesuite_model.ResultPass
	}
	pr, err := issues_model.GetPullRequestByID(ctx, s.prID)
	if err != nil {
		return rulesuite_model.ResultBypass
	}
	reasons, err := unmet(ctx, pr)
	if err != nil || len(reasons) > 0 {
		return rulesuite_model.ResultBypass
	}
	return rulesuite_model.ResultPass
}

func keepNewest(ctx context.Context, repoID int64, keep int) error {
	return rulesuite_model.KeepNewest(ctx, repoID, keep)
}

// ListOptions are the filters of List; Page starts at 1.
type ListOptions struct {
	RuleName string
	Actor    string // login; system actors by their names
	Result   string
	Ref      string
	Since    *time.Time // inclusive
	Before   *time.Time // exclusive
	Page     int
	Limit    int
}

// ValidResult reports whether s is a result value.
func ValidResult(s string) bool {
	return s == rulesuite_model.ResultPass || s == rulesuite_model.ResultFail || s == rulesuite_model.ResultBypass
}

// List returns one page of the repository's rows, newest first, with the actor resolved (RV-18) and the total.
// An unknown actor login gives an empty list.
func List(ctx context.Context, repo *repo_model.Repository, o *ListOptions) ([]*structs.SlithubRuleSuite, int64, error) {
	q := &rulesuite_model.Options{RepoID: repo.ID, RuleName: o.RuleName, Result: o.Result, Ref: o.Ref, Since: o.Since, Before: o.Before}
	if o.Actor != "" {
		id, ok, err := actorID(ctx, o.Actor)
		if err != nil {
			return nil, 0, err
		}
		if !ok {
			return []*structs.SlithubRuleSuite{}, 0, nil
		}
		q.ActorID = &id
	}
	rows, total, err := rulesuite_model.Find(ctx, q, max(o.Page, 1), max(o.Limit, 1))
	if err != nil {
		return nil, 0, err
	}
	actors := map[int64]structs.SlithubRuleSuiteActor{}
	res := make([]*structs.SlithubRuleSuite, 0, len(rows))
	for _, r := range rows {
		a, ok := actors[r.ActorID]
		if !ok {
			if a, err = actorOf(ctx, r.ActorID); err != nil {
				return nil, 0, err
			}
			actors[r.ActorID] = a
		}
		res = append(res, &structs.SlithubRuleSuite{
			ID: r.ID, Ref: r.Ref, BeforeSHA: r.BeforeSHA, AfterSHA: r.AfterSHA, Actor: a,
			PushedAt: r.CreatedUnix.AsTime().UTC(), Result: r.Result,
			Repository: structs.SlithubRuleSuiteRepo{ID: repo.ID, FullName: repo.FullName()},
			RuleEvaluations: []structs.SlithubRuleEvaluation{{
				RuleSource: structs.SlithubRuleSource{Type: r.RuleKind, ID: r.RuleID, Name: r.RuleName}, Result: r.Result,
			}},
		})
	}
	return res, total, nil
}

func actorOf(ctx context.Context, id int64) (structs.SlithubRuleSuiteActor, error) {
	if id <= 0 && id != user_model.ActionsUserID && id != user_model.DeployKeyUserID {
		return structs.SlithubRuleSuiteActor{ID: -1, Login: user_model.GhostUserName}, nil
	}
	uid, u, err := user_model.GetPossibleUserByID(ctx, id)
	if err != nil {
		return structs.SlithubRuleSuiteActor{}, err
	}
	return structs.SlithubRuleSuiteActor{ID: uid, Login: u.Name}, nil
}

// actorID resolves the actor filter: system names first, else a user login.
func actorID(ctx context.Context, login string) (int64, bool, error) {
	if su := user_model.GetSystemUserByName(login); su != nil {
		return su.ID, true, nil
	}
	u, err := user_model.GetUserByName(ctx, strings.TrimSpace(login))
	if err != nil {
		if user_model.IsErrUserNotExist(err) {
			return 0, false, nil
		}
		return 0, false, err
	}
	return u.ID, true, nil
}
