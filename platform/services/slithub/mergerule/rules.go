// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package mergerule manages approval rules, the thread resolve right and the group's enforced settings (contract
// W18-CR04b D4, D10, D11).
package mergerule

import (
	"context"
	"errors"
	"slices"
	"strings"
	"unicode/utf8"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	"gitea.dev/models/organization"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	mergerule_model "gitea.dev/models/slithub/mergerule"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/glob"
	"gitea.dev/modules/slithub/registry"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_setting "gitea.dev/services/slithub/setting"
)

// Robustness bounds (A-50), not policy.
const (
	maxNameRunes    = 100
	maxBranches     = 20
	maxPatternRunes = 255
	maxApprovers    = 50
	maxRules        = 50
)

var (
	ActionCreate = audit_model.Define("approval_rule_create", "Create an approval rule.")
	ActionUpdate = audit_model.Define("approval_rule_update", "Change an approval rule.")
	ActionDelete = audit_model.Define("approval_rule_delete", "Delete an approval rule.")
)

// Options are the writable fields of a rule; nil means unchanged (on create: the name and count are required).
type Options = api.SlithubEditApprovalRuleOption

func invalid(format string, args ...any) error {
	return util.ErrorWrap(util.ErrUnprocessableContent, format, args...)
}

func authorize(ctx context.Context, doer *user_model.User, repo *repo_model.Repository) error {
	if doer == nil {
		return util.ErrPermissionDenied
	}
	if doer.IsAdmin {
		return nil
	}
	p, err := access_model.GetDoerRepoPermission(ctx, repo, doer)
	if err != nil {
		return err
	}
	if !p.IsAdmin() {
		return util.ErrPermissionDenied
	}
	return nil
}

// List returns the rules of the repository by name.
func List(ctx context.Context, doer *user_model.User, repo *repo_model.Repository) ([]*mergerule_model.Rule, error) {
	if err := authorize(ctx, doer, repo); err != nil {
		return nil, err
	}
	return mergerule_model.ListRules(ctx, repo.ID)
}

// Get returns one rule of the repository.
func Get(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, id int64) (*mergerule_model.Rule, error) {
	if err := authorize(ctx, doer, repo); err != nil {
		return nil, err
	}
	return mergerule_model.GetRule(ctx, repo.ID, id)
}

func checkName(ctx context.Context, repo *repo_model.Repository, id int64, name string) error {
	if name == "" {
		return invalid("name: rule required")
	}
	if utf8.RuneCountInString(name) > maxNameRunes {
		return invalid("name: rule length: at most %d characters", maxNameRunes)
	}
	rules, err := mergerule_model.ListRules(ctx, repo.ID)
	if err != nil {
		return err
	}
	for _, r := range rules {
		if r.ID != id && strings.EqualFold(r.Name, name) {
			return util.ErrorWrap(util.ErrAlreadyExist, "name: rule unique: a rule named %s exists", r.Name)
		}
	}
	if id == 0 && len(rules) >= maxRules {
		return invalid("name: rule count: at most %d approval rules", maxRules)
	}
	return nil
}

func checkBranches(patterns []string) ([]string, error) {
	res := make([]string, 0, len(patterns))
	for _, p := range patterns {
		p = strings.TrimSpace(p)
		if p == "" {
			return nil, invalid("branches: rule required: a pattern is empty")
		}
		if git_model.IsRuleNameSpecial(p) {
			if _, err := glob.Compile(p, '/'); err != nil {
				return nil, invalid("branches: rule pattern: %s is not a valid pattern", p)
			}
		}
		res = append(res, p)
	}
	if len(res) > maxBranches || slices.ContainsFunc(res, func(p string) bool { return utf8.RuneCountInString(p) > maxPatternRunes }) {
		return nil, invalid("branches: rule length: at most %d patterns of at most %d characters", maxBranches, maxPatternRunes)
	}
	return res, nil
}

// userIDs turns user names into IDs. An unknown name and a user without access give the same text (SEC-10).
func userIDs(ctx context.Context, repo *repo_model.Repository, names []string) ([]int64, error) {
	ids := make([]int64, 0, len(names))
	for _, name := range names {
		u, err := user_model.GetUserByName(ctx, strings.TrimSpace(name))
		if err != nil && !user_model.IsErrUserNotExist(err) {
			return nil, err
		}
		n := 0
		if err == nil {
			if n, err = mergerule_model.EligibleCount(ctx, repo, []int64{u.ID}, nil, 1); err != nil {
				return nil, err
			}
		}
		if n == 0 {
			return nil, invalid("users: rule access: %s does not exist or cannot read change requests of this repository", name)
		}
		ids = append(ids, u.ID)
	}
	slices.Sort(ids)
	return slices.Compact(ids), nil
}

func teamIDs(ctx context.Context, repo *repo_model.Repository, names []string) ([]int64, error) {
	ids := make([]int64, 0, len(names))
	for _, name := range names {
		t, err := organization.GetTeam(ctx, repo.OwnerID, strings.TrimSpace(name))
		if err != nil && !organization.IsErrTeamNotExist(err) {
			return nil, err
		}
		if err != nil || !(t.IncludesAllRepositories || organization.HasTeamRepo(ctx, repo.OwnerID, t.ID, repo.ID)) {
			return nil, invalid("teams: rule access: %s is not a team of %s with access to this repository", name, repo.OwnerName)
		}
		ids = append(ids, t.ID)
	}
	slices.Sort(ids)
	return slices.Compact(ids), nil
}

// draft is a rule with its approvers, as written and as recorded in the audit event.
type draft struct {
	rule         mergerule_model.Rule
	users, teams []int64
}

func (d *draft) audit() map[string]any {
	return map[string]any{
		"id": d.rule.ID, "name": d.rule.Name, "required_approvals": d.rule.RequiredApprovals,
		"branches": d.rule.Branches, "user_ids": d.users, "team_ids": d.teams,
	}
}

func (d *draft) same(o *draft) bool {
	return d.rule.Name == o.rule.Name && d.rule.RequiredApprovals == o.rule.RequiredApprovals &&
		slices.Equal(d.rule.Branches, o.rule.Branches) && slices.Equal(d.users, o.users) && slices.Equal(d.teams, o.teams)
}

// apply validates the given options onto d, in the order of D4; the first failing field answers.
func apply(ctx context.Context, repo *repo_model.Repository, d *draft, opts Options) error {
	create := d.rule.ID == 0
	if opts.Name != nil {
		d.rule.Name = strings.TrimSpace(*opts.Name)
	}
	if err := checkName(ctx, repo, d.rule.ID, d.rule.Name); err != nil {
		return err
	}
	maxRequired := registry.Int(registry.KeyApprovalsRuleMaxRequired, slithub_setting.ScopeInstance())
	switch {
	case opts.RequiredApprovals != nil:
		d.rule.RequiredApprovals = *opts.RequiredApprovals
	case create:
		return invalid("required_approvals: rule required")
	}
	if n := int64(d.rule.RequiredApprovals); n < 0 || n > maxRequired {
		return invalid("required_approvals: rule range: 0 to %d", maxRequired)
	}
	var err error
	if opts.Branches != nil {
		if d.rule.Branches, err = checkBranches(*opts.Branches); err != nil {
			return err
		}
	}
	// the raw lists are bounded before any name is looked up
	listed := len(d.users) + len(d.teams)
	if opts.Users != nil {
		listed += len(*opts.Users) - len(d.users)
	}
	if opts.Teams != nil {
		listed += len(*opts.Teams) - len(d.teams)
	}
	if listed > maxApprovers {
		return invalid("users: rule length: at most %d users and teams", maxApprovers)
	}
	if opts.Users != nil {
		if d.users, err = userIDs(ctx, repo, *opts.Users); err != nil {
			return err
		}
	}
	if opts.Teams != nil {
		if d.teams, err = teamIDs(ctx, repo, *opts.Teams); err != nil {
			return err
		}
	}
	n, err := mergerule_model.EligibleCount(ctx, repo, d.users, d.teams, d.rule.RequiredApprovals)
	if err != nil {
		return err
	}
	if n < d.rule.RequiredApprovals {
		return invalid("required_approvals: rule eligible: %d eligible approvers, %d required", n, d.rule.RequiredApprovals)
	}
	return nil
}

func load(ctx context.Context, rule *mergerule_model.Rule) (*draft, error) {
	users, teams, err := mergerule_model.Approvers(ctx, rule.ID)
	if err != nil {
		return nil, err
	}
	slices.Sort(users)
	slices.Sort(teams)
	return &draft{*rule, users, teams}, nil
}

func record(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, action audit_model.Action, before, after any) error {
	return slithub_audit.RecordTx(ctx, doer, action, audit.ScopeFromRepository(repo), before, after)
}

// Create adds a rule.
func Create(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, opts Options) (*mergerule_model.Rule, error) {
	if err := authorize(ctx, doer, repo); err != nil {
		return nil, err
	}
	if opts.Name == nil {
		return nil, invalid("name: rule required")
	}
	d := &draft{rule: mergerule_model.Rule{RepoID: repo.ID, Branches: []string{}}, users: []int64{}, teams: []int64{}}
	err := db.WithTx(ctx, func(ctx context.Context) error {
		if err := apply(ctx, repo, d, opts); err != nil {
			return err
		}
		if err := mergerule_model.InsertRule(ctx, &d.rule, d.users, d.teams); err != nil {
			return err
		}
		return record(ctx, doer, repo, ActionCreate, nil, d.audit())
	})
	if err != nil {
		return nil, err
	}
	return &d.rule, nil
}

// Update changes a rule; a change of nothing writes and records nothing.
func Update(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, id int64, opts Options) (*mergerule_model.Rule, error) {
	if err := authorize(ctx, doer, repo); err != nil {
		return nil, err
	}
	var next *draft
	err := db.WithTx(ctx, func(ctx context.Context) error {
		rule, err := mergerule_model.GetRule(ctx, repo.ID, id)
		if err != nil {
			return err
		}
		cur, err := load(ctx, rule)
		if err != nil {
			return err
		}
		c := *cur
		next = &c
		if err := apply(ctx, repo, next, opts); err != nil {
			return err
		}
		if next.same(cur) {
			return nil
		}
		if err := mergerule_model.UpdateRule(ctx, &next.rule, next.users, next.teams); err != nil {
			return err
		}
		return record(ctx, doer, repo, ActionUpdate, cur.audit(), next.audit())
	})
	if err != nil {
		return nil, err
	}
	return &next.rule, nil
}

// Delete removes a rule.
func Delete(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, id int64) error {
	if err := authorize(ctx, doer, repo); err != nil {
		return err
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		rule, err := mergerule_model.GetRule(ctx, repo.ID, id)
		if err != nil {
			return err
		}
		cur, err := load(ctx, rule)
		if err != nil {
			return err
		}
		if err := mergerule_model.DeleteRule(ctx, rule); err != nil {
			return err
		}
		return record(ctx, doer, repo, ActionDelete, cur.audit(), nil)
	})
}

// RenameBranch moves the exact scope entries of a renamed branch (BR-CR-04-008), without regard to case as
// ProtectedBranch.Match. The repository's rename has decided the permission. A list is never emptied: that would
// mean every protected branch.
func RenameBranch(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, from, to string) error {
	old, name := glob.QuoteMeta(from), glob.QuoteMeta(to)
	isOld := func(p string) bool { return strings.EqualFold(p, old) }
	rules, err := mergerule_model.ListRules(ctx, repo.ID)
	if err != nil {
		return err
	}
	for _, rule := range rules {
		listed := slices.ContainsFunc(rule.Branches, func(p string) bool { return !isOld(p) && strings.EqualFold(p, name) })
		branches := make([]string, 0, len(rule.Branches))
		for _, p := range rule.Branches {
			if isOld(p) {
				if listed {
					continue
				}
				p, listed = name, true
			}
			branches = append(branches, p)
		}
		if slices.Equal(branches, rule.Branches) {
			continue
		}
		cur, err := load(ctx, rule)
		if err != nil {
			return err
		}
		next := *cur
		next.rule.Branches = branches
		if _, err := db.GetEngine(ctx).ID(rule.ID).Cols("branches").Update(&next.rule); err != nil {
			return err
		}
		if err := record(ctx, doer, repo, ActionUpdate, cur.audit(), next.audit()); err != nil {
			return err
		}
	}
	return nil
}

// View renders a rule with user logins and team names; a user or team that is gone is left out, as is a team of a
// former owner of the repository.
func View(ctx context.Context, repo *repo_model.Repository, rule *mergerule_model.Rule) (*api.SlithubApprovalRule, error) {
	users, teams, err := mergerule_model.Approvers(ctx, rule.ID)
	if err != nil {
		return nil, err
	}
	v := &api.SlithubApprovalRule{
		ID: rule.ID, Name: rule.Name, RequiredApprovals: rule.RequiredApprovals, Branches: append([]string{}, rule.Branches...),
		Users: []string{}, Teams: []string{}, Created: rule.CreatedUnix.AsTime().UTC(), Updated: rule.UpdatedUnix.AsTime().UTC(),
	}
	for _, id := range users {
		u, err := user_model.GetUserByID(ctx, id)
		if errors.Is(err, util.ErrNotExist) {
			continue
		} else if err != nil {
			return nil, err
		}
		v.Users = append(v.Users, u.Name)
	}
	for _, id := range teams {
		t, err := organization.GetTeamByID(ctx, id)
		if organization.IsErrTeamNotExist(err) {
			continue
		} else if err != nil {
			return nil, err
		}
		if t.OrgID == repo.OwnerID {
			v.Teams = append(v.Teams, t.Name)
		}
	}
	return v, nil
}
