// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package branchrule

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	slithub_apps_model "gitea.dev/models/slithub/apps"
	branchrule_model "gitea.dev/models/slithub/branchrule"
	"gitea.dev/models/slithub/role"
	"gitea.dev/models/slithub/share"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/grouptree"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"

	"xorm.io/builder"
)

// maxEntries bounds each list a request may send.
const maxEntries = 100

// field is one API list field and where its entries live.
type field struct{ name, list, kind string }

var fields = []field{
	{"push_whitelist_roles", branchrule_model.ListPush, branchrule_model.KindRole},
	{"push_whitelist_groups", branchrule_model.ListPush, branchrule_model.KindGroup},
	{"push_whitelist_apps", branchrule_model.ListPush, branchrule_model.KindApp},
	{"merge_whitelist_roles", branchrule_model.ListMerge, branchrule_model.KindRole},
	{"merge_whitelist_groups", branchrule_model.ListMerge, branchrule_model.KindGroup},
	{"merge_whitelist_apps", branchrule_model.ListMerge, branchrule_model.KindApp},
	{"bypass_allowlist_roles", branchrule_model.ListBypass, branchrule_model.KindRole},
	{"bypass_allowlist_apps", branchrule_model.ListBypass, branchrule_model.KindApp},
	{"bypass_pull_request_only_usernames", branchrule_model.ListBypassPR, branchrule_model.KindUser},
	{"bypass_pull_request_only_teams", branchrule_model.ListBypassPR, branchrule_model.KindTeam},
	{"bypass_pull_request_only_roles", branchrule_model.ListBypassPR, branchrule_model.KindRole},
	{"bypass_pull_request_only_apps", branchrule_model.ListBypassPR, branchrule_model.KindApp},
}

// Changes holds the validated values of the list fields a request sent, by field name; an absent field keeps its entries.
type Changes map[string][]string

func ids(v []int64) []string {
	if v == nil {
		return nil
	}
	out := make([]string, len(v))
	for i, id := range v {
		out[i] = strconv.FormatInt(id, 10)
	}
	return out
}

// ValidateCreate checks the list fields of a new rule before anything is written.
func ValidateCreate(ctx context.Context, repo *repo_model.Repository, doer *user_model.User, f *api.CreateBranchProtectionOption) (Changes, error) {
	return validate(ctx, repo, doer, f.MergeWhitelistDeployKeys, [][]string{
		f.PushWhitelistRoles, f.PushWhitelistGroups, ids(f.PushWhitelistApps),
		f.MergeWhitelistRoles, f.MergeWhitelistGroups, ids(f.MergeWhitelistApps),
		f.BypassAllowlistRoles, ids(f.BypassAllowlistApps),
		f.BypassPullRequestOnlyUsernames, f.BypassPullRequestOnlyTeams, f.BypassPullRequestOnlyRoles, ids(f.BypassPullRequestOnlyApps),
	})
}

// ValidateEdit is ValidateCreate for a change of a rule.
func ValidateEdit(ctx context.Context, repo *repo_model.Repository, doer *user_model.User, f *api.EditBranchProtectionOption) (Changes, error) {
	return validate(ctx, repo, doer, f.MergeWhitelistDeployKeys, [][]string{
		f.PushWhitelistRoles, f.PushWhitelistGroups, ids(f.PushWhitelistApps),
		f.MergeWhitelistRoles, f.MergeWhitelistGroups, ids(f.MergeWhitelistApps),
		f.BypassAllowlistRoles, ids(f.BypassAllowlistApps),
		f.BypassPullRequestOnlyUsernames, f.BypassPullRequestOnlyTeams, f.BypassPullRequestOnlyRoles, ids(f.BypassPullRequestOnlyApps),
	})
}

// IsInvalid reports whether err of ValidateCreate or ValidateEdit is the caller's fault (422).
func IsInvalid(err error) bool {
	return errors.Is(err, util.ErrInvalidArgument) || user_model.IsErrUserNotExist(err) || organization.IsErrTeamNotExist(err)
}

// ParseListRole reads a role of a list: developer, maintainer (the role maintain) or owner.
func ParseListRole(s string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "developer":
		return "developer", true
	case "maintainer", "maintain":
		return "maintainer", true
	case "owner":
		return "owner", true
	}
	return "", false
}

// roleRanks maps a list role to the matrix row whose rank it admits (R-7).
var roleRanks = map[string]string{"developer": role.KeyDeveloper, "maintainer": role.KeyMaintain, "owner": role.KeyOwner}

// validate takes the values in the order of fields.
func validate(ctx context.Context, repo *repo_model.Repository, doer *user_model.User, mergeDeployKeys *bool, values [][]string) (Changes, error) {
	if mergeDeployKeys != nil && *mergeDeployKeys {
		return nil, util.NewInvalidArgumentErrorf("merge_whitelist_deploy_keys: deploy keys may be added to the push list only")
	}
	changes := Changes{}
	for i, f := range fields {
		in := values[i]
		if in == nil {
			continue
		}
		if len(in) > maxEntries {
			return nil, util.NewInvalidArgumentErrorf("%s: at most %d entries", f.name, maxEntries)
		}
		out, err := resolve(ctx, repo, doer, f, in)
		if err != nil {
			return nil, err
		}
		slices.Sort(out)
		changes[f.name] = slices.Compact(out)
	}
	return changes, nil
}

func resolve(ctx context.Context, repo *repo_model.Repository, doer *user_model.User, f field, in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	switch f.kind {
	case branchrule_model.KindUser:
		users, err := user_model.GetUserIDsByNames(ctx, in, false)
		return ids(users), err
	case branchrule_model.KindTeam:
		if err := repo.LoadOwner(ctx); err != nil {
			return nil, err
		}
		if !repo.Owner.IsOrganization() {
			return out, nil // as the base ignores team lists of a user's repository
		}
		teams, err := organization.GetTeamIDsByNames(ctx, repo.OwnerID, in, false)
		return ids(teams), err
	}
	for _, v := range in {
		switch f.kind {
		case branchrule_model.KindRole:
			key, ok := ParseListRole(v)
			if !ok {
				return nil, util.NewInvalidArgumentErrorf("%s: unknown role %q; use developer, maintainer or owner", f.name, v)
			}
			out = append(out, key)
		case branchrule_model.KindGroup:
			org, err := organization.GetOrgByName(ctx, v)
			if organization.IsErrOrgNotExist(err) {
				return nil, util.NewInvalidArgumentErrorf("%s: group %q does not exist", f.name, v)
			} else if err != nil {
				return nil, err
			}
			ok, err := groupHasAccess(ctx, repo, org.ID)
			if err != nil {
				return nil, err
			}
			if !ok {
				// a group the caller may not see answers as an unknown name (R6)
				if !organization.HasOrgOrUserVisible(ctx, org.AsUser(), doer) {
					return nil, util.NewInvalidArgumentErrorf("%s: group %q does not exist", f.name, v)
				}
				return nil, util.NewInvalidArgumentErrorf("%s: group %q has no access to this repository", f.name, v)
			}
			out = append(out, strconv.FormatInt(org.ID, 10))
		case branchrule_model.KindApp:
			id, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return nil, err
			}
			app, err := slithub_apps_model.GetApp(ctx, id)
			if err != nil {
				return nil, err
			}
			covers := false
			if app != nil {
				if covers, err = appCovers(ctx, app.ID, repo); err != nil {
					return nil, err
				}
			}
			if !covers {
				return nil, util.NewInvalidArgumentErrorf("%s: app %d is not installed on this repository", f.name, id)
			}
			out = append(out, v)
		}
	}
	return out, nil
}

// groupHasAccess reports whether a group owns the repository, is an ancestor of its owner, or holds a share in force
// on the repository or on the owner's group chain (R-8).
func groupHasAccess(ctx context.Context, repo *repo_model.Repository, groupID int64) (bool, error) {
	chain := append([]int64{repo.OwnerID}, grouptree.Ancestors(repo.OwnerID)...)
	if slices.Contains(chain, groupID) {
		return true, nil
	}
	shares, err := share.ActiveShares(ctx, share.KindRepo, repo.ID)
	if err != nil {
		return false, err
	}
	groupShares, err := share.ActiveShares(ctx, share.KindGroup, chain...)
	if err != nil {
		return false, err
	}
	for _, s := range append(shares, groupShares...) {
		if s.GroupID == groupID {
			return true, nil
		}
	}
	return false, nil
}

// appCovers reports whether an installation of the app covers the repository now.
func appCovers(ctx context.Context, appID int64, repo *repo_model.Repository) (bool, error) {
	insts, err := slithub_apps_model.ListInstallations(ctx, "app_id = ?", appID)
	if err != nil {
		return false, err
	}
	for _, inst := range insts {
		if inst.Target != slithub_apps_model.TargetInstance && inst.AccountID != repo.OwnerID {
			continue
		}
		covers, err := db.Exist[slithub_apps_model.InstallationRepo](ctx, builder.Eq{"installation_id": inst.ID, "repo_id": repo.ID})
		if err != nil || covers {
			return covers, err
		}
	}
	return false, nil
}

func listOn(rule *git_model.ProtectedBranch, list string) bool {
	switch list {
	case branchrule_model.ListPush:
		return rule.CanPush && rule.EnableWhitelist
	case branchrule_model.ListMerge:
		return rule.EnableMergeWhitelist
	default:
		return rule.EnableBypassAllowlist
	}
}

// SaveEntries writes the lists of a saved rule: the fields a request sent replace their entries, a list that is off
// loses all of them (R-11), and a change writes one audit event with the lists before and after (D14).
func SaveEntries(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, rule *git_model.ProtectedBranch, changes Changes) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		before, err := listsByName(ctx, rule.ID)
		if err != nil {
			return err
		}
		for _, f := range fields {
			if v, ok := changes[f.name]; ok && listOn(rule, f.list) {
				if err := branchrule_model.ReplaceEntries(ctx, rule.ID, repo.ID, f.list, f.kind, v); err != nil {
					return err
				}
			}
		}
		for _, list := range []string{branchrule_model.ListPush, branchrule_model.ListMerge, branchrule_model.ListBypass, branchrule_model.ListBypassPR} {
			if !listOn(rule, list) {
				if err := branchrule_model.DeleteListEntries(ctx, rule.ID, list); err != nil {
					return err
				}
			}
		}
		after, err := listsByName(ctx, rule.ID)
		if err != nil || reflect.DeepEqual(before, after) {
			return err
		}
		return slithub_audit.RecordTxWith(ctx, doer, ActionBranchRuleActorSet, audit.ScopeFromRepository(repo), before, after, map[string]any{"rule": rule.RuleName})
	})
}

// listsByName returns the non-empty lists of a rule by API field name: role keys, group, user and team names, app IDs.
// An entry whose group, user or team is gone is left out.
func listsByName(ctx context.Context, ruleID int64) (map[string][]any, error) {
	entries, err := branchrule_model.Entries(ctx, ruleID)
	if err != nil {
		return nil, err
	}
	out := map[string][]any{}
	for _, f := range fields {
		for _, e := range entries {
			if e.List != f.list || e.Kind != f.kind {
				continue
			}
			if f.kind == branchrule_model.KindRole {
				out[f.name] = append(out[f.name], e.Value)
				continue
			}
			id, err := strconv.ParseInt(e.Value, 10, 64)
			if err != nil {
				return nil, err
			}
			var v any
			switch f.kind {
			case branchrule_model.KindApp:
				v = id
			case branchrule_model.KindTeam:
				team, err := organization.GetTeamByID(ctx, id)
				if organization.IsErrTeamNotExist(err) {
					continue
				} else if err != nil {
					return nil, err
				}
				v = team.Name
			default: // a group or a user
				u, err := user_model.GetUserByID(ctx, id)
				if user_model.IsErrUserNotExist(err) {
					continue
				} else if err != nil {
					return nil, err
				}
				v = u.Name
			}
			out[f.name] = append(out[f.name], v)
		}
	}
	return out, nil
}

func names(v []any) []string {
	out := make([]string, len(v))
	for i := range v {
		out[i], _ = v[i].(string)
	}
	return out
}

func appIDs(v []any) []int64 {
	out := make([]int64, len(v))
	for i := range v {
		out[i], _ = v[i].(int64)
	}
	return out
}

// FillProtection adds the lists to the API form of a rule; an empty list is [].
func FillProtection(ctx context.Context, rule *git_model.ProtectedBranch, out *api.BranchProtection) {
	l, err := listsByName(ctx, rule.ID)
	if err != nil {
		log.Error("branch rules: lists of rule %d: %v", rule.ID, err)
	}
	out.PushWhitelistRoles = names(l["push_whitelist_roles"])
	out.PushWhitelistGroups = names(l["push_whitelist_groups"])
	out.PushWhitelistApps = appIDs(l["push_whitelist_apps"])
	out.MergeWhitelistRoles = names(l["merge_whitelist_roles"])
	out.MergeWhitelistGroups = names(l["merge_whitelist_groups"])
	out.MergeWhitelistApps = appIDs(l["merge_whitelist_apps"])
	out.BypassAllowlistRoles = names(l["bypass_allowlist_roles"])
	out.BypassAllowlistApps = appIDs(l["bypass_allowlist_apps"])
	out.BypassPullRequestOnlyUsernames = names(l["bypass_pull_request_only_usernames"])
	out.BypassPullRequestOnlyTeams = names(l["bypass_pull_request_only_teams"])
	out.BypassPullRequestOnlyRoles = names(l["bypass_pull_request_only_roles"])
	out.BypassPullRequestOnlyApps = appIDs(l["bypass_pull_request_only_apps"])
}

// SettingsEntries is what the settings page shows of the lists that the web form cannot edit.
type SettingsEntries struct{ Push, Merge, Bypass, BypassPR []string }

// Settings reads the entries of a rule for the settings page.
func Settings(ctx context.Context, ruleID int64) (out SettingsEntries, _ error) {
	l, err := listsByName(ctx, ruleID)
	if err != nil {
		return out, err
	}
	target := map[string]*[]string{
		branchrule_model.ListPush: &out.Push, branchrule_model.ListMerge: &out.Merge,
		branchrule_model.ListBypass: &out.Bypass, branchrule_model.ListBypassPR: &out.BypassPR,
	}
	for _, f := range fields {
		for _, v := range l[f.name] {
			t := target[f.list]
			*t = append(*t, f.kind+": "+fmt.Sprint(v))
		}
	}
	return out, nil
}
