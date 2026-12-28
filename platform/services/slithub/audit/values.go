// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// The audited values of each kind of object (contract X27 3.2). One function per object, so the web page and REST
// cannot differ. Every state reads the stored row and lists only named values: never the model struct, whose secrets
// and new upstream fields would be written without anyone looking.

package audit

import (
	"context"
	"net/url"
	"slices"
	"strings"

	actions_model "gitea.dev/models/actions"
	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	org_model "gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	webhook_model "gitea.dev/models/webhook"
	"gitea.dev/modules/json"
	"gitea.dev/services/audit"
)

var (
	ActionBranchRuleOrderSet     = audit_model.Define("branch_rule_order_set", "Changed the order of the branch protection rules of repository {scope}.")
	ActionRepoUnitUpdate         = audit_model.Define("repo_unit_update", "Changed the units of repository {scope}.")
	ActionActionsPermissionsEdit = audit_model.Define("actions_permission_update", "Changed the Actions token permissions of {scope}.")
	ActionUserRightsUpdate       = audit_model.Define("user_rights_update", "Changed the account rights of user {scope}.")
)

// ids copies a list sorted, and never answers nil: a stored null list equals an empty one.
func ids(v []int64) []int64 {
	out := append([]int64{}, v...)
	slices.Sort(out)
	return out
}

func ruleState(p *git_model.ProtectedBranch) map[string]any {
	return map[string]any{
		"rule_name": p.RuleName, "priority": p.Priority, "can_push": p.CanPush, "can_force_push": p.CanForcePush,
		"enable_whitelist": p.EnableWhitelist, "whitelist_user_ids": ids(p.WhitelistUserIDs),
		"whitelist_team_ids": ids(p.WhitelistTeamIDs), "whitelist_deploy_keys": p.WhitelistDeployKeys,
		"enable_merge_whitelist": p.EnableMergeWhitelist, "merge_whitelist_user_ids": ids(p.MergeWhitelistUserIDs),
		"merge_whitelist_team_ids": ids(p.MergeWhitelistTeamIDs),
		"enable_bypass_allowlist":  p.EnableBypassAllowlist, "bypass_allowlist_user_ids": ids(p.BypassAllowlistUserIDs),
		"bypass_allowlist_team_ids":   ids(p.BypassAllowlistTeamIDs),
		"enable_force_push_allowlist": p.EnableForcePushAllowlist, "force_push_allowlist_user_ids": ids(p.ForcePushAllowlistUserIDs),
		"force_push_allowlist_team_ids":    ids(p.ForcePushAllowlistTeamIDs),
		"force_push_allowlist_deploy_keys": p.ForcePushAllowlistDeployKeys,
		"enable_status_check":              p.EnableStatusCheck, "status_check_contexts": append([]string{}, p.StatusCheckContexts...),
		"enable_approvals_whitelist": p.EnableApprovalsWhitelist, "approvals_whitelist_user_ids": ids(p.ApprovalsWhitelistUserIDs),
		"approvals_whitelist_team_ids": ids(p.ApprovalsWhitelistTeamIDs), "required_approvals": p.RequiredApprovals,
		"block_on_rejected_reviews":         p.BlockOnRejectedReviews,
		"block_on_official_review_requests": p.BlockOnOfficialReviewRequests,
		"block_on_codeowner_reviews":        p.BlockOnCodeownerReviews, "block_on_outdated_branch": p.BlockOnOutdatedBranch,
		"dismiss_stale_approvals": p.DismissStaleApprovals, "ignore_stale_approvals": p.IgnoreStaleApprovals,
		"require_signed_commits": p.RequireSignedCommits, "protected_file_patterns": p.ProtectedFilePatterns,
		"unprotected_file_patterns": p.UnprotectedFilePatterns, "block_admin_merge_override": p.BlockAdminMergeOverride,
	}
}

// ChangeRule records what write did to one branch protection rule; rule.ID is 0 before an insert.
func ChangeRule(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, rule *git_model.ProtectedBranch, write func(context.Context) error) error {
	kind := Kind{
		Add: audit_model.RepositoryBranchProtectionAdd, Update: audit_model.RepositoryBranchProtectionUpdate,
		Remove: audit_model.RepositoryBranchProtectionRemove, Fields: map[string]string{"rule": "rule_name"},
	}
	return Change(ctx, doer, kind, audit.ScopeFromRepository(repo), func(ctx context.Context) (map[string]any, error) {
		if rule.ID == 0 {
			return nil, nil
		}
		p, err := git_model.GetProtectedBranchRuleByID(ctx, repo.ID, rule.ID)
		if err != nil || p == nil {
			return nil, err
		}
		return ruleState(p), nil
	}, write)
}

// ChangeRuleOrder records the order of the rules, which decides the one that applies.
func ChangeRuleOrder(ctx context.Context, repo *repo_model.Repository, write func(context.Context) error) error {
	return Change(ctx, nil, Kind{Update: ActionBranchRuleOrderSet}, audit.ScopeFromRepository(repo), func(ctx context.Context) (map[string]any, error) {
		names := []string{}
		err := db.GetEngine(ctx).Table("protected_branch").Where("repo_id=?", repo.ID).Asc("priority", "id").Cols("branch_name").Find(&names)
		return map[string]any{"rules": names}, err
	}, write)
}

func tagRuleState(t *git_model.ProtectedTag) map[string]any {
	return map[string]any{"name_pattern": t.NamePattern, "allowlist_user_ids": ids(t.AllowlistUserIDs), "allowlist_team_ids": ids(t.AllowlistTeamIDs)}
}

// ChangeTagRule records what write did to one tag protection rule.
func ChangeTagRule(ctx context.Context, repo *repo_model.Repository, pt *git_model.ProtectedTag, write func(context.Context, *git_model.ProtectedTag) error) error {
	kind := Kind{
		Add: audit_model.RepositoryTagProtectionAdd, Update: audit_model.RepositoryTagProtectionUpdate,
		Remove: audit_model.RepositoryTagProtectionRemove, Fields: map[string]string{"pattern": "name_pattern"},
	}
	return Change(ctx, nil, kind, audit.ScopeFromRepository(repo), func(ctx context.Context) (map[string]any, error) {
		if pt.ID == 0 {
			return nil, nil
		}
		t, err := git_model.GetProtectedTagByID(ctx, pt.ID)
		if err != nil || t == nil || t.RepoID != repo.ID {
			return nil, err
		}
		return tagRuleState(t), nil
	}, func(ctx context.Context) error { return write(ctx, pt) })
}

// urlHost is scheme and host of an address: the rest of it can carry tokens.
func urlHost(address string) string {
	u, err := url.Parse(address)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

func webhookState(w *webhook_model.Webhook) map[string]any {
	header, err := w.HeaderAuthorization()
	if err != nil {
		header = w.HeaderAuthorizationEncrypted
	}
	events, branchFilter, sendEverything := []string{}, "", false
	if w.HookEvent != nil {
		events = append(events, w.EventsArray()...)
		branchFilter, sendEverything = w.BranchFilter, w.SendEverything
	}
	slices.Sort(events)
	return map[string]any{
		"id": w.ID, "name": w.Name, "type": string(w.Type), "url_host": urlHost(w.URL), "url": Secret(w.URL),
		"http_method": w.HTTPMethod, "content_type": w.ContentType.Name(), "events": events, "send_everything": sendEverything,
		"branch_filter": branchFilter, "active": w.IsActive, "is_system": w.IsSystemWebhook, "secret": Secret(w.Secret),
		"authorization_header": Secret(header), "settings": Secret(w.Meta),
	}
}

// ChangeWebhook records what write did to w. w carries RepoID or OwnerID, neither for the instance, whose actions are
// system. A row of someone else reads as none, so nothing is recorded for it.
func ChangeWebhook(ctx context.Context, system Kind, w *webhook_model.Webhook, write func(context.Context) error) error {
	kind, scope := system, audit.ScopeSystem()
	switch {
	case w.RepoID != 0:
		repo, err := repo_model.GetRepositoryByID(ctx, w.RepoID)
		if err != nil {
			return err
		}
		kind = Kind{Add: audit.WebhookAdd.Repo, Update: audit.WebhookUpdate.Repo, Remove: audit.WebhookRemove.Repo}
		scope = audit.ScopeFromRepository(repo)
	case w.OwnerID != 0:
		owner, err := user_model.GetUserByID(ctx, w.OwnerID)
		if err != nil {
			return err
		}
		kind = Kind{Add: audit.WebhookAdd.User, Update: audit.WebhookUpdate.User, Remove: audit.WebhookRemove.User}
		if owner.IsOrganization() {
			kind = Kind{Add: audit.WebhookAdd.Org, Update: audit.WebhookUpdate.Org, Remove: audit.WebhookRemove.Org}
		}
		scope = audit.ScopeFromUser(owner)
	}
	kind.Fields = map[string]string{"webhook": "url_host"}
	repoID, ownerID := w.RepoID, w.OwnerID
	return Change(ctx, nil, kind, scope, func(ctx context.Context) (map[string]any, error) {
		if w.ID == 0 {
			return nil, nil
		}
		row, has, err := db.GetByID[webhook_model.Webhook](ctx, w.ID)
		if err != nil || !has || row.RepoID != repoID || row.OwnerID != ownerID {
			return nil, err
		}
		return webhookState(row), nil
	}, write)
}

// SystemWebhookKind names the events of an instance webhook on the web pages; REST passes the console names.
func SystemWebhookKind() Kind {
	return Kind{Add: audit.WebhookAdd.System, Update: audit.WebhookUpdate.System, Remove: audit.WebhookRemove.System}
}

// ChangeOAuthApp records what write did to an application of owner, nil for the instance; id is 0 for an add, and
// write then answers the new application.
func ChangeOAuthApp(ctx context.Context, owner *user_model.User, id int64, write func(context.Context) (*auth_model.OAuth2Application, error)) (app *auth_model.OAuth2Application, err error) {
	add, update, remove, scope, ownerID := audit.OAuth2ApplicationAdd.System, audit.OAuth2ApplicationUpdate.System, audit.OAuth2ApplicationRemove.System, audit.ScopeSystem(), int64(0)
	if owner != nil {
		add, update, remove = audit.OAuth2ApplicationAdd.User, audit.OAuth2ApplicationUpdate.User, audit.OAuth2ApplicationRemove.User
		if owner.IsOrganization() {
			add, update, remove = audit.OAuth2ApplicationAdd.Org, audit.OAuth2ApplicationUpdate.Org, audit.OAuth2ApplicationRemove.Org
		}
		scope, ownerID = audit.ScopeFromUser(owner), owner.ID
	}
	kind := Kind{Add: add, Update: update, Remove: remove, Fields: map[string]string{"oauth2_application": "name"}}
	err = Change(ctx, nil, kind, scope, func(ctx context.Context) (map[string]any, error) {
		if id == 0 {
			return nil, nil
		}
		row, has, err := db.GetByID[auth_model.OAuth2Application](ctx, id)
		if err != nil || !has || row.UID != ownerID {
			return nil, err
		}
		return map[string]any{
			"id": row.ID, "name": row.Name, "redirect_uris": append([]string{}, row.RedirectURIs...),
			"confidential_client": row.ConfidentialClient, "skip_secondary_authorization": row.SkipSecondaryAuthorization,
		}, nil
	}, func(ctx context.Context) error {
		app, err = write(ctx)
		if err == nil && app != nil {
			id = app.ID
		}
		return err
	})
	return app, err
}

// ChangeTeam records what write did to a team, its rights and its members.
func ChangeTeam(ctx context.Context, team *org_model.Team, write func(context.Context) error) error {
	kind := Kind{
		Add: audit_model.OrganizationTeamAdd, Update: audit_model.OrganizationTeamUpdate,
		Remove: audit_model.OrganizationTeamRemove, Fields: map[string]string{"team": "name"},
	}
	return Change(ctx, nil, kind, audit.ScopeFromUserID(ctx, team.OrgID), func(ctx context.Context) (map[string]any, error) {
		if team.ID == 0 {
			return nil, nil
		}
		t, has, err := db.GetByID[org_model.Team](ctx, team.ID)
		if err != nil || !has {
			return nil, err
		}
		var rows []*org_model.TeamUnit
		if err := db.GetEngine(ctx).Where("team_id=?", t.ID).Find(&rows); err != nil {
			return nil, err
		}
		units := map[string]string{}
		for _, u := range rows {
			units[u.Unit().NameKey] = u.AccessMode.ToString()
		}
		members := []int64{}
		if err := db.GetEngine(ctx).Table("team_user").Where("team_id=?", t.ID).Asc("uid").Cols("uid").Find(&members); err != nil {
			return nil, err
		}
		return map[string]any{
			"id": t.ID, "name": t.Name, "description": t.Description, "permission": t.AccessMode.ToString(), "units": units,
			"includes_all_repositories": t.IncludesAllRepositories, "can_create_org_repo": t.CanCreateOrgRepo,
			"visibility": t.Visibility.String(), "member_ids": members,
		}, nil
	}, write)
}

// ChangeMember records a membership of an organisation that write ended.
func ChangeMember(ctx context.Context, org *org_model.Organization, user *user_model.User, write func(context.Context) error) error {
	kind := Kind{Remove: audit_model.OrganizationMemberRemove, Fields: map[string]string{"member": "member"}}
	return Change(ctx, nil, kind, audit.ScopeFromUserID(ctx, org.ID), func(ctx context.Context) (map[string]any, error) {
		is, err := org_model.IsOrganizationMember(ctx, org.ID, user.ID)
		if err != nil || !is {
			return nil, err
		}
		teams := []int64{}
		err = db.GetEngine(ctx).Table("team_user").Where("org_id=? AND uid=?", org.ID, user.ID).Asc("team_id").Cols("team_id").Find(&teams)
		return map[string]any{"member": user.Name, "user_id": user.ID, "team_ids": teams}, err
	}, write)
}

// ChangeCollaborator records what write did to the access of one collaborator.
func ChangeCollaborator(ctx context.Context, repo *repo_model.Repository, user *user_model.User, write func(context.Context) error) error {
	kind := Kind{
		Add: audit_model.RepositoryCollaboratorAdd, Update: audit_model.RepositoryCollaboratorAccess,
		Remove: audit_model.RepositoryCollaboratorRemove,
		Fields: map[string]string{"collaborator": "collaborator", "access_mode": "access_mode"},
	}
	return Change(ctx, nil, kind, audit.ScopeFromRepository(repo), func(ctx context.Context) (map[string]any, error) {
		c, err := repo_model.GetCollaboration(ctx, repo.ID, user.ID)
		if err != nil || c == nil {
			return nil, err
		}
		return map[string]any{"collaborator": user.Name, "user_id": user.ID, "access_mode": c.Mode.ToString()}, nil
	}, write)
}

// addValue keeps a config value unless it is null or empty; false and 0 are values.
func addValue(st map[string]any, key string, v any) {
	switch val := v.(type) {
	case nil:
	case string:
		if val != "" {
			st[key] = val
		}
	case []any:
		if len(val) > 0 {
			st[key] = val
		}
	case map[string]any:
		if len(val) > 0 {
			st[key] = val
		}
	default:
		st[key] = val
	}
}

// ChangeUnits records what write did to the units of a repository, their public access and their settings.
func ChangeUnits(ctx context.Context, repo *repo_model.Repository, write func(context.Context) error) error {
	return Change(ctx, nil, Kind{Update: ActionRepoUnitUpdate}, audit.ScopeFromRepository(repo), func(ctx context.Context) (map[string]any, error) {
		var rows []*repo_model.RepoUnit // the rows, never the cached repo.Units
		if err := db.GetEngine(ctx).Where("repo_id=?", repo.ID).Find(&rows); err != nil {
			return nil, err
		}
		st := map[string]any{}
		for _, r := range rows {
			name := strings.TrimPrefix(unit.Units[r.Type].NameKey, "repo.")
			st[name] = true
			st[name+".anonymous_access"] = r.AnonymousAccessMode.ToString()
			st[name+".everyone_access"] = r.EveryoneAccessMode.ToString()
			if r.Config == nil {
				continue
			}
			bs, err := r.Config.ToDB()
			if err != nil {
				return nil, err
			}
			var cfg map[string]any
			if err := json.Unmarshal(bs, &cfg); err != nil {
				return nil, err
			}
			for k, v := range cfg {
				key := name + "." + k
				if s, ok := v.(string); ok && s != "" && (strings.HasSuffix(k, "URL") || strings.HasSuffix(k, "Format")) {
					st[key], st[key+"_host"] = Secret(s), urlHost(s)
					continue
				}
				addValue(st, key, v)
			}
		}
		return st, nil
	}, write)
}

// ChangeOwnerActions records what write did to the Actions token rights a user or organisation gives.
func ChangeOwnerActions(ctx context.Context, owner *user_model.User, write func(context.Context) error) error {
	return Change(ctx, nil, Kind{Update: ActionActionsPermissionsEdit}, audit.ScopeFromUser(owner), func(ctx context.Context) (map[string]any, error) {
		cfg, err := actions_model.GetOwnerActionsConfig(ctx, owner.ID)
		if err != nil {
			return nil, err
		}
		bs, err := json.Marshal(cfg)
		if err != nil {
			return nil, err
		}
		var all map[string]any
		if err := json.Unmarshal(bs, &all); err != nil {
			return nil, err
		}
		st := map[string]any{}
		for k, v := range all {
			addValue(st, k, v)
		}
		return st, nil
	}, write)
}
