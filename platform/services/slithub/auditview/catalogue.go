// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auditview

import (
	"slices"
	"strings"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/modules/structs"
)

var (
	viewsInstance = []string{ViewInstance}
	viewsUser     = []string{ViewInstance, ViewUser}
	viewsGroup    = []string{ViewInstance, ViewGroup}
	viewsProject  = []string{ViewInstance, ViewGroup, ViewProject}
	viewsAll      = []string{ViewInstance, ViewGroup, ViewProject, ViewUser}
)

// prefixViews gives the views of the upstream colon types by family (contract S16 section 2 Reading 006 #2).
var prefixViews = map[string][]string{
	"system":       viewsInstance,
	"user":         viewsUser,
	"organization": viewsGroup,
	"repository":   viewsProject,
	"issue":        viewsProject,
	"pr":           viewsProject,
	"wiki":         viewsProject,
	"actions":      viewsProject,
	"project":      viewsAll,
}

// slithubViews gives the views of the slithub <object>_<verb> types: instance plus the views of the scope types
// their RecordTx/RecordAs call sites pass (read with grep at build time); a type not listed is instance-only.
var slithubViews = map[string][]string{
	"user_default_branch_set":    viewsUser,    // slithub: BR-REPO-03-011
	"deploy_key_expiry_set":      viewsProject, // slithub: BR-REPO-03-031
	"mirror_ssh_host_key_accept": viewsProject, // slithub: BR-REPO-03-029
	"mirror_ssh_host_key_reset":  viewsProject, // slithub: BR-REPO-03-029
	// user scope
	"account_lock": viewsUser, "account_unlock": viewsUser, "email_release": viewsUser, "erasure_cancel": viewsUser,
	"erasure_complete": viewsUser, "erasure_fail": viewsUser, "erasure_submit": viewsUser, "key_expiry_set": viewsUser,
	"session_revoke": viewsUser, "service_account_create": viewsUser, "service_account_rename": viewsUser,
	"service_account_delete": viewsUser, "token_create": viewsUser, "token_expiry_set": viewsUser,
	"token_revoke": viewsUser, "token_rotate": viewsUser, "user_approve": viewsUser, "user_demote": viewsUser,
	"user_promote": viewsUser, "user_login": viewsUser, "user_sessions_revoke": viewsUser, "user_signin": viewsUser,
	"delegation_consent": viewsUser, "delegation_withdraw": viewsUser, "user_prohibit_login_set": viewsUser,
	"lfs_user_set":              viewsUser, // slithub: BR-REPO-07-002
	"snippet_visibility_update": viewsUser, // slithub: BR-COLLAB-03-021
	"user_purge_start":          viewsUser,
	"gpg_key_revoke":            viewsUser,
	"oauth_app_scopes_set":      viewsUser, "oauth_token_revoke": viewsUser,
	// organisation scope
	"audit_stream_create": viewsGroup, "audit_stream_delete": viewsGroup, "audit_stream_update": viewsGroup,
	"audit_stream_secret_rotate": viewsGroup, "group_create": viewsGroup, "group_delete": viewsGroup,
	"group_move": viewsGroup, "group_purge": viewsGroup, "group_recreate": viewsGroup, "group_restore": viewsGroup,
	"org_member_remove_twofactor": viewsGroup, "delegation_grant": viewsGroup, "delegation_revoke": viewsGroup,
	"org_owners_promote": viewsGroup, "org_repo_role_set": viewsGroup, "org_repo_role_remove": viewsGroup,
	"team_maintainer_add": viewsGroup, "team_maintainer_remove": viewsGroup, "team_parent_set": viewsGroup,
	"repo_purge":                       viewsGroup,
	"placeholder_reassignment_request": viewsGroup, "placeholder_reassignment_cancel": viewsGroup, // slithub: BR-MIG-04-007
	"placeholder_reassignment_accept": viewsGroup, "placeholder_reassignment_reject": viewsGroup, // slithub: BR-MIG-04-009
	"placeholder_reassignment_report": viewsGroup, "placeholder_reassignment_revoke": viewsGroup, // slithub: BR-MIG-04-009
	"migrator_grant": viewsGroup, "migrator_revoke": viewsGroup, // slithub: BR-MIG-04-014
	// repository scope
	"git_fetch": viewsProject, "git_push": viewsProject,
	"git_hook_would_reject": viewsProject, "push_reject": viewsProject, "repo_delete": viewsProject,
	"repo_restore": viewsProject, "repo_push": viewsProject, "repo_transfer_lapse": viewsProject,
	"repo_housekeeping_start": viewsProject, // slithub: BR-REPO-01-041
	"status_check_source_set": viewsProject,
	"secret_bypass":           viewsProject,
	"branch_rule_actor_set":   viewsProject, "branch_rule_bypass": viewsProject,
	"environment_create": viewsProject, "environment_update": viewsProject, "environment_delete": viewsProject, // slithub: BR-PLANS-01-011
	"environment_secret_set": viewsProject, "environment_secret_delete": viewsProject, "deployment_review": viewsProject, // slithub: BR-PLANS-01-011
	// system, organisation or repository scope
	"runner_delete": viewsProject, "runner_register": viewsProject, "runner_token_create": viewsProject,
	"runner_token_reset": viewsProject, "runner_update": viewsProject, "setting_lock": viewsProject,
	"setting_set": viewsProject, "setting_unlock": viewsProject, "setting_unset": viewsProject,
	"variable_protect": viewsProject, "merge_override": viewsProject,
	"merge_queue_enable": viewsProject, "merge_queue_disable": viewsProject, "merge_queue_add": viewsProject, // slithub: BR-CR-05-019
	"merge_queue_remove": viewsProject, "merge_queue_jump": viewsProject, "merge_queue_skip": viewsProject, // slithub: BR-CR-05-019
	"approval_rule_create": viewsProject, "approval_rule_update": viewsProject, "approval_rule_delete": viewsProject, // slithub: BR-CR-04-008
	"repo_unit_update": viewsProject, "branch_rule_order_set": viewsProject, // slithub: BR-GOV-02-001
	"actions_permission_update": {ViewInstance, ViewGroup, ViewUser}, "user_rights_update": {ViewInstance, ViewGroup, ViewUser}, // slithub: BR-GOV-02-001
	// every scope
	"audit_events_export": viewsAll,
}

// legacyActions maps an action no longer written to the action that replaced it (X10b item 11, D-50): a filter on the
// new action also lists the older rows.
var legacyActions = map[string]string{"user_signin": "user_login"}

// aliases answers the action and the legacy actions it replaced.
func aliases(action string) []string {
	out := []string{action}
	for old, cur := range legacyActions {
		if cur == action {
			out = append(out, old)
		}
	}
	return out
}

// category is the text before the first ":" (colon types) or "_" (slithub types).
func category(a string) string {
	if c, _, ok := strings.Cut(a, ":"); ok {
		return c
	}
	c, _, _ := strings.Cut(a, "_")
	return c
}

func viewsOf(a string) []string {
	if strings.Contains(a, ":") {
		if v, ok := prefixViews[category(a)]; ok {
			return v
		}
		return viewsInstance
	}
	if v, ok := slithubViews[a]; ok {
		return v
	}
	return viewsInstance
}

// narrowest is the type's scope level: project, group, user, else instance (Reading 006 #4).
func narrowest(views []string) string {
	for _, v := range []string{ViewProject, ViewGroup, ViewUser} {
		if slices.Contains(views, v) {
			return v
		}
	}
	return ViewInstance
}

// Catalogue lists the event types of a view (every type for view ""); nil for a view outside the four scopes.
func Catalogue(view string) []*structs.SlithubAuditType {
	if view != "" && !slices.Contains(Views, view) {
		return nil
	}
	res := []*structs.SlithubAuditType{}
	for _, a := range audit_model.AllActions() {
		views := viewsOf(string(a))
		if view != "" && !slices.Contains(views, view) {
			continue
		}
		msg, _ := audit_model.MessageTemplate(a)
		res = append(res, &structs.SlithubAuditType{Type: string(a), Category: category(string(a)), Scope: narrowest(views), Views: views, Message: msg})
	}
	return res
}

// Filters lists the action select values of a view: its types and their family prefixes (as upstream ActionFilters).
func Filters(view string) []audit_model.Action {
	set := map[audit_model.Action]bool{}
	for _, t := range Catalogue(view) {
		set[audit_model.Action(t.Type)] = true
		parts := strings.Split(t.Type, ":")
		for i := 2; i < len(parts); i++ {
			set[audit_model.Action(strings.Join(parts[:i], ":"))] = true
		}
	}
	res := make([]audit_model.Action, 0, len(set))
	for a := range set {
		res = append(res, a)
	}
	slices.Sort(res)
	return res
}

// inView reports whether an action (or, with prefix, an action family) is available in the view.
func inView(view, action string, prefix bool) bool {
	for _, t := range Catalogue(view) {
		if t.Type == action || (prefix && strings.HasPrefix(t.Type, action+":")) {
			return true
		}
	}
	return false
}
