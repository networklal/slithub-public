// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package policy holds the instance policy tables (global Git hooks, protected CI variables) and the registry
// reads that models packages need (contract S2 D1). It imports only models/db, models/webhook and modules, because
// models/actions and models/perm/access import it.
package policy

import (
	"context"
	"slices"
	"strings"

	"gitea.dev/models/db"
	webhook_model "gitea.dev/models/webhook"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
)

// Hook types and modes of a global Git hook (D6).
const (
	HookPreReceive  = "pre-receive"
	HookUpdate      = "update"
	HookPostReceive = "post-receive"

	ModeEnforce  = "enforce"
	ModeTesting  = "testing"
	ModeDisabled = "disabled"
)

var (
	HookTypes = []string{HookPreReceive, HookUpdate, HookPostReceive}
	HookModes = []string{ModeEnforce, ModeTesting, ModeDisabled}
)

// GitHook is a global Git hook run by the server for every repository push (BR-ADMIN-03-011).
type GitHook struct {
	ID          int64              `xorm:"pk autoincr"`
	HookType    string             `xorm:"VARCHAR(16) NOT NULL UNIQUE(s)"`
	Name        string             `xorm:"VARCHAR(64) NOT NULL UNIQUE(s)"`
	Content     string             `xorm:"TEXT NOT NULL"`
	Mode        string             `xorm:"VARCHAR(16) NOT NULL"`
	UpdatedBy   int64              `xorm:"NOT NULL"`
	UpdatedUnix timeutil.TimeStamp `xorm:"NOT NULL"`
}

func (GitHook) TableName() string { return "slithub_git_hook" }

// VariableProtection marks an upstream action_variable as protected: only protected-branch runs see it (D10).
type VariableProtection struct {
	VariableID  int64              `xorm:"pk"`
	CreatedUnix timeutil.TimeStamp `xorm:"NOT NULL"`
}

func (VariableProtection) TableName() string { return "slithub_variable_protection" }

func init() {
	db.RegisterModel(new(GitHook))
	db.RegisterModel(new(VariableProtection))
}

// OwnerScope is the registry scope of an owner: its org rows (with group ancestors) when it is an organisation;
// a user has no org rows, so the instance row applies.
func OwnerScope(ownerID int64) registry.Scope {
	return registry.Scope{Kind: registry.ScopeOrg, ID: ownerID, OrgID: ownerID, Groups: grouptree.Ancestors(ownerID)}
}

// TokenPolicyEnforced reports whether repositories of the owner may not override its job token policy (D11).
func TokenPolicyEnforced(ownerID int64) bool {
	return registry.Bool(registry.KeyActionsEnforceTokenPolicy, OwnerScope(ownerID))
}

// WebhookTypeAllowed reports whether integrations of type t may run (webhook.allowed_types, D13).
func WebhookTypeAllowed(t string) bool {
	v := registry.String(registry.KeyWebhookAllowedTypes, registry.Scope{Kind: registry.ScopeInstance})
	return v == "*" || slices.Contains(strings.Split(v, ","), t)
}

// ListGitHooks lists global hooks sorted by type then name.
func ListGitHooks(ctx context.Context, opts db.ListOptions) ([]*GitHook, int64, error) {
	sess := db.GetEngine(ctx).OrderBy("hook_type, name")
	if opts.PageSize > 0 {
		db.SetSessionPagination(sess, &opts)
	}
	hooks := make([]*GitHook, 0, opts.PageSize)
	n, err := sess.FindAndCount(&hooks)
	return hooks, n, err
}

// GetGitHook returns the hook of (hookType, name), nil when there is none.
func GetGitHook(ctx context.Context, hookType, name string) (*GitHook, error) {
	h := &GitHook{}
	has, err := db.GetEngine(ctx).Where("hook_type = ? AND name = ?", hookType, name).Get(h)
	if err != nil || !has {
		return nil, err
	}
	return h, nil
}

// SaveGitHook inserts h or replaces the row with its (hook_type, name).
func SaveGitHook(ctx context.Context, h *GitHook) error {
	cur, err := GetGitHook(ctx, h.HookType, h.Name)
	if err != nil {
		return err
	}
	if cur == nil {
		_, err = db.GetEngine(ctx).Insert(h)
		return err
	}
	h.ID = cur.ID
	_, err = db.GetEngine(ctx).ID(cur.ID).Cols("content", "mode", "updated_by", "updated_unix").Update(h)
	return err
}

// DeleteGitHook removes the hook with id.
func DeleteGitHook(ctx context.Context, id int64) error {
	_, err := db.GetEngine(ctx).ID(id).Delete(new(GitHook))
	return err
}

// RunnableGitHooks lists the hooks of hookType whose mode is not disabled, sorted by name (D7).
func RunnableGitHooks(ctx context.Context, hookType string) ([]*GitHook, error) {
	hooks := make([]*GitHook, 0, 2)
	return hooks, db.GetEngine(ctx).Where("hook_type = ? AND mode <> ?", hookType, ModeDisabled).OrderBy("name").Find(&hooks)
}

// ProtectVariable writes the protection row of a variable.
func ProtectVariable(ctx context.Context, variableID int64) error {
	_, err := db.GetEngine(ctx).Insert(&VariableProtection{VariableID: variableID, CreatedUnix: timeutil.TimeStampNow()})
	return err
}

// IsVariableProtected reports whether the variable has a protection row.
func IsVariableProtected(ctx context.Context, variableID int64) (bool, error) {
	return db.GetEngine(ctx).Exist(&VariableProtection{VariableID: variableID})
}

// ProtectedVariableIDs returns the subset of ids that are protected.
func ProtectedVariableIDs(ctx context.Context, ids []int64) (map[int64]bool, error) {
	res := map[int64]bool{}
	if len(ids) == 0 {
		return res, nil
	}
	rows := make([]*VariableProtection, 0, len(ids))
	if err := db.GetEngine(ctx).In("variable_id", ids).Find(&rows); err != nil {
		return nil, err
	}
	for _, r := range rows {
		res[r.VariableID] = true
	}
	return res, nil
}

// CustomIntegrationRepos lists, newest repository first, the IDs of repositories with at least one webhook that
// differs from every default webhook, optionally of one type; total is the count of all such repositories.
// The addresses are sealed with a random IV, so the comparison runs on the loaded rows (contract X28).
func CustomIntegrationRepos(ctx context.Context, hookType string, opts db.ListOptions) ([]int64, int64, error) {
	type key struct {
		typ, url, method, events string
		content                  webhook_model.HookContentType
		active                   bool
	}
	keyOf := func(w *webhook_model.Webhook) key {
		return key{w.Type, w.URL, w.HTTPMethod, w.Events, w.ContentType, w.IsActive}
	}
	var defaults []*webhook_model.Webhook
	if err := db.GetEngine(ctx).Where("repo_id = 0 AND owner_id = 0 AND is_system_webhook = ?", false).Find(&defaults); err != nil {
		return nil, 0, err
	}
	isDefault := make(map[key]bool, len(defaults))
	for _, d := range defaults {
		isDefault[keyOf(d)] = true
	}
	// shortcut: loads all repository webhooks, add a keyed hash of the address when this page gets slow
	sess := db.GetEngine(ctx).Where("repo_id > 0").Desc("repo_id")
	if hookType != "" {
		sess = sess.And("type = ?", hookType)
	}
	var hooks []*webhook_model.Webhook
	if err := sess.Find(&hooks); err != nil {
		return nil, 0, err
	}
	ids := make([]int64, 0, len(hooks))
	for _, w := range hooks {
		if !isDefault[keyOf(w)] && (len(ids) == 0 || ids[len(ids)-1] != w.RepoID) {
			ids = append(ids, w.RepoID)
		}
	}
	return util.PaginateSlice(ids, opts.Page, opts.PageSize), int64(len(ids)), nil
}
