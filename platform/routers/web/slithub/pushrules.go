// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"
	"net/url"

	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	slithub_pushrule "gitea.dev/services/slithub/pushrule"
	slithub_setting "gitea.dev/services/slithub/setting"
)

// repository push-rules page (contract W18-REPO06a D5, BR-REPO-06-005)

const tplPushRules templates.TplName = "slithub/repo/push_rules"

// pushRuleKeys are the repository-scope push rule keys a repository administrator may write, in page order.
var pushRuleKeys = []struct {
	key, label string
	switchKey  bool
}{
	{registry.KeyPushRejectSecretFiles, "slithub.push_rule.reject_secret_files", true},
	{registry.KeyPushRejectSecrets, "slithub.push_rule.reject_secrets", true},
	{registry.KeyPushRequireSignedCommits, "slithub.push_rule.require_signed_commits", true},
	{registry.KeyPushRejectPartialSignatures, "slithub.push_rule.reject_partial_signatures", true}, // slithub: BR-REPO-06-009
	{registry.KeyPushBranchNamePattern, "slithub.push_rule.branch_name_pattern", false},
	{registry.KeyPushCommitMessagePattern, "slithub.push_rule.commit_message_pattern", false},
	{registry.KeyPushAuthorEmailDomains, "slithub.push_rule.author_email_domains", false},
	{registry.KeyPushForbiddenFileNames, "slithub.push_rule.forbidden_file_names", false},
}

type pushRuleRow struct {
	Key, Label, Text string
	Switch, On       bool
	LockedBy         string // scope that locks the key above the repository, else ""
	Disabled         bool
}

// pushRuleState returns the scope the rules are read and written at, the effective values and whether a managed
// fork shows its source's rules; ok is false when it wrote an error.
func pushRuleState(ctx *context.Context) (s registry.Scope, rows []pushRuleRow, managedBy string, ok bool) {
	src, managed, err := slithub_pushrule.RulesRepo(ctx, ctx.Repo.Repository)
	if err != nil {
		ctx.ServerError("RulesRepo", err)
		return s, nil, "", false
	}
	if s, err = slithub_setting.ScopeOfRepo(ctx, src); err != nil {
		ctx.ServerError("ScopeOfRepo", err)
		return s, nil, "", false
	}
	if managed {
		managedBy = src.FullName()
	}
	for _, k := range pushRuleKeys {
		eff := registry.Resolve(k.key, s)
		row := pushRuleRow{Key: k.key, Label: k.label, Switch: k.switchKey}
		if k.switchKey {
			row.On, _ = eff.Value.(bool)
		} else {
			row.Text, _ = eff.Value.(string)
		}
		if eff.LockedAt != "" && eff.LockedAt != registry.ScopeRepo {
			row.LockedBy = string(eff.LockedAt)
		}
		row.Disabled = managed || row.LockedBy != ""
		rows = append(rows, row)
	}
	return s, rows, managedBy, true
}

// RepoPushRules renders the push-rules page.
func RepoPushRules(ctx *context.Context) {
	ctx.Data["PageIsSettingsSlithubPushRules"] = true
	ctx.Data["Title"] = ctx.Locale.TrString("slithub.push_rule.title")
	_, rows, managedBy, ok := pushRuleState(ctx)
	if !ok {
		return
	}
	ctx.Data["SlithubPushRules"] = rows
	ctx.Data["SlithubPushRulesManagedBy"] = managedBy
	ctx.HTML(http.StatusOK, tplPushRules)
}

// changedValues gives the keys whose form value differs from the current one. A disabled input is not submitted, so
// a locked key counts only when the form carries it (then the service refuses it); a switch is on when present.
func changedValues(form url.Values, current map[string]any, locked map[string]bool) map[string]any {
	out := map[string]any{}
	for _, k := range pushRuleKeys {
		present := form.Has(k.key)
		if locked[k.key] && !present {
			continue
		}
		var v any
		if k.switchKey {
			v = present && form.Get(k.key) != ""
		} else {
			v = form.Get(k.key)
		}
		if current[k.key] != v {
			out[k.key] = v
		}
	}
	return out
}

// RepoPushRulesPost stores the changed rules in one transaction: any refusal writes nothing and flashes its message.
func RepoPushRulesPost(ctx *context.Context) {
	s, rows, managedBy, ok := pushRuleState(ctx)
	if !ok {
		return
	}
	if managedBy != "" {
		ctx.HTTPError(http.StatusForbidden)
		return
	}
	current, locked := map[string]any{}, map[string]bool{}
	for _, r := range rows {
		current[r.Key] = r.Text
		if r.Switch {
			current[r.Key] = r.On
		}
		locked[r.Key] = r.LockedBy != ""
	}
	_ = ctx.Req.ParseForm()
	back := ctx.Repo.RepoLink + "/settings/push_rules"
	if values := changedValues(ctx.Req.PostForm, current, locked); len(values) > 0 {
		if err := slithub_setting.SetManyAs(ctx, ctx.Doer, s, values, nil); err != nil {
			if !errors.Is(err, util.ErrPermissionDenied) && !errors.Is(err, util.ErrUnprocessableContent) &&
				!errors.Is(err, util.ErrNotExist) && !errors.Is(err, util.ErrInvalidArgument) {
				ctx.ServerError("SetManyAs", err)
				return
			}
			ctx.Flash.Error(err.Error())
			ctx.Redirect(back)
			return
		}
		ctx.Flash.Success(ctx.Tr("slithub.push_rule.saved"))
	}
	ctx.Redirect(back)
}
