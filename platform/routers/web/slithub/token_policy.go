// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"strings"

	"gitea.dev/models/slithub/tokenscope"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/context"
	slithub_setting "gitea.dev/services/slithub/setting"
)

// TokenPolicyRow is one token type select of the policy sections (BR-IAM-05-008).
type TokenPolicyRow struct {
	Type, Field, Label, Value, Above string
}

// TokenPolicyView feeds the instance and organisation policy sections.
type TokenPolicyView struct {
	AuthDisabled bool
	Managed      bool
	Rows         []TokenPolicyRow
	Options      []string
}

func policyType(key string) string { return strings.TrimPrefix(key, "token_policy.") }

func ownString(key string, orgID int64) string {
	if v, _ := tokenscope.OwnValue(key, orgID).(string); v != "" {
		return v
	}
	return registry.TokenPolicyLowerDecides
}

func ownBool(key string, orgID int64) bool {
	v, _ := tokenscope.OwnValue(key, orgID).(bool)
	return v
}

func tokenPolicyView(orgID int64) *TokenPolicyView {
	v := &TokenPolicyView{
		AuthDisabled: registry.Bool(registry.KeyTokenAuthDisabled, instanceScope),
		Managed:      ownBool(registry.KeyTokenPolicyManagedUsers, orgID),
		Options:      []string{registry.TokenPolicyLowerDecides, registry.TokenPolicyBlocked, registry.TokenPolicyAllowed},
	}
	for _, key := range registry.TokenPolicyKeys {
		typ := policyType(key)
		row := TokenPolicyRow{Type: typ, Field: "slithub_token_policy_" + typ, Label: "slithub.token_policy." + typ, Value: ownString(key, orgID)}
		if orgID != 0 {
			row.Above = tokenscope.AboveOrg(typ, orgID)
		}
		v.Rows = append(v.Rows, row)
	}
	return v
}

// TokenPolicyOrgData fills the policy fields of /org/{org}/settings.
func TokenPolicyOrgData(ctx *context.Context) {
	ctx.Data["SlithubTokenPolicy"] = tokenPolicyView(ctx.Org.Organization.ID)
}

// SaveTokenPolicy stores the changed organisation policies; on a refusal it flashes the rule, redirects and returns
// true; otherwise false so upstream saves (the SaveRepoPolicy pattern).
func SaveTokenPolicy(ctx *context.Context) bool {
	org := ctx.Org.Organization
	if _, ok := ctx.Req.Form["slithub_token_policy_personal"]; !ok {
		return false // a post without the section changes nothing
	}
	s := slithub_setting.ScopeOfOrg(org.AsUser())
	values := map[string]any{}
	for _, key := range registry.TokenPolicyKeys {
		if v := ctx.FormString("slithub_token_policy_" + policyType(key)); v != "" && v != ownString(key, org.ID) {
			values[key] = v
		}
	}
	if on := ctx.FormBool("slithub_token_managed"); on != ownBool(registry.KeyTokenPolicyManagedUsers, org.ID) {
		values[registry.KeyTokenPolicyManagedUsers] = on
	}
	if len(values) == 0 {
		return false
	}
	// one transaction with the Set checks for every key: one refusal saves nothing (X11-06)
	if err := slithub_setting.SetManyAs(ctx, ctx.Doer, s, values, nil); err != nil {
		if !errors.Is(err, util.ErrPermissionDenied) && !errors.Is(err, util.ErrUnprocessableContent) &&
			!errors.Is(err, util.ErrInvalidArgument) && !errors.Is(err, util.ErrNotExist) &&
			!errors.Is(err, util.ErrAlreadyExist) { // a locked key is a flash, not an error page (X12-08)
			ctx.ServerError("SaveTokenPolicy", err)
			return true
		}
		ctx.Flash.Error(err.Error())
		ctx.Redirect(ctx.Org.OrgLink + "/settings")
		return true
	}
	return false
}

// TokenPolicyData fills the "Access token policy" section of /-/admin/config/settings.
func TokenPolicyData(ctx *context.Context) {
	ctx.Data["SlithubTokenPolicy"] = tokenPolicyView(0)
}

// TokenPolicyForm is the posted instance section.
type TokenPolicyForm struct {
	middleware.FormDefaultValidator
	AuthDisabled   bool   `form:"auth_disabled"`
	Personal       string `form:"slithub_token_policy_personal" binding:"MaxSize(16)"`
	FineGrained    string `form:"slithub_token_policy_fine_grained" binding:"MaxSize(16)"`
	Project        string `form:"slithub_token_policy_project" binding:"MaxSize(16)"`
	Group          string `form:"slithub_token_policy_group" binding:"MaxSize(16)"`
	ServiceAccount string `form:"slithub_token_policy_service_account" binding:"MaxSize(16)"`
	ManagedUsers   bool   `form:"managed_users"`
}

// TokenPolicyPost saves the instance section with SetMany (POST /-/admin/config/settings/token_policy).
func TokenPolicyPost(ctx *context.Context) {
	form := web.GetForm[*TokenPolicyForm](ctx)
	back := setting.AppSubURL + "/-/admin/config/settings"
	if ctx.HasError() {
		ctx.Flash.Error(ctx.GetErrMsg())
		ctx.Redirect(back)
		return
	}
	values := map[string]any{}
	if form.AuthDisabled != registry.Bool(registry.KeyTokenAuthDisabled, instanceScope) {
		values[registry.KeyTokenAuthDisabled] = form.AuthDisabled
	}
	if form.ManagedUsers != ownBool(registry.KeyTokenPolicyManagedUsers, 0) {
		values[registry.KeyTokenPolicyManagedUsers] = form.ManagedUsers
	}
	for key, v := range map[string]string{
		registry.KeyTokenPolicyPersonal: form.Personal, registry.KeyTokenPolicyFineGrained: form.FineGrained,
		registry.KeyTokenPolicyProject: form.Project, registry.KeyTokenPolicyGroup: form.Group,
		registry.KeyTokenPolicyServiceAccount: form.ServiceAccount,
	} {
		if v != "" && v != ownString(key, 0) {
			values[key] = v
		}
	}
	if err := slithub_setting.SetMany(ctx, ctx.Doer, slithub_setting.ScopeInstance(), values); err != nil {
		if errors.Is(err, util.ErrUnprocessableContent) || errors.Is(err, util.ErrPermissionDenied) || errors.Is(err, util.ErrInvalidArgument) {
			ctx.Flash.Error(err.Error())
			ctx.Redirect(back)
			return
		}
		ctx.ServerError("slithub SetMany", err)
		return
	}
	ctx.Flash.Success(ctx.Tr("slithub.token_policy.saved"))
	ctx.Redirect(back)
}
