// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"slices"
	"strings"

	slithub_signin_model "gitea.dev/models/slithub/signin"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/templates"
	"gitea.dev/services/context"
	slithub_signin "gitea.dev/services/slithub/signin"
)

func orgOwnTwoFactor(orgID int64) (required, secureOnly bool) {
	s := registry.Scope{Kind: registry.ScopeOrg, ID: orgID, OrgID: orgID}
	return registry.Bool(registry.KeyAuthOrgTwofactorRequired, s), registry.Bool(registry.KeyAuthOrgTwofactorSecureOnly, s)
}

// OrgTwoFactorData puts the organization's own two-factor switches and the ancestors that require it on the
// settings page (BR-IAM-01-025 #1).
func OrgTwoFactorData(ctx *context.Context) {
	org := ctx.Org.Organization
	ctx.Data["SlithubTwofactorRequired"], ctx.Data["SlithubTwofactorSecureOnly"] = orgOwnTwoFactor(org.ID)
	_, _, ids := slithub_signin_model.OrgTwoFactorPolicy(org.ID)
	var names []string
	for _, id := range ids {
		if id == org.ID {
			continue
		}
		u, err := user_model.GetUserByID(ctx, id)
		if err != nil {
			log.Error("slithub two-factor ancestor %d: %v", id, err)
			continue
		}
		names = append(names, u.Name)
	}
	ctx.Data["SlithubTwofactorInherited"] = strings.Join(names, ", ")
	ctx.Data["SlithubTwofactorNoncompliance"] = slithub_signin.OrgTwoFactorNoncompliance(org.ID)
}

// SaveOrgTwoFactor stores the form's two-factor switches when they change; on error it flashes, redirects to the
// settings page and returns true (BR-IAM-01-025 #1).
func SaveOrgTwoFactor(ctx *context.Context) bool {
	org := ctx.Org.Organization
	required, secureOnly := ctx.FormBool("slithub_twofactor_required"), ctx.FormBool("slithub_twofactor_secure_only")
	if r, so := orgOwnTwoFactor(org.ID); r != (required || secureOnly) || so != secureOnly {
		if err := slithub_signin.SetOrgTwoFactor(ctx, ctx.Doer, org.AsUser(), required, secureOnly); err != nil {
			return twoFactorSaveFailed(ctx, err)
		}
	}
	// removal instead of blocking (contract S40 4.1, BR-GOV-02-004); the sweep runs after both values are stored
	mode := ctx.FormString("slithub_twofactor_noncompliance")
	if mode == "" || mode == slithub_signin.OrgTwoFactorNoncompliance(org.ID) {
		if mode == registry.NoncomplianceRemove {
			slithub_signin.QueueOrgRemoval(org.ID)
		}
		return false
	}
	if err := slithub_signin.SetOrgTwoFactorNoncompliance(ctx, ctx.Doer, org.AsUser(), mode); err != nil {
		return twoFactorSaveFailed(ctx, err)
	}
	return false
}

func twoFactorSaveFailed(ctx *context.Context, err error) bool {
	log.Error("slithub two-factor settings of org %d: %v", ctx.Org.Organization.ID, err)
	ctx.Flash.Error(ctx.Tr("slithub.org.twofactor_err"))
	ctx.Redirect(ctx.Org.OrgLink + "/settings")
	return true
}

const tplOrgTwoFactorConfirm templates.TplName = "slithub/org/twofactor_confirm"

// repostField is one posted form pair the confirmation page repeats as a hidden input.
type repostField struct{ Name, Value string }

// ConfirmOrgTwoFactorRemoval asks the owner before a settings save in remove mode removes members (contract X16c
// 4.9, BR-GOV-02-004): when the form's requirement and mode would remove at least one member it renders the
// confirmation with the count and returns true; nothing is stored or queued on that path. A post that carries
// slithub_twofactor_confirm=1 is not asked again.
func ConfirmOrgTwoFactorRemoval(ctx *context.Context) bool {
	if ctx.FormString("slithub_twofactor_confirm") == "1" {
		return false
	}
	org := ctx.Org.Organization
	mode := ctx.FormString("slithub_twofactor_noncompliance")
	if mode == "" {
		mode = slithub_signin.OrgTwoFactorNoncompliance(org.ID)
	}
	if mode != registry.NoncomplianceRemove {
		return false
	}
	required := ctx.FormBool("slithub_twofactor_required") || ctx.FormBool("slithub_twofactor_secure_only")
	if !required {
		_, _, ids := slithub_signin_model.OrgTwoFactorPolicy(org.ID)
		required = slices.ContainsFunc(ids, func(id int64) bool { return id != org.ID })
	}
	if !required {
		return false
	}
	members, err := slithub_signin.RemovalCandidates(ctx, org)
	if err != nil {
		return twoFactorSaveFailed(ctx, err)
	}
	if len(members) == 0 {
		return false
	}
	var repost []repostField
	for name, values := range ctx.Req.PostForm {
		if name == "_csrf" || name == "slithub_twofactor_confirm" {
			continue
		}
		for _, v := range values {
			repost = append(repost, repostField{Name: name, Value: v})
		}
	}
	slices.SortStableFunc(repost, func(a, b repostField) int { return strings.Compare(a.Name, b.Name) })
	ctx.Data["SlithubRemovalCount"] = len(members)
	ctx.Data["SlithubRepost"] = repost
	ctx.HTML(http.StatusOK, tplOrgTwoFactorConfirm)
	return true
}
