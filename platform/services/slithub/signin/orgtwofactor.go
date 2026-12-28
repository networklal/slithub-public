// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package signin

import (
	"context"

	"gitea.dev/models/organization"
	"gitea.dev/models/slithub/grouprole"
	slithub_signin_model "gitea.dev/models/slithub/signin"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	slithub_setting "gitea.dev/services/slithub/setting"
)

// SetOrgTwoFactor writes the organization two-factor switches of org; secureOnly forces required (BR-IAM-01-025
// #1, #4). Only owners of org or an ancestor group and administrators may; an org the doer cannot see is 404.
func SetOrgTwoFactor(ctx context.Context, doer, org *user_model.User, required, secureOnly bool) error {
	if !organization.HasOrgOrUserVisible(ctx, org, doer) {
		return util.ErrNotExist
	}
	ok, err := grouprole.IsOwner(ctx, doer, org.ID)
	if err != nil {
		return err
	}
	if !ok {
		return util.ErrPermissionDenied
	}
	return slithub_setting.SetMany(ctx, doer, slithub_setting.ScopeOfOrg(org), map[string]any{
		registry.KeyAuthOrgTwofactorRequired:   required || secureOnly,
		registry.KeyAuthOrgTwofactorSecureOnly: secureOnly,
	})
}

// OrgTwoFactorRequirement is the effective requirement of org and the names of the organizations that switch it
// on, nearest first (BR-IAM-01-025 Rule 4).
func OrgTwoFactorRequirement(ctx context.Context, doer, org *user_model.User) (*structs.SlithubTwoFactorRequirement, error) {
	if org == nil || !org.IsOrganization() || !organization.HasOrgOrUserVisible(ctx, org, doer) {
		return nil, util.ErrNotExist
	}
	required, secureOnly, ids := slithub_signin_model.OrgTwoFactorPolicy(org.ID)
	res := &structs.SlithubTwoFactorRequirement{Required: required, SecureOnly: secureOnly, EnforcedBy: []string{}}
	for _, id := range ids {
		u, err := user_model.GetUserByID(ctx, id)
		if err != nil {
			return nil, err
		}
		if !organization.HasOrgOrUserVisible(ctx, u, doer) { // the rule applies, its name is not shown (R6)
			continue
		}
		res.EnforcedBy = append(res.EnforcedBy, u.Name)
	}
	return res, nil
}
