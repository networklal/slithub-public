// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package delegation lets an organisation owner grant an org-level service account the right to act for members
// who consented, and resolves such a request (contract S40 4.2, BR-GOV-02-008, A-138).
package delegation

import (
	"context"
	"slices"
	"strings"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	slithub_delegation_model "gitea.dev/models/slithub/delegation"
	"gitea.dev/models/slithub/grouprole"
	slithub_role_model "gitea.dev/models/slithub/role"
	"gitea.dev/models/slithub/serviceaccount"
	"gitea.dev/models/slithub/tokenscope"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/auditmeta"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_token "gitea.dev/services/slithub/token"
)

var (
	ActionDelegationGrant    = audit_model.Define("delegation_grant", "Allowed {service_account} to act for consenting members of {scope}.")
	ActionDelegationRevoke   = audit_model.Define("delegation_revoke", "Revoked the right of {service_account} to act for members of {scope}.")
	ActionDelegationConsent  = audit_model.Define("delegation_consent", "Allowed the service accounts of {org} to act for {scope}.")
	ActionDelegationWithdraw = audit_model.Define("delegation_withdraw", "Withdrew the consent for the service accounts of {org} to act for {scope}.")
)

// Refusal texts (contract S40 4.2).
const (
	msgNoChain = "delegation: rule no_chain: a delegated request cannot change delegation"
	msgAuditor = "delegation: rule auditor: auditors cannot grant delegation"
	msgMember  = "delegation: rule member: only a member of the organization can consent"
	MsgToken   = "delegation: rule token: delegation needs an access token of the service account"
	MsgTarget  = "delegation: rule target: a service account cannot act for this account"
	MsgConsent = "delegation: rule consent: the user has not allowed this organization's service accounts to act for them"
)

func delegated(ctx context.Context) bool {
	_, ok := auditmeta.DelegateOf(ctx)
	return ok
}

func isServiceAccount(ctx context.Context, u *user_model.User) (bool, error) {
	row, err := serviceaccount.Get(ctx, u.ID)
	return row != nil, err
}

// GetGrant returns the service account saName of org and its grant (nil when none); owners only.
func GetGrant(ctx context.Context, doer, org *user_model.User, saName string) (*user_model.User, *slithub_delegation_model.Grant, error) {
	if ok, err := grouprole.IsOwner(ctx, doer, org.ID); err != nil {
		return nil, nil, err
	} else if !ok {
		return nil, nil, util.ErrPermissionDenied
	}
	sa, _, err := slithub_token.GetServiceAccount(ctx, saName, org.ID)
	if err != nil {
		return nil, nil, err
	}
	g, err := slithub_delegation_model.GetGrant(ctx, sa.ID)
	return sa, g, err
}

// SetGrant grants (enabled) or revokes the right of the org-level service account saName of org to act for
// consenting members; owners only, audited in the same transaction (R8).
func SetGrant(ctx context.Context, doer, org *user_model.User, saName string, enabled bool) error {
	if delegated(ctx) {
		return util.NewPermissionDeniedErrorf(msgNoChain)
	}
	if slithub_role_model.IsAuditor(ctx, doer) {
		return util.NewPermissionDeniedErrorf(msgAuditor)
	}
	sa, g, err := GetGrant(ctx, doer, org, saName)
	if err != nil {
		return err
	}
	if (g != nil) == enabled {
		return nil
	}
	scope := audit.ScopeFromUser(org)
	return db.WithTx(ctx, func(ctx context.Context) error {
		if !enabled {
			if err := slithub_delegation_model.DeleteGrant(ctx, sa.ID); err != nil {
				return err
			}
			return slithub_audit.RecordTxWith(ctx, doer, ActionDelegationRevoke, scope, map[string]any{"service_account": sa.Name}, nil, map[string]any{"service_account": sa.Name})
		}
		if err := slithub_delegation_model.SetGrant(ctx, &slithub_delegation_model.Grant{ServiceAccountID: sa.ID, OrgID: org.ID, GrantedBy: doer.ID, CreatedUnix: timeutil.TimeStampNow()}); err != nil {
			return err
		}
		return slithub_audit.RecordTxWith(ctx, doer, ActionDelegationGrant, scope, nil, map[string]any{"service_account": sa.Name}, map[string]any{"service_account": sa.Name})
	})
}

// SetConsent gives or withdraws the consent of doer for the service accounts of organisation orgName.
func SetConsent(ctx context.Context, doer *user_model.User, orgName string, give bool) error {
	if delegated(ctx) {
		return util.NewPermissionDeniedErrorf(msgNoChain)
	}
	org, err := user_model.GetUserByName(ctx, orgName)
	if err != nil || !org.IsOrganization() || !organization.HasOrgOrUserVisible(ctx, org, doer) {
		if err != nil && !user_model.IsErrUserNotExist(err) {
			return err
		}
		return util.ErrNotExist
	}
	if sa, err := isServiceAccount(ctx, doer); err != nil {
		return err
	} else if sa || slithub_role_model.IsAuditor(ctx, doer) {
		return util.ErrPermissionDenied
	}
	if give {
		if member, err := organization.IsOrganizationMember(ctx, org.ID, doer.ID); err != nil {
			return err
		} else if !member {
			return util.NewInvalidArgumentErrorf(msgMember)
		}
	}
	has, err := slithub_delegation_model.HasConsent(ctx, doer.ID, org.ID)
	if err != nil || has == give {
		return err
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		if !give {
			if err := slithub_delegation_model.DeleteConsent(ctx, doer.ID, org.ID); err != nil {
				return err
			}
			return slithub_audit.RecordTxWith(ctx, doer, ActionDelegationWithdraw, audit.ScopeFromUser(doer), map[string]any{"org": org.Name}, nil, map[string]any{"org": org.Name})
		}
		if err := slithub_delegation_model.SetConsent(ctx, doer.ID, org.ID); err != nil {
			return err
		}
		return slithub_audit.RecordTxWith(ctx, doer, ActionDelegationConsent, audit.ScopeFromUser(doer), nil, map[string]any{"org": org.Name}, map[string]any{"org": org.Name})
	})
}

// ListConsents returns a page of doer's consents ordered by organisation name and the total count.
func ListConsents(ctx context.Context, doer *user_model.User, opts db.ListOptions) ([]*structs.SlithubDelegationConsent, int64, error) {
	cs, total, err := slithub_delegation_model.ListConsents(ctx, doer.ID, opts)
	if err != nil {
		return nil, 0, err
	}
	out := make([]*structs.SlithubDelegationConsent, 0, len(cs))
	for _, c := range cs {
		org, err := user_model.GetUserByID(ctx, c.OrgID)
		if err != nil {
			continue
		}
		out = append(out, &structs.SlithubDelegationConsent{Org: org.Name, Created: c.CreatedUnix.AsTime().UTC()})
	}
	return out, total, nil
}

// Resolve checks a Sudo request of the service account sa for target. ok false: sa has no grant (the upstream rule
// applies). Otherwise the member, or an error: 404 unknown target, 403 with the rule text.
func Resolve(ctx context.Context, sa *user_model.User, credential, target string) (member *user_model.User, grant *slithub_delegation_model.Grant, ok bool, err error) {
	if sa == nil {
		return nil, nil, false, nil
	}
	if isSA, err := isServiceAccount(ctx, sa); err != nil || !isSA {
		return nil, nil, false, err
	}
	grant, err = slithub_delegation_model.GetGrant(ctx, sa.ID)
	if err != nil || grant == nil {
		return nil, nil, false, err
	}
	if !strings.HasPrefix(credential, "access-token:") {
		return nil, grant, true, util.NewPermissionDeniedErrorf(MsgToken)
	}
	member, err = user_model.GetUserByName(ctx, target)
	if user_model.IsErrUserNotExist(err) {
		return nil, grant, true, util.ErrNotExist
	} else if err != nil {
		return nil, grant, true, err
	}
	// an inactive or blocked account is never a target: delegation must not bypass an administrator's block
	if member.IsAdmin || member.IsOrganization() || !member.IsIndividual() || !member.IsActive || member.ProhibitLogin {
		return nil, grant, true, util.NewPermissionDeniedErrorf(MsgTarget)
	}
	if isSA, err := isServiceAccount(ctx, member); err != nil {
		return nil, grant, true, err
	} else if isSA {
		return nil, grant, true, util.NewPermissionDeniedErrorf(MsgTarget)
	}
	// an auditor is a read-only identity and a managed member whose tokens are off may not use tokens: delegation is
	// a token use by proxy, so neither is a target (X15-11, D-145)
	if slithub_role_model.IsAuditor(ctx, member) {
		return nil, grant, true, util.NewPermissionDeniedErrorf(MsgTarget)
	}
	if off, _, err := tokenscope.ManagedDisabled(ctx, member); err != nil {
		return nil, grant, true, err
	} else if off {
		return nil, grant, true, util.NewPermissionDeniedErrorf(MsgTarget)
	}
	isMember, err := organization.IsOrganizationMember(ctx, grant.OrgID, member.ID)
	if err != nil {
		return nil, grant, true, err
	}
	consent, err := slithub_delegation_model.HasConsent(ctx, member.ID, grant.OrgID)
	if err != nil {
		return nil, grant, true, err
	}
	if !isMember || !consent {
		return nil, grant, true, util.NewPermissionDeniedErrorf(MsgConsent)
	}
	return member, grant, true, nil
}

// InGrantSubtree reports whether ownerID is the granting organisation or one of its descendants (F5).
func InGrantSubtree(grantOrgID, ownerID int64) bool {
	return ownerID == grantOrgID || slices.Contains(grouptree.Ancestors(ownerID), grantOrgID)
}
