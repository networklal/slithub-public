// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package signin

import (
	"context"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/perm"
	"gitea.dev/models/slithub/grouprole"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"

	"xorm.io/builder"
)

// OrgTwoFactorPolicy is the organization two-factor requirement of orgID: the OR of the switches of the org and
// every ancestor group (S13 Reading l). enforcedBy lists the IDs whose own row requires it, nearest first.
func OrgTwoFactorPolicy(orgID int64) (required, secureOnly bool, enforcedBy []int64) {
	for _, g := range append([]int64{orgID}, grouptree.Ancestors(orgID)...) {
		s := registry.Scope{Kind: registry.ScopeOrg, ID: g, OrgID: g}
		r := registry.Bool(registry.KeyAuthOrgTwofactorRequired, s)
		so := registry.Bool(registry.KeyAuthOrgTwofactorSecureOnly, s)
		if r || so {
			required = true
			enforcedBy = append(enforcedBy, g)
		}
		secureOnly = secureOnly || so
	}
	return required, secureOnly, enforcedBy
}

type withoutTwoFactorBlockKey struct{}

// WithoutTwoFactorBlock makes OrgTwoFactorAccess block nobody, to ask what access a user would have once enrolled.
// Only for deciding what to delete, never for granting access.
func WithoutTwoFactorBlock(ctx context.Context) context.Context {
	return context.WithValue(ctx, withoutTwoFactorBlockKey{}, true)
}

// OrgTwoFactorAccess reports whether the organization requirement of owner blocks user, and the access mode a
// blocked user keeps: read on a public repository for an unrestricted user, else none (S13 4.8). Owners of the
// org or an ancestor group and site administrators are exempt (Reading k). Nothing is cached (4.9).
func OrgTwoFactorAccess(ctx context.Context, owner, user *user_model.User, private bool) (mode perm.AccessMode, blocked bool, err error) {
	if owner == nil || !owner.IsOrganization() || user == nil || user.IsAdmin || ctx.Value(withoutTwoFactorBlockKey{}) != nil {
		return perm.AccessModeNone, false, nil
	}
	if required, _, _ := OrgTwoFactorPolicy(owner.ID); !required {
		return perm.AccessModeNone, false, nil
	}
	if ok, err := grouprole.IsOwner(ctx, user, owner.ID); err != nil || ok {
		return perm.AccessModeNone, false, err
	}
	if ok, err := auth_model.HasTwoFactorOrWebAuthn(ctx, user.ID); err != nil || ok {
		return perm.AccessModeNone, false, err
	}
	if !private && !user.IsRestricted {
		return perm.AccessModeRead, true, nil
	}
	return perm.AccessModeNone, true, nil
}

// AuditorRepoFloor applies the auditor floor of S27 D2 unless the two-factor requirement of the repository owner
// blocks doer (A-131 D-75, S27 D12 reversed): a blocked auditor keeps what the resolver gave. It calls
// OrgTwoFactorAccess itself, so it holds on every return path of the resolver. A lookup error applies no floor.
func AuditorRepoFloor(ctx context.Context, doer, owner *user_model.User, private bool, mode perm.AccessMode, unitsMode map[unit.Type]perm.AccessMode) perm.AccessMode {
	if !slithub_userclass_model.AuditorMayRead(ctx, doer) {
		return mode
	}
	_, blocked, err := OrgTwoFactorAccess(ctx, owner, doer, private)
	if err != nil {
		log.Error("signin: organisation two-factor check of user %d failed: %v", doer.ID, err)
		return mode
	}
	if blocked {
		return mode
	}
	return slithub_userclass_model.AuditorFloor(ctx, doer, mode, unitsMode)
}

// OrgTwoFactorRepoCond is the repository condition of the organization requirement for list and search queries
// (S13 Reading j, security review r1): it keeps out the repositories OrgTwoFactorAccess gives user no access to,
// so team-picked views (issue and pull search, dashboards) show nothing of them. Empty when nothing blocks user.
func OrgTwoFactorRepoCond(user *user_model.User) builder.Cond {
	if user == nil || user.ID <= 0 || user.IsAdmin {
		return builder.NewCond()
	}
	var orgs []int64
	var walk func(id int64)
	walk = func(id int64) {
		orgs = append(orgs, id)
		for _, c := range grouptree.Children(id) {
			walk(c.OrgID)
		}
	}
	seen := map[int64]bool{}
	for _, key := range []string{registry.KeyAuthOrgTwofactorRequired, registry.KeyAuthOrgTwofactorSecureOnly} {
		for _, id := range registry.TrueScopeIDs(key, registry.ScopeOrg) {
			if !seen[id] {
				seen[id] = true
				walk(id)
			}
		}
	}
	if len(orgs) == 0 {
		return builder.NewCond()
	}
	blockedOrg := builder.NewCond()
	for _, id := range orgs { // shortcut: one term per required group; a group subquery if thousands set the switch
		blockedOrg = blockedOrg.Or(builder.Eq{"`repository`.owner_id": id}.And(builder.NotExists(grouprole.OwnerTeamQuery(user, id))))
	}
	blocked := blockedOrg.
		And(builder.NotExists(builder.Select("id").From("two_factor").Where(builder.Eq{"uid": user.ID}))).
		And(builder.NotExists(builder.Select("id").From("webauthn_credential").Where(builder.Eq{"user_id": user.ID})))
	if !user.IsRestricted {
		blocked = blocked.And(builder.Eq{"`repository`.is_private": true}) // a public repository stays readable (4.8)
	}
	return builder.Not{blocked}
}
