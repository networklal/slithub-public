// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package ssoadmin changes SSO enforcement (contract S33 section 4, BR-IAM-03-007, -008): enable and disable with the
// removal of members without an IdP identity, the rejoin within the retention window, and credential authorizations.
package ssoadmin

import (
	"context"
	"slices"
	"strconv"
	"time"

	asymkey_model "gitea.dev/models/asymkey"
	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/slithub/grouprole"
	slithub_scim_model "gitea.dev/models/slithub/scim"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/slithub/tokenscope"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/session"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
	"gitea.dev/services/slithub/ssoenforce"

	"xorm.io/builder"
)

var (
	ActionSSOEnforceSet    = audit_model.Define("sso_enforce_set", "Changed SSO enforcement of {scope}.")
	ActionSSOAuthorize     = audit_model.Define("sso_authorize", "Authorized a credential for SSO access to {scope}.")
	ActionSSODeauthorize   = audit_model.Define("sso_deauthorize", "Revoked the SSO authorization of a credential for {scope}.")
	ActionSSOMemberRemove  = audit_model.Define("sso_member_remove", "Removed a member without an IdP identity from {scope} (SSO enforcement).")
	ActionSSOMemberRestore = audit_model.Define("sso_member_restore", "Restored the teams of a member who rejoined {scope} within the SSO retention window.")
)

const day = int64(24 * time.Hour / time.Second) // unit constant (A-50)

var instance = registry.Scope{Kind: registry.ScopeInstance}

func scopeOf(ctx context.Context, ownerID int64) audit_model.EntityRef {
	if ownerID == 0 {
		return audit.ScopeSystem()
	}
	return audit.ScopeFromUserID(ctx, ownerID)
}

func refuseAuditor(ctx context.Context, doer *user_model.User, what string) error {
	class, err := slithub_userclass_model.GetClass(ctx, doer.ID)
	if err != nil {
		return err
	}
	if class == slithub_userclass_model.ClassAuditor {
		return util.NewPermissionDeniedErrorf("sso: rule auditor_class: an auditor cannot %s", what)
	}
	return nil
}

// canManage checks that doer may change enforcement of ownerID: a site administrator for the instance, an owner of
// the organisation or group otherwise; 404 when the doer cannot see the organisation.
func canManage(ctx context.Context, doer *user_model.User, ownerID int64) error {
	if doer == nil {
		return util.NewNotExistErrorf("sso: rule sso_owner: not found")
	}
	if err := refuseAuditor(ctx, doer, "change SSO enforcement"); err != nil {
		return err
	}
	if ownerID == 0 {
		if !doer.IsAdmin {
			return util.NewPermissionDeniedErrorf("sso: rule sso_owner: only a site administrator changes instance SSO enforcement")
		}
		return nil
	}
	owner, err := grouprole.IsOwner(ctx, doer, ownerID)
	if err != nil || owner {
		return err
	}
	org, err := user_model.GetUserByID(ctx, ownerID)
	if err != nil || !organization.HasOrgOrUserVisible(ctx, org, doer) {
		return util.NewNotExistErrorf("sso: rule sso_owner: organisation %d not found", ownerID)
	}
	return util.NewPermissionDeniedErrorf("sso: rule sso_owner: only an owner changes SSO enforcement of %s", org.Name)
}

// unitOrgs is ownerID and its descendant subgroups.
func unitOrgs(ownerID int64) []int64 {
	ids := []int64{ownerID}
	for i := 0; i < len(ids); i++ {
		for _, c := range grouptree.Children(ids[i]) {
			ids = append(ids, c.OrgID)
		}
	}
	return ids
}

// hasIdentity reports whether u is linked to one of srcs or is SCIM-provisioned.
func hasIdentity(ctx context.Context, u *user_model.User, srcs []int64) (bool, error) {
	if scim, err := slithub_scim_model.IsSCIMUserErr(ctx, u.ID); err != nil || scim {
		return scim, err // a lookup error aborts the enforcement (fail closed, contract X13 4.5)
	}
	if len(srcs) == 0 {
		return false, nil
	}
	return db.GetEngine(ctx).Table("external_login_user").
		Where(builder.Eq{"user_id": u.ID}.And(builder.In("login_source_id", srcs))).Exist()
}

// leaves reports whether enforcement takes u out of orgID: no IdP identity, not an owner or administrator there, not
// a token bot (a lookup error aborts).
func leaves(ctx context.Context, u *user_model.User, orgID int64, srcs []int64) (bool, error) {
	if bot, err := ssoenforce.TokenBot(ctx, u); err != nil || bot {
		return false, err
	}
	if owner, err := grouprole.IsOwner(ctx, u, orgID); err != nil || owner { // true for an administrator
		return false, err
	}
	has, err := hasIdentity(ctx, u, srcs)
	return err == nil && !has, err
}

// removable lists the members of orgID that enforcement removes (leaves).
func removable(ctx context.Context, orgID int64, srcs []int64) ([]*user_model.User, error) {
	var uids []int64
	if err := db.GetEngine(ctx).Table("org_user").Where("org_id = ?", orgID).Cols("uid").Find(&uids); err != nil {
		return nil, err
	}
	users, err := user_model.GetUsersByIDs(ctx, uids)
	if err != nil {
		return nil, err
	}
	var out []*user_model.User
	for _, u := range users {
		if goes, err := leaves(ctx, u, orgID, srcs); err != nil {
			return nil, err
		} else if goes {
			out = append(out, u)
		}
	}
	return out, nil
}

// groupBots lists the group token bots of orgID whose creator is a member of it, own or inherited, that leaves
// judged against orgID: the creator holds the token value, so the bot goes too (BR-IAM-03-007).
func groupBots(ctx context.Context, orgID int64, srcs []int64) ([]*user_model.User, error) {
	rows, _, err := tokenscope.ListResourceTokens(ctx, tokenscope.KindGroup, orgID, db.ListOptions{})
	if err != nil {
		return nil, err
	}
	var out []*user_model.User
	for _, row := range rows {
		creator, err := user_model.GetUserByID(ctx, row.CreatedBy)
		if user_model.IsErrUserNotExist(err) {
			continue
		} else if err != nil {
			return nil, err
		}
		// not organization.IsOrganizationMember: it reads direct rows only
		if member, err := grouprole.IsMember(ctx, creator, orgID); err != nil {
			return nil, err
		} else if !member {
			continue
		}
		if goes, err := leaves(ctx, creator, orgID, srcs); err != nil {
			return nil, err
		} else if !goes {
			continue
		}
		member, err := organization.IsOrganizationMember(ctx, orgID, row.UserID)
		if err != nil {
			return nil, err
		}
		if !member {
			continue
		}
		bot, err := user_model.GetUserByID(ctx, row.UserID)
		if err != nil {
			return nil, err
		}
		out = append(out, bot)
	}
	return out, nil
}

// SetEnforcement turns enforcement of ownerID (0 the instance) on or off; on enable for an organisation or group it
// first removes members without an IdP identity through remove, one transaction each (section 4, 007).
func SetEnforcement(ctx context.Context, doer *user_model.User, ownerID int64, on bool,
	remove func(context.Context, *organization.Organization, *user_model.User) error,
) (removed int, err error) {
	if err := canManage(ctx, doer, ownerID); err != nil {
		return 0, err
	}
	prev, err := slithub_ssoenforce_model.GetEnforcement(ctx, ownerID)
	if err != nil {
		return 0, err
	}
	if on && ownerID != 0 {
		srcs, err := ssoenforce.ServingSources(ctx, ownerID)
		if err != nil {
			return 0, err
		}
		unit := unitOrgs(ownerID)
		// the bots go first: after a failure the next run still finds their creators as members
		for _, list := range []func(orgID int64) ([]*user_model.User, error){
			func(orgID int64) ([]*user_model.User, error) { return groupBots(ctx, orgID, srcs) },
			func(orgID int64) ([]*user_model.User, error) { return removable(ctx, orgID, srcs) },
		} {
			for _, orgID := range unit {
				org, err := organization.GetOrgByID(ctx, orgID)
				if err != nil {
					return removed, err
				}
				members, err := list(orgID)
				if err != nil {
					return removed, err
				}
				for _, m := range members {
					if err := removeMember(ctx, doer, org, m, remove); err != nil {
						return removed, err
					}
					removed++
				}
			}
		}
	}
	err = db.WithTx(ctx, func(ctx context.Context) error {
		if on {
			if err := slithub_ssoenforce_model.InsertEnforcement(ctx, ownerID, doer.ID); err != nil {
				return err
			}
		} else if err := slithub_ssoenforce_model.DeleteEnforcement(ctx, ownerID); err != nil {
			return err
		}
		after := map[string]any{"enforced": on, "removed": removed}
		if !on {
			after["authorizations"] = "deleted" // DeleteEnforcement dropped them (contract X13 4.10)
		}
		return slithub_audit.RecordTx(ctx, doer, ActionSSOEnforceSet, scopeOf(ctx, ownerID),
			map[string]any{"enforced": prev != nil}, after)
	})
	slithub_ssoenforce_model.ResetCache() // a rolled-back write must not leave a stale count
	return removed, err
}

func removeMember(ctx context.Context, doer *user_model.User, org *organization.Organization, m *user_model.User,
	remove func(context.Context, *organization.Organization, *user_model.User) error,
) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		teams, err := organization.GetUserOrgTeams(ctx, org.ID, m.ID)
		if err != nil {
			return err
		}
		ids := make([]int64, 0, len(teams))
		for _, t := range teams {
			ids = append(ids, t.ID)
		}
		if err := slithub_ssoenforce_model.InsertRemoval(ctx, org.ID, m.ID, ids, doer.ID); err != nil {
			return err
		}
		if err := remove(ctx, org, m); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionSSOMemberRemove, audit.ScopeFromUserID(ctx, org.ID), nil,
			map[string]any{"user_id": m.ID, "team_ids": ids})
	})
}

// Enforced reports whether ownerID has an enforcement row.
func Enforced(ctx context.Context, ownerID int64) (*slithub_ssoenforce_model.Enforcement, error) {
	return slithub_ssoenforce_model.GetEnforcement(ctx, ownerID)
}

// Rejoin gives a removed member who joins teamID of orgID within sso_enforce.retention_days every recorded team of
// that organisation back (007 #2). Everything runs in one transaction; the nested add finds no row.
func Rejoin(ctx context.Context, orgID, teamID int64, u *user_model.User, add func(context.Context, *organization.Team, *user_model.User) error) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		r, err := slithub_ssoenforce_model.TakeRemoval(ctx, orgID, u.ID)
		if err != nil || r == nil {
			return err
		}
		if int64(timeutil.TimeStampNow())-r.RemovedUnix > registry.Int(registry.KeySSOEnforceRetentionDays, instance)*day {
			return nil
		}
		var restored []int64
		for _, id := range r.Teams() {
			if id == teamID {
				continue
			}
			t, err := organization.GetTeamByID(ctx, id)
			if organization.IsErrTeamNotExist(err) || (err == nil && t.OrgID != orgID) {
				continue
			}
			if err != nil {
				return err
			}
			if err := add(ctx, t, u); err != nil {
				return err
			}
			restored = append(restored, id)
		}
		return slithub_audit.RecordTx(ctx, u, ActionSSOMemberRestore, audit.ScopeFromUserID(ctx, orgID), nil,
			map[string]any{"team_ids": r.Teams(), "restored": restored})
	})
}

// checkKind refuses a credential kind other than token and ssh_key (contract X13 4.3).
func checkKind(kind string) error {
	if kind != slithub_ssoenforce_model.KindToken && kind != slithub_ssoenforce_model.KindSSHKey {
		return util.NewInvalidArgumentErrorf("sso: rule sso_kind: kind must be token or ssh_key")
	}
	return nil
}

// ownCredential checks that the credential belongs to doer; another user's credential answers 404.
func ownCredential(ctx context.Context, doer *user_model.User, kind string, id int64) error {
	switch kind {
	case slithub_ssoenforce_model.KindToken:
		if _, err := auth_model.GetAccessTokenByID(ctx, id, doer.ID); err != nil {
			return util.NewNotExistErrorf("sso: rule sso_authorize: token %d not found", id)
		}
	case slithub_ssoenforce_model.KindSSHKey:
		k, err := asymkey_model.GetPublicKeyByID(ctx, id)
		if err != nil || k.OwnerID != doer.ID || k.Type == asymkey_model.KeyTypeDeploy {
			return util.NewNotExistErrorf("sso: rule sso_authorize: SSH key %d not found", id)
		}
	default:
		return checkKind(kind)
	}
	return nil
}

// mayAuthorize applies the section 2 rules: auditor 403, own credential, member of the unit, and an SSO session for
// the unit unless the doer owns it.
func mayAuthorize(ctx context.Context, doer *user_model.User, ownerID int64, kind string, id int64) error {
	if doer == nil {
		return util.NewNotExistErrorf("sso: rule sso_authorize: not found")
	}
	if err := refuseAuditor(ctx, doer, "authorize credentials"); err != nil {
		return err
	}
	if err := ownCredential(ctx, doer, kind, id); err != nil {
		return err
	}
	member, err := ssoenforce.Binds(ctx, doer, ownerID)
	if err != nil {
		return err
	}
	if !member {
		return util.NewNotExistErrorf("sso: rule sso_authorize: organisation %d not found", ownerID)
	}
	owner := doer.IsAdmin
	if !owner && ownerID != 0 {
		if owner, err = grouprole.IsOwner(ctx, doer, ownerID); err != nil {
			return err
		}
	}
	if owner {
		return nil
	}
	srcs, err := ssoenforce.ServingSources(ctx, ownerID)
	if err != nil {
		return err
	}
	active, err := slithub_ssoenforce_model.ActiveSession(ctx, doer.ID, srcs, 0)
	if err != nil {
		return err
	}
	if !active {
		return util.NewPermissionDeniedErrorf("sso: rule sso_authorize: sign in through the identity provider of %s first", ssoenforce.UnitName(ctx, ownerID))
	}
	return nil
}

// Authorize lets doer's own credential through SSO enforcement of ownerID; a duplicate answers created false.
func Authorize(ctx context.Context, doer *user_model.User, ownerID int64, kind string, credentialID int64) (created bool, err error) {
	if err := mayAuthorize(ctx, doer, ownerID, kind, credentialID); err != nil {
		return false, err
	}
	err = db.WithTx(ctx, func(ctx context.Context) error {
		created, err = slithub_ssoenforce_model.InsertAuthorization(ctx, &slithub_ssoenforce_model.Authorization{
			OwnerID: ownerID, UserID: doer.ID, Kind: kind, CredentialID: credentialID, CreatedBy: doer.ID,
		})
		if err != nil || !created {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionSSOAuthorize, scopeOf(ctx, ownerID), nil,
			map[string]any{"kind": kind, "credential_id": credentialID, "user_id": doer.ID})
	})
	return created, err
}

// Revoke removes the authorization of doer's own credential for ownerID; none answers 404.
func Revoke(ctx context.Context, doer *user_model.User, ownerID int64, kind string, credentialID int64) error {
	if doer == nil {
		return util.NewNotExistErrorf("sso: rule sso_authorize: not found")
	}
	if err := refuseAuditor(ctx, doer, "authorize credentials"); err != nil {
		return err
	}
	if err := checkKind(kind); err != nil {
		return err
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		n, err := slithub_ssoenforce_model.DeleteAuthorization(ctx, ownerID, kind, credentialID, doer.ID)
		if err != nil {
			return err
		}
		if n == 0 {
			return util.NewNotExistErrorf("sso: rule sso_authorize: authorization not found")
		}
		return slithub_audit.RecordTx(ctx, doer, ActionSSODeauthorize, scopeOf(ctx, ownerID),
			map[string]any{"kind": kind, "credential_id": credentialID, "user_id": doer.ID}, nil)
	})
}

// Unlinked ends what an identity of sourceID gave u after the link is removed (contract X13 4.10): the SSO session
// row of that source and u's authorizations for every enforcing unit the source serves, in one transaction.
func Unlinked(ctx context.Context, u *user_model.User, sourceID int64) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		if err := slithub_ssoenforce_model.DeleteSession(ctx, u.ID, sourceID); err != nil {
			return err
		}
		rows, err := slithub_ssoenforce_model.ListEnforcements(ctx)
		if err != nil {
			return err
		}
		for _, r := range rows {
			srcs, err := ssoenforce.ServingSources(ctx, r.OwnerID)
			if err != nil {
				return err
			}
			if !slices.Contains(srcs, sourceID) {
				continue
			}
			n, err := slithub_ssoenforce_model.DeleteUserAuthorizations(ctx, u.ID, r.OwnerID)
			if err != nil {
				return err
			}
			if n > 0 {
				if err := slithub_audit.RecordTx(ctx, u, ActionSSODeauthorize, scopeOf(ctx, r.OwnerID),
					map[string]any{"user_id": u.ID, "source_id": sourceID, "count": n}, nil); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// Unlink removes doer's link to sourceID and what the identity gave (Unlinked) in one transaction; after the commit
// it clears the SSO keys of sess when they name sourceID, so the current browser session needs the IdP again
// (contract X16 4.2 (c), X15-14).
func Unlink(ctx context.Context, doer *user_model.User, sourceID int64, sess session.Store) error {
	if err := db.WithTx(ctx, func(ctx context.Context) error {
		if _, err := user_model.RemoveAccountLink(ctx, doer, sourceID); err != nil {
			return err
		}
		return Unlinked(ctx, doer, sourceID)
	}); err != nil {
		return err
	}
	if sess != nil {
		if src, _ := sess.Get(session.KeySlithubSSOSource).(int64); src == sourceID {
			_ = sess.Delete(session.KeySlithubSSOUntil)
			_ = sess.Delete(session.KeySlithubSSOSource)
			_ = sess.Delete(session.KeySlithubSSOUID)
		}
	}
	return nil
}

// Unit is an enforcing unit the doer belongs to, for the authorization forms.
type Unit struct {
	OwnerID int64
	Name    string
}

// DoerUnits lists the enforcing units that bind doer.
func DoerUnits(ctx context.Context, doer *user_model.User) ([]Unit, error) {
	if doer == nil || !slithub_ssoenforce_model.AnyEnforced(ctx) {
		return nil, nil
	}
	rows, err := slithub_ssoenforce_model.ListEnforcements(ctx)
	if err != nil {
		return nil, err
	}
	var out []Unit
	for _, r := range rows {
		ok, err := ssoenforce.Binds(ctx, doer, r.OwnerID)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, Unit{OwnerID: r.OwnerID, Name: ssoenforce.UnitName(ctx, r.OwnerID)})
		}
	}
	return out, nil
}

// AuthorizedSet is the set of "<owner>/<kind>/<id>" authorizations of doer, for the forms.
func AuthorizedSet(ctx context.Context, doer *user_model.User) (map[string]bool, error) {
	rows, err := slithub_ssoenforce_model.ListAuthorizations(ctx, doer.ID)
	if err != nil {
		return nil, err
	}
	set := make(map[string]bool, len(rows))
	for _, r := range rows {
		set[AuthKey(r.OwnerID, r.Kind, r.CredentialID)] = true
	}
	return set, nil
}

// AuthKey is the key of one authorization in AuthorizedSet.
func AuthKey(ownerID int64, kind string, id int64) string {
	return strconv.FormatInt(ownerID, 10) + "/" + kind + "/" + strconv.FormatInt(id, 10)
}
