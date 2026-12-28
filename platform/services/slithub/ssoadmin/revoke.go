// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ssoadmin

import (
	"context"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/slithub/grouprole"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_mail "gitea.dev/services/slithub/mail"
	"gitea.dev/services/slithub/ssoenforce"
)

// ActionSSOAuthorizationRevoke is the audit action of an administrator or owner revocation (BR-IAM-06-029).
var ActionSSOAuthorizationRevoke = audit_model.Define("sso_authorization_revoke", "Revoked SSO authorizations of credentials for {scope}.")

const tplSSORevoked templates.TplName = "mail/slithub/sso_revoked"

// Revocation kinds of RevokeOptions.Kind.
const KindAll = "all"

// RevokeOptions names the unit (0 the instance), the target (one user by name, or AllUsers) and the kind.
type RevokeOptions struct {
	OwnerID  int64
	User     string
	AllUsers bool
	Kind     string
}

// RevokeResult counts the newly revoked credentials and their owners.
type RevokeResult struct {
	Tokens, SSHKeys, Users int64
}

// mayRevoke applies contract S41 4.1 steps 1 to 3.
func mayRevoke(ctx context.Context, doer *user_model.User, opts RevokeOptions) error {
	if doer == nil {
		return util.NewNotExistErrorf("sso: rule sso_revoke: not found")
	}
	if err := refuseAuditor(ctx, doer, "revoke SSO authorizations"); err != nil {
		return err
	}
	if opts.Kind != KindAll && opts.Kind != slithub_ssoenforce_model.KindToken && opts.Kind != slithub_ssoenforce_model.KindSSHKey {
		return util.NewInvalidArgumentErrorf("sso: rule sso_kind: kind must be all, token or ssh_key")
	}
	if (opts.User == "") == !opts.AllUsers {
		return util.NewInvalidArgumentErrorf("sso: rule sso_revoke_target: name one user or set all_users")
	}
	if opts.OwnerID == 0 {
		if !doer.IsAdmin {
			return util.NewPermissionDeniedErrorf("sso: rule sso_revoke: only a site administrator can revoke at instance scope")
		}
		return nil
	}
	if doer.IsAdmin {
		return nil
	}
	owner, err := grouprole.IsOwner(ctx, doer, opts.OwnerID)
	if err != nil || owner {
		return err
	}
	return util.NewPermissionDeniedErrorf("sso: rule sso_revoke: only an owner of %s or a site administrator can revoke", ssoenforce.UnitName(ctx, opts.OwnerID))
}

// revokeTarget resolves the target (4.1 step 4): the named user, or nil (instance) or the member IDs (organisation).
func revokeTarget(ctx context.Context, opts RevokeOptions) (*user_model.User, []int64, error) {
	notFound := util.NewNotExistErrorf("sso: rule sso_revoke: user not found")
	if opts.AllUsers {
		if opts.OwnerID == 0 {
			return nil, nil, nil
		}
		// inherited members included, as ssoenforce.Binds counts them; never nil, so an empty group is not "every user"
		ids, err := grouprole.MemberIDs(ctx, opts.OwnerID)
		return nil, ids, err
	}
	u, err := user_model.GetUserByName(ctx, opts.User)
	if user_model.IsErrUserNotExist(err) {
		return nil, nil, notFound
	} else if err != nil {
		return nil, nil, err
	}
	if !u.IsIndividual() {
		return nil, nil, notFound
	}
	if opts.OwnerID != 0 {
		member, err := grouprole.IsMember(ctx, u, opts.OwnerID)
		if err != nil {
			return nil, nil, err
		}
		if !member {
			return nil, nil, notFound
		}
	}
	return u, []int64{u.ID}, nil
}

// RevokeAuthorizations revokes the SSO authorizations of the tokens, SSH keys or both of one user or of all users
// for the unit opts.OwnerID (0 the instance; contract S41 4.1, BR-IAM-06-029). The credentials stay and can never be
// authorized there again; one audit event records scope and counts; each affected user gets a mail after the commit.
func RevokeAuthorizations(ctx context.Context, doer *user_model.User, opts RevokeOptions) (RevokeResult, error) {
	var res RevokeResult
	if err := mayRevoke(ctx, doer, opts); err != nil {
		return res, err
	}
	target, userIDs, err := revokeTarget(ctx, opts)
	if err != nil {
		return res, err
	}
	kinds := []string{slithub_ssoenforce_model.KindToken, slithub_ssoenforce_model.KindSSHKey}
	if opts.Kind != KindAll {
		kinds = []string{opts.Kind}
	}
	type counts struct{ tokens, keys int64 }
	per := map[int64]*counts{}
	var order []int64
	err = db.WithTx(ctx, func(ctx context.Context) error {
		for _, kind := range kinds {
			tokens, keys, users, err := slithub_ssoenforce_model.RevokeCredentials(ctx, opts.OwnerID, doer.ID, kind, userIDs)
			if err != nil {
				return err
			}
			res.Tokens += tokens
			res.SSHKeys += keys
			for uid, n := range users {
				if per[uid] == nil {
					per[uid] = &counts{}
					order = append(order, uid)
				}
				if kind == slithub_ssoenforce_model.KindToken {
					per[uid].tokens += n
				} else {
					per[uid].keys += n
				}
			}
		}
		res.Users = int64(len(order))
		scope, name := scopeOf(ctx, opts.OwnerID), ""
		if target != nil {
			scope, name = audit.ScopeFromUserID(ctx, target.ID), target.Name
		}
		return slithub_audit.RecordTx(ctx, doer, ActionSSOAuthorizationRevoke, scope, nil, map[string]any{
			"unit_id": opts.OwnerID, "unit": ssoenforce.UnitName(ctx, opts.OwnerID), "user": name, "kind": opts.Kind,
			"tokens": res.Tokens, "ssh_keys": res.SSHKeys, "users": res.Users,
		})
	})
	if err != nil {
		return RevokeResult{}, err
	}
	if setting.MailService == nil || len(order) == 0 {
		return res, nil
	}
	for _, uid := range order {
		mailRevoked(ctx, uid, ssoenforce.UnitName(ctx, opts.OwnerID), per[uid].tokens, per[uid].keys)
	}
	return res, nil
}

// mailRevoked tells userID that credentials were revoked for unit; failures are logged (C1 rule).
func mailRevoked(ctx context.Context, userID int64, unit string, tokens, keys int64) {
	u, err := user_model.GetUserByID(ctx, userID)
	if err != nil {
		log.Error("slithub sso revoke mail: user %d: %v", userID, err)
		return
	}
	data := map[string]any{
		"DisplayName": u.DisplayName(), "Unit": unit, "Tokens": tokens, "SSHKeys": keys,
		"Time": time.Now().UTC().Format(time.RFC3339), "SubjectArg": unit,
	}
	if err := slithub_mail.SendUser(ctx, u, tplSSORevoked, "slithub.mail.sso_revoked", data); err != nil {
		log.Error("slithub sso revoke mail of user %d: %v", userID, err)
	}
}

// ListRevocations lists one page of the revocations of the unit ownerID (0 the instance), of the named user when
// userName is set and of kind when set (contract S41 4.2): a site administrator for the instance, an owner or a
// site administrator for an organisation; an auditor is refused.
func ListRevocations(ctx context.Context, doer *user_model.User, ownerID int64, userName, kind string, opts db.ListOptions) ([]*api.SlithubSSORevocation, int64, error) {
	if err := mayRevoke(ctx, doer, RevokeOptions{OwnerID: ownerID, AllUsers: true, Kind: KindAll}); err != nil {
		return nil, 0, err
	}
	if kind != "" && kind != slithub_ssoenforce_model.KindToken && kind != slithub_ssoenforce_model.KindSSHKey {
		return nil, 0, util.NewInvalidArgumentErrorf("sso: rule sso_kind: kind must be token or ssh_key")
	}
	var userID int64
	if userName != "" {
		u, err := user_model.GetUserByName(ctx, userName)
		if user_model.IsErrUserNotExist(err) {
			return nil, 0, util.NewNotExistErrorf("sso: rule sso_revoke: user not found")
		} else if err != nil {
			return nil, 0, err
		}
		userID = u.ID
	}
	rows, total, err := slithub_ssoenforce_model.ListRevocations(ctx, ownerID, userID, kind, opts)
	if err != nil {
		return nil, 0, err
	}
	unit := "instance"
	if ownerID != 0 {
		unit = ssoenforce.UnitName(ctx, ownerID)
	}
	names := map[int64]string{}
	nameOf := func(id int64) string {
		if id == 0 {
			return ""
		}
		if n, ok := names[id]; ok {
			return n
		}
		n := ""
		if u, err := user_model.GetUserByID(ctx, id); err == nil {
			n = u.Name
		}
		names[id] = n
		return n
	}
	out := make([]*api.SlithubSSORevocation, 0, len(rows))
	for _, r := range rows {
		table := "access_token"
		if r.Kind == slithub_ssoenforce_model.KindSSHKey {
			table = "public_key"
		}
		var cred string
		if _, err := db.GetEngine(ctx).Table(table).Where("id = ?", r.CredentialID).Cols("name").Get(&cred); err != nil {
			return nil, 0, err
		}
		out = append(out, &api.SlithubSSORevocation{
			ID: r.ID, Kind: r.Kind, CredentialID: r.CredentialID, CredentialName: cred, User: nameOf(r.UserID),
			Unit: unit, RevokedBy: nameOf(r.RevokedBy), RevokedAt: time.Unix(r.RevokedUnix, 0).UTC(),
		})
	}
	return out, total, nil
}
