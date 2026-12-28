// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package invite

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/slithub/repodeletion"
	slithub_share "gitea.dev/models/slithub/share"
	"gitea.dev/models/slithub/ssoenforce"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
)

var signUpPath = regexp.MustCompile(`^/(org|repo)/invite/([0-9A-Za-z]{1,64})$`)

// SignUpInvitation returns the invitation of the accept page routePath that may create an account while sign-up is
// closed (BR-IAM-02-001, contract W19-IAM02), nil when there is none. An error is a failed lookup.
func SignUpInvitation(ctx context.Context, routePath string) (*slithub_share.Invitation, error) {
	instance := registry.Scope{Kind: registry.ScopeInstance}
	if !setting.Service.DisableRegistration || setting.Service.AllowOnlyExternalRegistration ||
		!registry.Bool(registry.KeyAuthPasswordSigninEnabled, instance) {
		return nil, nil
	}
	m := signUpPath.FindStringSubmatch(routePath)
	if m == nil {
		return nil, nil // before any query: every sign-in page asks
	}
	if enforced, err := ssoenforce.GetEnforcement(ctx, 0); err != nil || enforced != nil {
		return nil, err
	}
	inv, ownerID, err := pendingByToken(ctx, m[1], m[2])
	if errors.Is(err, util.ErrNotExist) {
		return nil, nil // the text of a missing team invitation holds the token: it must reach no log
	}
	if err != nil || inv == nil || grouptree.IsPendingDeletion(ownerID) || inv.Signup != slithub_share.SignupOpen {
		return nil, err
	}
	now := time.Now().Unix()
	if now-inv.CreatedUnix >= registry.Int(registry.KeyInviteDeleteDays, instance)*daySecs ||
		(inv.AccessExpiresUnix > 0 && inv.AccessExpiresUnix <= now) {
		return nil, nil
	}
	if used, err := user_model.IsEmailUsed(ctx, inv.Email); err != nil || used {
		return nil, err
	}
	inviter, err := user_model.GetUserByID(ctx, inv.InviterID)
	if user_model.IsErrUserNotExist(err) {
		return nil, nil
	}
	if err != nil || !inviter.IsActive || inviter.ProhibitLogin || !inviter.IsAdmin {
		return nil, err
	}
	return inv, nil
}

// pendingByToken reads the invitation of a token with the present owner of its team or project.
func pendingByToken(ctx context.Context, kind, token string) (*slithub_share.Invitation, int64, error) {
	if kind == "org" {
		ti, err := organization.GetInviteByToken(ctx, token)
		if err != nil {
			return nil, 0, err
		}
		inv, err := slithub_share.GetByTeamInvite(ctx, ti.ID)
		if err != nil || inv == nil {
			return nil, 0, err
		}
		team, err := organization.GetTeamByID(ctx, ti.TeamID)
		if err != nil {
			return nil, 0, err
		}
		return inv, team.OrgID, nil
	}
	inv, repo, err := RepoInvitation(ctx, token)
	if err != nil {
		return nil, 0, err
	}
	if pending, err := repodeletion.IsPending(ctx, repo.ID); err != nil || pending {
		return nil, 0, err
	}
	return inv, repo.OwnerID, nil
}

// CreateInvitedUser creates u through the invitation of routePath: the check, the one-use mark, the account and its
// audit event are one transaction. The account gets the invited address.
func CreateInvitedUser(ctx context.Context, routePath string, u *user_model.User, meta *user_model.Meta, overwrites *user_model.CreateUserOverwriteOptions) error {
	invalid := func() error {
		return refuse(http.StatusForbidden, "invitation", "valid", "the invitation creates no account")
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		inv, err := SignUpInvitation(ctx, routePath)
		if err != nil {
			return err
		}
		if inv == nil {
			return invalid()
		}
		if !strings.EqualFold(u.Email, inv.Email) {
			return refuse(http.StatusUnprocessableEntity, "email", "invited", "use the address of the invitation")
		}
		if claimed, err := slithub_share.ClaimSignup(ctx, inv.ID); err != nil {
			return err
		} else if !claimed {
			return invalid()
		}
		u.Email = inv.Email
		if err := user_model.CreateUser(ctx, u, meta, overwrites); err != nil {
			return err
		}
		after := map[string]any{"invitation_id": inv.ID, "inviter_id": inv.InviterID, "kind": inv.Kind, "team_id": inv.TeamID, "repo_id": inv.RepoID}
		return slithub_audit.RecordTx(ctx, u, audit_model.UserCreate, audit.ScopeFromUser(u), nil, after)
	})
}
