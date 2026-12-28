// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package credential

import (
	"context"
	"errors"
	"fmt"
	"time"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	slithub_credential_model "gitea.dev/models/slithub/credential"
	slithub_recovery_model "gitea.dev/models/slithub/recovery"
	"gitea.dev/models/slithub/serviceaccount"
	"gitea.dev/models/slithub/tokenscope"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	org_service "gitea.dev/services/org"
	repo_service "gitea.dev/services/repository"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_token "gitea.dev/services/slithub/token"
)

// NewRestrictedAccessToken is NewAccessToken plus the restriction r in the same transaction; nil r is exactly
// NewAccessToken (BR-IAM-05-003 #1-#3).
func NewRestrictedAccessToken(ctx context.Context, doer *user_model.User, t *auth_model.AccessToken, expiresAt *time.Time, description string, r *tokenscope.Restriction) error {
	if slithub_recovery_model.IsSetupUser(ctx, t.UID) { // contract S46 4.4
		return errSetupHoldsNone
	}
	if r == nil {
		return NewAccessToken(ctx, doer, t, expiresAt, description)
	}
	owner, err := user_model.GetUserByID(ctx, t.UID)
	if err != nil {
		return err
	}
	if err := slithub_token.ValidateRestriction(ctx, owner, r, t.Scope); err != nil {
		return err
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		if err := NewAccessToken(ctx, doer, t, expiresAt, description); err != nil {
			return err
		}
		r.TokenID, r.CreatedBy = t.ID, doer.ID
		if err := tokenscope.SaveRestriction(ctx, r); err != nil {
			return err
		}
		return slithub_audit.RecordTxWith(ctx, doer, slithub_token.ActionTokenRestrict, audit.ScopeFromUserID(ctx, t.UID), nil,
			slithub_token.RestrictionFields(r), map[string]any{"token": t.Name})
	})
}

// ResourceTokenResult is a created project or group token; Token.Token holds the value once.
type ResourceTokenResult struct {
	Bot   *user_model.User
	Token *auth_model.AccessToken
	Row   *tokenscope.ResourceToken
	Mode  perm.AccessMode
}

// botLogin is <name>-p<repository ID>-bot or <name>-g<organisation ID>-bot (contract S26 section 2).
func botLogin(opts slithub_token.ResourceTokenOptions) string {
	if opts.Kind == tokenscope.KindProject {
		return fmt.Sprintf("%s-p%d-bot", opts.Name, opts.Repo.ID)
	}
	return fmt.Sprintf("%s-g%d-bot", opts.Name, opts.Org.ID)
}

// CreateResourceToken creates a project or group token backed by a bot user holding the chosen role (BR-IAM-05-013).
func CreateResourceToken(ctx context.Context, doer *user_model.User, opts slithub_token.ResourceTokenOptions) (*ResourceTokenResult, error) {
	if err := slithub_token.MayCreateResourceToken(ctx, doer, opts); err != nil {
		return nil, err
	}
	mode, err := slithub_token.RoleMode(opts.Role)
	if err != nil {
		return nil, err
	}
	login := botLogin(opts)
	if err := user_model.IsUsableUsername(login); err != nil {
		return nil, util.ErrorWrap(util.ErrUnprocessableContent, "name: rule pattern: %v", err)
	}
	if exists, err := user_model.IsUserExist(ctx, 0, login); err != nil {
		return nil, err
	} else if exists {
		return nil, util.ErrorWrap(util.ErrAlreadyExist, "name: rule unique: the bot name %s is taken", login)
	}
	sa := &serviceaccount.ServiceAccount{Level: serviceaccount.LevelOrg, CreatedBy: doer.ID, CreatedUnix: timeutil.TimeStampNow()}
	row := &tokenscope.ResourceToken{Kind: opts.Kind, Role: opts.Role, CreatedBy: doer.ID}
	restriction := &tokenscope.Restriction{CreatedBy: doer.ID}
	var targetOwner *user_model.User
	if opts.Kind == tokenscope.KindProject {
		if err := opts.Repo.LoadOwner(ctx); err != nil {
			return nil, err
		}
		targetOwner = opts.Repo.Owner
		sa.Level, sa.RepoID = serviceaccount.LevelRepo, opts.Repo.ID
		if targetOwner.IsOrganization() {
			sa.OrgID = targetOwner.ID
		}
		row.RepoID, row.OrgID = opts.Repo.ID, sa.OrgID
		restriction.OwnerID, restriction.RepoIDs = targetOwner.ID, []int64{opts.Repo.ID}
	} else {
		targetOwner = opts.Org.AsUser()
		sa.OrgID, row.OrgID, restriction.OwnerID = opts.Org.ID, opts.Org.ID, opts.Org.ID
	}
	if err := checkServiceAccountExpiry(ctx, sa, opts.ExpiresAt); err != nil {
		return nil, err
	}
	return db.WithTx2(ctx, func(ctx context.Context) (*ResourceTokenResult, error) {
		bot := &user_model.User{Name: login, Email: login + "@" + setting.Service.NoReplyAddress, Type: user_model.UserTypeBot, IsActive: true}
		if err := user_model.AdminCreateUser(ctx, bot, &user_model.Meta{}, &user_model.CreateUserOverwriteOptions{IsActive: optional.Some(true)}); err != nil {
			return nil, err
		}
		sa.UserID, row.UserID = bot.ID, bot.ID
		if err := serviceaccount.Insert(ctx, sa); err != nil {
			return nil, err
		}
		if opts.Kind == tokenscope.KindProject {
			if err := repo_service.AddOrUpdateCollaborator(ctx, opts.Repo, bot, mode); err != nil {
				return nil, err
			}
		} else {
			team := &organization.Team{OrgID: opts.Org.ID, Name: login, AccessMode: mode, IncludesAllRepositories: true}
			for _, ut := range unit.AllRepoUnitTypes {
				team.Units = append(team.Units, &organization.TeamUnit{OrgID: opts.Org.ID, Type: ut, AccessMode: mode})
			}
			if err := org_service.NewTeam(ctx, team); err != nil {
				return nil, err
			}
			if err := org_service.AddTeamMember(ctx, team, bot); err != nil {
				return nil, err
			}
			row.TeamID = team.ID
		}
		if err := tokenscope.InsertResourceToken(ctx, row); err != nil {
			return nil, err
		}
		t := &auth_model.AccessToken{UID: bot.ID, Name: opts.Name, Scope: auth_model.AccessTokenScope(slithub_token.RoleScope(opts.Role))}
		t.Type = opts.Kind // slithub: BR-IAM-05-001
		if err := newBotToken(ctx, doer, t, opts.ExpiresAt); err != nil {
			return nil, err
		}
		restriction.TokenID = t.ID
		if err := tokenscope.SaveRestriction(ctx, restriction); err != nil {
			return nil, err
		}
		if err := slithub_audit.RecordTxWith(ctx, doer, slithub_token.ActionResourceTokenCreate, audit.ScopeFromUser(targetOwner), nil,
			map[string]any{"user_id": bot.ID, "login": login, "kind": opts.Kind, "role": opts.Role, "repo_id": row.RepoID, "org_id": row.OrgID, "token_id": t.ID},
			map[string]any{"kind": opts.Kind, "token": t.Name, "account": login}); err != nil {
			return nil, err
		}
		return &ResourceTokenResult{Bot: bot, Token: t, Row: row, Mode: mode}, nil
	})
}

// newBotToken inserts the bot's token with its expiry and the S15 events.
// shortcut: duplicates NewAccessToken's body because Manages (serviceaccount.go) refuses
// maintainers; fold into NewAccessToken once Manages accepts resource-token creators.
func newBotToken(ctx context.Context, doer *user_model.User, t *auth_model.AccessToken, expiresAt *time.Time) error {
	if err := auth_model.NewAccessToken(ctx, t); err != nil {
		return err
	}
	created := map[string]any{"token_id": t.ID, "name": t.Name, "scope": string(t.Scope), "owner_id": t.UID, "last_eight": t.TokenLastEight}
	if err := slithub_audit.RecordTxWith(ctx, doer, slithub_token.ActionTokenCreate, audit.ScopeFromUserID(ctx, t.UID), nil, created,
		map[string]any{"token": t.Name}); err != nil {
		return err
	}
	if expiresAt == nil {
		return nil
	}
	if err := db.Insert(ctx, &slithub_credential_model.TokenExpiry{TokenID: t.ID, ExpiresUnix: timeutil.TimeStamp(expiresAt.Unix())}); err != nil {
		return err
	}
	return slithub_audit.RecordTx(ctx, doer, ActionTokenExpirySet, audit.ScopeFromUserID(ctx, t.UID), nil,
		map[string]any{"token_id": t.ID, "name": t.Name, "expires_at": expiresAt.UTC().Format(time.RFC3339)})
}

// DropTargetTokens revokes the tokens of the bots in rows (system actor, reason admin; an already revoked token is
// skipped), deactivates each bot, drops its restriction and resource-token rows and records resource_token_drop with
// doer as actor, in one transaction (X11-33: the repository or group of the bots is being purged).
func DropTargetTokens(ctx context.Context, doer *user_model.User, rows []*tokenscope.ResourceToken, trigger string) error {
	if len(rows) == 0 {
		return nil
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		for _, row := range rows {
			account := fmt.Sprintf("#%d", row.UserID) // a missing bot: upstream deleted its tokens with it (X12-09)
			bot, err := user_model.GetUserByID(ctx, row.UserID)
			switch {
			case user_model.IsErrUserNotExist(err):
			case err != nil:
				return err
			default:
				account = bot.Name
				tokens, err := db.Find[auth_model.AccessToken](ctx, auth_model.ListAccessTokensOptions{UserID: bot.ID})
				if err != nil {
					return err
				}
				for _, t := range tokens {
					if err := slithub_token.RevokeFor(ctx, nil, t, slithub_credential_model.RevokeReasonAdmin); err != nil && !errors.Is(err, util.ErrUnprocessableContent) {
						return err
					}
				}
				bot.IsActive, bot.ProhibitLogin = false, true
				if err := user_model.UpdateUserCols(ctx, bot, "is_active", "prohibit_login"); err != nil {
					return err
				}
			}
			if _, err := tokenscope.DeleteUserRows(ctx, row.UserID); err != nil {
				return err
			}
			scope := audit.ScopeSystem()
			if row.Kind == tokenscope.KindGroup {
				scope = audit.ScopeFromUserID(ctx, row.OrgID)
			}
			if err := slithub_audit.RecordTxWith(ctx, doer, slithub_token.ActionResourceTokenDrop, scope,
				map[string]any{"user_id": row.UserID, "kind": row.Kind, "repo_id": row.RepoID, "org_id": row.OrgID},
				map[string]any{"state": "dropped", "trigger": trigger},
				map[string]any{"kind": row.Kind, "account": account}); err != nil {
				return err
			}
		}
		return nil
	})
}
