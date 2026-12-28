// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package scim

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	slithub_credential_model "gitea.dev/models/slithub/credential"
	slithub_scim_model "gitea.dev/models/slithub/scim"
	"gitea.dev/models/slithub/serviceaccount"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/credtype"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	"gitea.dev/services/slithub/adminflag"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_credential "gitea.dev/services/slithub/credential"
	slithub_token "gitea.dev/services/slithub/token"
)

const day = 24 * time.Hour

// promote makes the SCIM Bot a site administrator through adminflag.Apply, which records user_promote (D2, D-84).
// The token row must name the Bot first: Apply writes is_admin on a Bot only for the SCIM token account.
func promote(ctx context.Context, doer, sa *user_model.User) error {
	return adminflag.Apply(ctx, doer, sa, true, false)
}

// account returns the SCIM token account, creating the Bot on first use (D2); the caller promotes it.
func account(ctx context.Context, doer *user_model.User, row *slithub_scim_model.Mapping) (*user_model.User, error) {
	if row != nil {
		sa, err := user_model.GetUserByID(ctx, row.LocalID)
		if err == nil {
			return sa, nil
		}
		if !user_model.IsErrUserNotExist(err) {
			return nil, err
		}
	}
	taken := newErr(http.StatusConflict, scimTypeUnique, "scim: rule account_name: the user name %s is taken", AccountName)
	if existing, err := user_model.GetUserByName(ctx, AccountName); err == nil {
		sar, err := serviceaccount.Get(ctx, existing.ID)
		if err != nil {
			return nil, err
		}
		// only an instance-level SCIM Bot may be promoted: an org- or repo-level one is created by an org owner
		if sar == nil || !existing.IsTypeBot() || sar.Level != serviceaccount.LevelInstance || sar.OrgID != 0 || sar.RepoID != 0 {
			return nil, taken
		}
		return existing, nil
	} else if !user_model.IsErrUserNotExist(err) {
		return nil, err
	}
	sa, err := slithub_token.CreateServiceAccount(ctx, doer, slithub_token.CreateServiceAccountOptions{Name: AccountName, Level: serviceaccount.LevelInstance})
	if err != nil {
		return nil, err
	}
	return sa, nil
}

// GenerateToken creates or regenerates the SCIM token and returns its value once (018 #1, #3, D2, D4, D5).
func GenerateToken(ctx context.Context, doer *user_model.User) (string, error) {
	if err := mayProvision(doer); err != nil {
		return "", err
	}
	return db.WithTx2(ctx, func(ctx context.Context) (string, error) {
		if err := adminflag.Lock(ctx); err != nil { // before the account and its event, as everywhere (contract X17f 2)
			return "", err
		}
		if _, err := adminflag.FreshActor(ctx, doer); err != nil {
			return "", err
		}
		row, err := slithub_scim_model.TokenRow(ctx)
		if err != nil {
			return "", err
		}
		sa, err := account(ctx, doer, row)
		if err != nil {
			return "", err
		}
		var oldID, oldUID int64
		if row == nil {
			row = &slithub_scim_model.Mapping{Kind: slithub_scim_model.KindToken, LocalID: sa.ID}
			if err := slithub_scim_model.Insert(ctx, row); err != nil {
				return "", err
			}
		} else {
			oldID, oldUID = row.TokenID, row.LocalID
			if row.LocalID != sa.ID {
				row.LocalID = sa.ID
				if err := slithub_scim_model.Update(ctx, row, "local_id"); err != nil {
					return "", err
				}
			}
		}
		if err := promote(ctx, doer, sa); err != nil {
			return "", err
		}
		if oldID > 0 {
			old, err := auth_model.GetAccessTokenByID(ctx, oldID, oldUID)
			if err == nil {
				if err := slithub_token.RevokeFor(ctx, doer, old, slithub_credential_model.RevokeReasonAdmin); err != nil && !errors.Is(err, util.ErrUnprocessableContent) {
					return "", err
				}
			} else if !errors.Is(err, util.ErrNotExist) {
				return "", err
			}
		}
		days := registry.Int(registry.KeySCIMTokenDays, instance)
		if cap := registry.Int(registry.KeyTokenSAMaxLifetimeDays, instance); cap > 0 && cap < days {
			days = cap
		}
		expiresAt := time.Now().Add(time.Duration(days) * day)
		t := &auth_model.AccessToken{UID: sa.ID, Name: fmt.Sprintf("scim-%d", time.Now().Unix()), Scope: auth_model.AccessTokenScopeWriteAdmin}
		t.Type = credtype.KeySCIM // slithub: BR-IAM-05-001
		if err := slithub_credential.NewAccessToken(ctx, doer, t, &expiresAt, "SCIM provisioning token"); err != nil {
			return "", err
		}
		row.TokenID = t.ID
		if err := slithub_scim_model.Update(ctx, row, "local_id", "token_id"); err != nil {
			return "", err
		}
		return t.Token, slithub_audit.RecordTx(ctx, doer, ActionTokenGenerate, audit.ScopeSystem(), map[string]any{"token_id": oldID},
			map[string]any{"token_id": t.ID, "account": AccountName, "expires_at": expiresAt.UTC().Format(time.RFC3339)})
	})
}

// PanelGroup is one provisioned group on the panel (018 Rule 2).
type PanelGroup struct {
	External, OrgName, TeamName string
	Members                     int
}

// PanelData feeds templates/slithub/admin/scim_panel.tmpl (D13).
type PanelData struct {
	Endpoint  string
	HasToken  bool
	LastEight string
	ExpiresAt timeutil.TimeStamp
	Groups    []PanelGroup
	NewToken  string // set by the web handler from the session, shown once
}

// Panel returns the SCIM panel of /-/admin/auths (018 #1).
func Panel(ctx context.Context, doer *user_model.User) (*PanelData, error) {
	if err := mayProvision(doer); err != nil {
		return nil, err
	}
	p := &PanelData{Endpoint: Endpoint()}
	row, err := slithub_scim_model.TokenRow(ctx)
	if err != nil {
		return nil, err
	}
	if row != nil && row.TokenID > 0 {
		t, err := auth_model.GetAccessTokenByID(ctx, row.TokenID, row.LocalID)
		if err != nil && !errors.Is(err, util.ErrNotExist) {
			return nil, err
		}
		if t != nil {
			p.HasToken, p.LastEight = true, t.TokenLastEight
			exp := &slithub_credential_model.TokenExpiry{}
			if has, err := db.GetEngine(ctx).Where("token_id = ?", t.ID).Get(exp); err != nil {
				return nil, err
			} else if has {
				p.ExpiresAt = exp.ExpiresUnix
			}
		}
	}
	rows, _, err := slithub_scim_model.List(ctx, slithub_scim_model.KindGroup, nil, 0, int(registry.Int(registry.KeySCIMPageMax, instance)))
	if err != nil {
		return nil, err
	}
	for _, m := range rows {
		team, err := organization.GetTeamByID(ctx, m.LocalID)
		if err != nil {
			if organization.IsErrTeamNotExist(err) {
				continue
			}
			return nil, err
		}
		org, err := organization.GetOrgByID(ctx, team.OrgID)
		if err != nil {
			return nil, err
		}
		p.Groups = append(p.Groups, PanelGroup{External: m.UserName, OrgName: org.Name, TeamName: team.Name, Members: team.NumMembers})
	}
	return p, nil
}
