// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package token rotates and revokes access tokens as kept records and manages service accounts (contract S15,
// BR-IAM-05-005, -002, -029, -030). It never imports services/slithub/credential, which imports it.
package token

import (
	"context"
	"strings"
	"time"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_credential_model "gitea.dev/models/slithub/credential"
	slithub_tokentype "gitea.dev/models/slithub/tokentype"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/credtype"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_adminmode "gitea.dev/services/slithub/adminmode"
	slithub_audit "gitea.dev/services/slithub/audit"
)

var (
	ActionTokenCreate          = audit_model.Define("token_create", "Created access token {token} for user {scope}.")
	ActionTokenRotate          = audit_model.Define("token_rotate", "Rotated access token {token} of user {scope}.")
	ActionTokenRevoke          = audit_model.Define("token_revoke", "Revoked access token {token} of user {scope}.")
	ActionServiceAccountCreate = audit_model.Define("service_account_create", "Created service account {account}.")
	ActionServiceAccountRename = audit_model.Define("service_account_rename", "Renamed service account {account}.")
	ActionServiceAccountDelete = audit_model.Define("service_account_delete", "Deleted service account {account}.")
)

func mayManageToken(doer *user_model.User, ownerID int64) bool {
	return doer != nil && (doer.ID == ownerID || doer.IsAdmin)
}

// inactiveError refuses a revoked or blocked token with the rule text of contract S15 section 2.
func inactiveError(s *slithub_credential_model.TokenState, what string) error {
	if s.RevokedUnix > 0 {
		return util.ErrorWrap(util.ErrUnprocessableContent, "token: rule revoked: %s", what)
	}
	if s.Blocked() {
		return util.ErrorWrap(util.ErrUnprocessableContent, "token: rule blocked: the token exceeds the maximum lifetime; create a new token")
	}
	return nil
}

func state(ctx context.Context, tokenID int64) (*slithub_credential_model.TokenState, error) {
	states, err := slithub_credential_model.TokenStates(ctx, []int64{tokenID})
	if err != nil {
		return nil, err
	}
	s, ok := states[tokenID]
	if !ok {
		return nil, util.NewNotExistErrorf("access token not found")
	}
	return s, nil
}

// Rotate gives the token tokenID of ownerID a new secret in place: same row, ID, name, scope, owner and expiry
// (BR-IAM-05-005 #1, #2, #4). The returned token carries the new value in Token.
func Rotate(ctx context.Context, doer *user_model.User, ownerID, tokenID int64) (*auth_model.AccessToken, error) {
	if !mayManageToken(doer, ownerID) {
		return nil, util.ErrPermissionDenied
	}
	old, err := auth_model.GetAccessTokenByID(ctx, tokenID, ownerID)
	if err != nil {
		return nil, err
	}
	if err := slithub_adminmode.RefuseAdminScope(ctx, doer, old.Scope); err != nil { // BR-IAM-06-018, D10
		return nil, err
	}
	s, err := state(ctx, tokenID)
	if err != nil {
		return nil, err
	}
	if err := inactiveError(s, "a revoked token cannot be rotated"); err != nil {
		return nil, err
	}
	typ, err := slithub_tokentype.Of(ctx, old) // BR-IAM-05-001: rotation keeps the type and its prefix
	if err != nil {
		return nil, err
	}
	return db.WithTx2(ctx, func(ctx context.Context) (*auth_model.AccessToken, error) {
		t, err := auth_model.RegenerateAccessToken(ctx, tokenID, ownerID, typ)
		if err != nil {
			return nil, err
		}
		return t, slithub_audit.RecordTxWith(ctx, doer, ActionTokenRotate, audit.ScopeFromUserID(ctx, ownerID),
			map[string]any{"token_id": t.ID, "name": t.Name, "token_last_eight": old.TokenLastEight},
			map[string]any{"token_last_eight": t.TokenLastEight, "type": typ, "prefix": credtype.Prefix(typ) + "_"}, map[string]any{"token": t.Name})
	})
}

// Revoke keeps the token as a record that can never authenticate again (BR-IAM-05-005 #3, #5, BR-IAM-05-002 #5).
// A nil or system doer is the scheduled cleanup.
func Revoke(ctx context.Context, doer *user_model.User, t *auth_model.AccessToken) error {
	reason := slithub_credential_model.RevokeReasonAdmin
	if doer != nil && doer.ID == t.UID {
		reason = slithub_credential_model.RevokeReasonOwner
	}
	return RevokeFor(ctx, doer, t, reason)
}

// RevokeFor is Revoke with the stored reason given; its only other caller is the credential cleanup (max_lifetime).
func RevokeFor(ctx context.Context, doer *user_model.User, t *auth_model.AccessToken, reason string) error {
	system := doer == nil || doer.ID <= 0
	if !system && !mayManageToken(doer, t.UID) {
		return util.ErrPermissionDenied
	}
	rec, err := slithub_credential_model.GetTokenRecord(ctx, t.ID)
	if err != nil {
		return err
	}
	if rec.RevokedUnix > 0 {
		return util.ErrorWrap(util.ErrUnprocessableContent, "token: rule revoked: the token is already revoked")
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		// re-read under a row lock so a concurrent second revoke waits and sees the first (X10-19); with no row
		// yet, the second insert fails on the primary key and rolls back
		sess := db.GetEngine(ctx).Where("token_id = ?", t.ID)
		if !setting.Database.Type.IsSQLite3() { // SQLite has one writer per database and no FOR UPDATE
			sess = sess.ForUpdate()
		}
		rec = &slithub_credential_model.TokenRecord{}
		has, err := sess.Get(rec)
		if err != nil {
			return err
		}
		if !has {
			rec = &slithub_credential_model.TokenRecord{TokenID: t.ID}
		} else if rec.RevokedUnix > 0 {
			return util.ErrorWrap(util.ErrUnprocessableContent, "token: rule revoked: the token is already revoked")
		}
		rec.RevokedUnix = timeutil.TimeStampNow()
		rec.RevokedBy = 0
		if !system {
			rec.RevokedBy = doer.ID
		}
		rec.RevokeReason = reason
		if err := slithub_credential_model.SaveTokenRecord(ctx, rec); err != nil {
			return err
		}
		return slithub_audit.RecordTxWith(ctx, doer, ActionTokenRevoke, audit.ScopeFromUserID(ctx, t.UID),
			map[string]any{"token_id": t.ID, "name": t.Name, "reason": reason}, nil, map[string]any{"token": t.Name})
	})
}

// View is the slithub part of one token row on the settings and admin pages.
type View struct {
	Description string
	ExpiresUnix timeutil.TimeStamp
	RevokedUnix timeutil.TimeStamp
	Blocked     bool
	RecentIPs   string
	Inactive    bool // revoked or blocked: the Regenerate and Delete buttons are hidden
	// LastUsedUnix is the newest recorded use, shown when upstream's last-used line says no activity (a token used
	// in the second it was created keeps updated_unix equal to created_unix)
	LastUsedUnix timeutil.TimeStamp
}

func load(ctx context.Context, ids []int64) (map[int64]*slithub_credential_model.TokenState, map[int64][]string) {
	states, err := slithub_credential_model.TokenStates(ctx, ids)
	if err != nil {
		log.Error("slithub token states: %v", err)
		states = map[int64]*slithub_credential_model.TokenState{}
	}
	ips, err := slithub_credential_model.RecentIPs(ctx, ids)
	if err != nil {
		log.Error("slithub token addresses: %v", err)
		ips = map[int64][]string{}
	}
	return states, ips
}

// Views returns a View for every token (an empty one when the state cannot be read).
func Views(ctx context.Context, tokens []*auth_model.AccessToken) map[int64]*View {
	ids := make([]int64, len(tokens))
	for i, t := range tokens {
		ids[i] = t.ID
	}
	states, ips := load(ctx, ids)
	last, err := slithub_credential_model.LastUsed(ctx, ids)
	if err != nil {
		log.Error("slithub token last use: %v", err)
	}
	out := make(map[int64]*View, len(tokens))
	for _, tok := range tokens {
		id := tok.ID
		v := &View{RecentIPs: strings.Join(ips[id], ", ")}
		if !tok.HasUsed {
			v.LastUsedUnix = last[id]
		}
		if s, ok := states[id]; ok {
			v.Description = s.Description
			v.ExpiresUnix = timeutil.TimeStamp(s.ExpiresUnix)
			v.RevokedUnix = timeutil.TimeStamp(s.RevokedUnix)
			v.Blocked = s.Blocked()
			v.Inactive = s.RevokedUnix > 0 || v.Blocked
		}
		out[id] = v
	}
	return out
}

func asTime(unix int64) *time.Time {
	if unix == 0 {
		return nil
	}
	t := time.Unix(unix, 0).UTC()
	return &t
}

// FillAPITokens sets description, expires_at, revoked_at, blocked and recent_ips of the listed tokens.
func FillAPITokens(ctx context.Context, tokens []*api.AccessToken) {
	ids := make([]int64, len(tokens))
	for i, t := range tokens {
		ids[i] = t.ID
	}
	states, ips := load(ctx, ids)
	for _, t := range tokens {
		t.RecentIPs = ips[t.ID]
		if t.RecentIPs == nil {
			t.RecentIPs = []string{}
		}
		if s, ok := states[t.ID]; ok {
			t.Description = s.Description
			t.ExpiresAt = asTime(s.ExpiresUnix)
			t.RevokedAt = asTime(s.RevokedUnix)
			t.Blocked = s.Blocked()
		}
	}
}
