// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package adminmode sets block messages and the administrator mode, opens administrator sessions and demotes the
// requests of an administrator with the mode on that no open administrator session covers (contract S36,
// BR-IAM-06-010, BR-IAM-06-018).
package adminmode

import (
	"context"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_adminmode_model "gitea.dev/models/slithub/adminmode"
	slithub_role_model "gitea.dev/models/slithub/role"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/session"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
)

var (
	ActionBlockMessageSet = audit_model.Define("user_block_message_set", "Changed the block message of {scope}.")
	ActionAdminModeSet    = audit_model.Define("admin_mode_set", "Changed the administrator mode of {scope}.")
	ActionSessionOpen     = audit_model.Define("admin_session_open", "Opened an administrator session.")
)

// Error is a refusal of this package; Error() is "<rule>: <message>".
type Error struct {
	Status  int
	Rule    string
	Message string
}

func (e *Error) Error() string { return e.Rule + ": " + e.Message }

// Unwrap maps the status onto the util errors, so ctx.APIErrorAuto and the web helpers answer it.
func (e *Error) Unwrap() error {
	if e.Status == http.StatusForbidden {
		return util.ErrPermissionDenied
	}
	return util.ErrInvalidArgument
}

const refuseAdminScopeMsg = "token: rule admin_mode: a credential with an admin scope is created only from an open administrator session or with a read:admin token"

// SetBlockMessage stores the block message of u (4.1).
func SetBlockMessage(ctx context.Context, doer, u *user_model.User, message string) error {
	if doer == nil || !doer.IsAdmin {
		return &Error{http.StatusForbidden, "block_message: rule administrators", "only site administrators set a block message"}
	}
	if slithub_role_model.IsAuditor(ctx, doer) {
		return &Error{http.StatusForbidden, "block_message: rule auditor", "auditor accounts make no changes"}
	}
	message = strings.TrimSpace(message)
	if utf8.RuneCountInString(message) > slithub_adminmode_model.MaxBlockMessage {
		return &Error{http.StatusUnprocessableEntity, "block_message: rule length", "a block message has at most 500 characters"}
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		old, err := slithub_adminmode_model.GetBlockMessage(ctx, u.ID)
		if err != nil || old == message {
			return err
		}
		if err := slithub_adminmode_model.SetBlockMessageRow(ctx, u.ID, doer.ID, message); err != nil {
			return err
		}
		// lengths and a changed flag, never the text (contract X13 4.14, D-115)
		return slithub_audit.RecordTx(ctx, doer, ActionBlockMessageSet, audit.ScopeFromUser(u),
			map[string]any{"length": utf8.RuneCountInString(old)},
			map[string]any{"message_changed": true, "length": utf8.RuneCountInString(message)})
	})
}

// BlockMessage returns the block message of uid or ""; a read error is logged and gives "" (4.2).
func BlockMessage(ctx context.Context, uid int64) string {
	msg, err := slithub_adminmode_model.GetBlockMessage(ctx, uid)
	if err != nil {
		log.Error("adminmode: reading the block message of user %d failed: %v", uid, err)
		return ""
	}
	return msg
}

// SetMode turns the administrator mode of doer on or off (4.7); turning it off needs mayLeave (D6).
func SetMode(ctx context.Context, doer *user_model.User, enabled, mayLeave bool) error {
	if doer == nil {
		return &Error{http.StatusForbidden, "admin_mode: rule administrators", "administrator mode is for site administrators"}
	}
	u, err := user_model.GetUserByID(ctx, doer.ID)
	if err != nil {
		return err
	}
	if !u.IsAdmin {
		return &Error{http.StatusForbidden, "admin_mode: rule administrators", "administrator mode is for site administrators"}
	}
	if slithub_role_model.IsAuditor(ctx, u) {
		return &Error{http.StatusForbidden, "admin_mode: rule auditor", "auditor accounts make no changes"}
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		// the A-102 row lock makes the read of the before value and the write one step (contract X13 4.4)
		if err := slithub_adminmode_model.LockUser(ctx, u.ID); err != nil {
			return err
		}
		old, err := slithub_adminmode_model.ModeEnabled(ctx, u.ID)
		if err != nil {
			return err
		}
		if old == enabled {
			return nil
		}
		if !enabled && !mayLeave {
			return &Error{http.StatusForbidden, "admin_mode: rule session", "leave administrator mode from an open administrator session or with a write:admin token"}
		}
		if err := slithub_adminmode_model.SetModeRow(ctx, u.ID, enabled); err != nil {
			return err
		}
		if err := slithub_adminmode_model.DeleteSessions(ctx, u.ID); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, u, ActionAdminModeSet, audit.ScopeFromUser(u),
			map[string]any{"enabled": old}, map[string]any{"enabled": enabled})
	})
}

// Enter opens the administrator session of the web session after a successful re-authentication (4.6).
func Enter(ctx context.Context, doer *user_model.User, sess session.Store) error {
	if doer == nil || sess == nil {
		return nil
	}
	sid, ok := sess.Get(session.KeySlithubSessionID).(int64)
	if !ok || sid == 0 {
		return nil
	}
	u, err := user_model.GetUserByID(ctx, doer.ID)
	if err != nil {
		return err
	}
	if !u.IsAdmin {
		return nil
	}
	on, err := slithub_adminmode_model.ModeEnabled(ctx, u.ID)
	if err != nil || !on {
		return err
	}
	now := time.Now()
	return db.WithTx(ctx, func(ctx context.Context) error {
		if err := slithub_adminmode_model.OpenSession(ctx, u.ID, sid, now); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, u, ActionSessionOpen, audit.ScopeFromUser(u), nil,
			map[string]any{"session_id": sid, "expires_unix": now.Add(slithub_adminmode_model.SessionLifetime).Unix()})
	})
}

// RefuseAdminScope refuses an admin-scoped credential to a locked request (4.9, D10); a read error refuses.
func RefuseAdminScope(ctx context.Context, doer *user_model.User, scope auth_model.AccessTokenScope) error {
	if doer == nil || doer.IsAdmin {
		return nil
	}
	if has, err := scope.HasScope(auth_model.AccessTokenScopeReadAdmin); err == nil && !has {
		return nil
	}
	u, err := user_model.GetUserByID(ctx, doer.ID)
	if err != nil {
		return util.ErrorWrap(util.ErrPermissionDenied, refuseAdminScopeMsg)
	}
	if !u.IsAdmin {
		return nil
	}
	on, err := slithub_adminmode_model.ModeEnabled(ctx, u.ID)
	if err != nil || on {
		return util.ErrorWrap(util.ErrPermissionDenied, refuseAdminScopeMsg)
	}
	return nil
}
