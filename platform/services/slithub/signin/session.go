// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package signin

import (
	"context"
	"net/http"
	"strings"
	"time"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_signin_model "gitea.dev/models/slithub/signin"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/session"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/netaddr"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
)

var (
	ActionSessionRevoke      = audit_model.Define("session_revoke", "Revoked one of the user's own web sessions.")
	ActionUserSessionsRevoke = audit_model.Define("user_sessions_revoke", "Revoked every web session of user {scope}.")
	ActionUserLogin          = audit_model.Define("user_login", "User {scope} signed in ({method}).")
	// ActionUserSignIn is not written since X10b (D-50); it stays defined so older rows keep their message.
	ActionUserSignIn = audit_model.Define("user_signin", "User {scope} signed in ({method}).")
)

// rememberTokenID returns the lookup ID of the request's remember-me cookie when it names a token of userID.
func rememberTokenID(req *http.Request, userID int64) string {
	lookup, _, ok := strings.Cut(middleware.GetSiteCookie(req, setting.CookieRememberName), ":")
	if !ok || lookup == "" {
		return ""
	}
	t, err := auth_model.GetAuthTokenByID(req.Context(), lookup)
	if err != nil || t.UserID != userID {
		return ""
	}
	return lookup
}

// AllowSession registers a signed-in web session on its first request and reports false when its row was revoked,
// belongs to another user or passed session.max_lifetime_hours since its sign-in, deleting the keys (D5, X4-44).
// A database error returns the error and keeps the keys, so the request fails closed (X4-39, A-46 part 3).
func AllowSession(req *http.Request, sess session.Store, u *user_model.User) (bool, error) {
	ctx := req.Context()
	now := timeNow()
	var row *slithub_signin_model.Session
	id, ok := sess.Get(session.KeySlithubSessionID).(int64)
	if !ok {
		var err error
		if row, err = register(ctx, req, sess, u, now); err != nil {
			return false, err
		}
	} else {
		var err error
		if row, err = slithub_signin_model.GetSession(ctx, id); err != nil {
			return false, err
		}
		if row == nil || row.UserID != u.ID {
			signOut(sess)
			return false, nil
		}
	}
	if until, has := sess.Get(session.KeySlithubSSOUntil).(int64); has && now.Unix() >= until { // the IdP session ended (BR-IAM-03-005 #2)
		if err := slithub_signin_model.DeleteSessions(ctx, row); err != nil {
			return false, err
		}
		if err := endSSO(ctx, sess); err != nil { // fail closed: the keys stay and the next request retries
			return false, err
		}
		signOut(sess)
		_ = sess.Delete(session.KeySlithubSSOUntil)
		_ = sess.Delete(session.KeySlithubSSOSource)
		_ = sess.Delete(session.KeySlithubSSOUID)
		return false, nil
	}
	if limit := registry.Int(registry.KeySessionMaxLifetimeHours, instance); limit > 0 &&
		now.Unix()-int64(row.SignedInUnix) >= limit*int64(time.Hour/time.Second) {
		if err := slithub_signin_model.DeleteSessions(ctx, row); err != nil {
			return false, err
		}
		if err := endSSO(ctx, sess); err != nil { // the SSO row ends with the session (contract X16 4.2); fail closed
			return false, err
		}
		signOut(sess)
		_ = sess.Delete(session.KeySlithubSSOUntil)
		_ = sess.Delete(session.KeySlithubSSOSource)
		_ = sess.Delete(session.KeySlithubSSOUID)
		return false, nil
	}
	if ok && now.Unix()-int64(row.LastSeenUnix) >= registry.Int(registry.KeySessionActivitySeconds, instance) {
		if err := slithub_signin_model.TouchSession(ctx, row.ID, timeutil.TimeStamp(now.Unix())); err != nil {
			log.Error("slithub session touch %d: %v", row.ID, err)
		}
	}
	return true, nil
}

// signOut drops the uid with the key, so no caller can leave a uid without a key that register() would sign in
// again (SEC-48).
func signOut(sess session.Store) {
	_ = sess.Delete(session.KeySlithubSessionID)
	_ = sess.Delete(session.KeyUID)
}

// signedInAt is the original password sign-in of a new session (X4-44): the re-authentication time written by
// that sign-in, else the earliest sign-in of the user's rows with the same remember-me token, else 0.
func signedInAt(ctx context.Context, sess session.Store, userID int64, tokenID string) (timeutil.TimeStamp, error) {
	if at, ok := sess.Get(session.KeySlithubReauthUnix).(int64); ok && at > 0 {
		return timeutil.TimeStamp(at), nil
	}
	return slithub_signin_model.RememberSignedIn(ctx, userID, tokenID)
}

func register(ctx context.Context, req *http.Request, sess session.Store, u *user_model.User, now time.Time) (*slithub_signin_model.Session, error) {
	tokenID := rememberTokenID(req, u.ID)
	signedIn, err := signedInAt(ctx, sess, u.ID, tokenID)
	if err != nil {
		return nil, err
	}
	row := &slithub_signin_model.Session{
		UserID:          u.ID,
		RememberTokenID: tokenID,
		IP:              netaddr.Host(req.RemoteAddr),
		UserAgent:       req.UserAgent(),
		LastSeenUnix:    timeutil.TimeStamp(now.Unix()),
		SignedInUnix:    signedIn,
	}
	row.Passkey, _ = sess.Get(session.KeySlithubPasskey).(bool)
	if err := slithub_signin_model.InsertSession(ctx, row); err != nil {
		return nil, err
	}
	if err := sess.Set(session.KeySlithubSessionID, row.ID); err != nil {
		return nil, err
	}
	if err := sess.Delete(session.KeySlithubPasskey); err != nil { // used once; a failed insert above keeps it
		return nil, err
	}
	method := "remember_me"
	if at, ok := sess.Get(session.KeySlithubReauthUnix).(int64); ok && at > 0 {
		method = "password"
	}
	audit.RecordAs(ctx, u, ActionUserLogin, u, "method", method) // BR-GOV-02-002 #1: best effort, no configuration change
	_, err = liveSessions(ctx, u.ID, now)
	return row, err
}

// liveSessions deletes idle rows and rows above session.max_per_user (oldest first) and returns the rest, newest
// first (D5).
func liveSessions(ctx context.Context, userID int64, now time.Time) ([]*slithub_signin_model.Session, error) {
	rows, err := slithub_signin_model.UserSessions(ctx, userID)
	if err != nil {
		return nil, err
	}
	limit := registry.Int(registry.KeySessionMaxPerUser, instance)
	var live, dead []*slithub_signin_model.Session
	for _, r := range rows {
		idle := setting.SessionConfig.Maxlifetime
		if r.RememberTokenID != "" {
			idle = int64(setting.LogInRememberDays) * int64(24*time.Hour/time.Second)
		}
		if now.Unix()-int64(r.LastSeenUnix) > idle || int64(len(live)) >= limit {
			dead = append(dead, r)
			continue
		}
		live = append(live, r)
	}
	if len(dead) > 0 {
		if err := slithub_signin_model.DeleteSessions(ctx, dead...); err != nil {
			return nil, err
		}
	}
	return live, nil
}

// endSSO deletes the SSO session row named by the session's own SSO keys, so password Git over HTTPS is refused at
// once (contract X13 4.10, D-105).
func endSSO(ctx context.Context, sess session.Store) error {
	uid, _ := sess.Get(session.KeySlithubSSOUID).(int64)
	src, _ := sess.Get(session.KeySlithubSSOSource).(int64)
	if uid == 0 || src == 0 {
		return nil
	}
	return slithub_ssoenforce_model.DeleteSession(ctx, uid, src)
}

// EndSession deletes the row of a session that signs out (D5) and its SSO session row (contract X13 4.10).
func EndSession(ctx context.Context, sess session.Store) {
	if uid, _ := sess.Get(session.KeySlithubSSOUID).(int64); uid != 0 {
		if err := endSSO(ctx, sess); err != nil {
			log.Error("slithub sso session end %d: %v", uid, err)
		}
	}
	id, ok := sess.Get(session.KeySlithubSessionID).(int64)
	if !ok {
		return
	}
	row, err := slithub_signin_model.GetSession(ctx, id)
	if err == nil && row != nil {
		err = slithub_signin_model.DeleteSessions(ctx, row)
	}
	if err != nil {
		log.Error("slithub session end %d: %v", id, err)
	}
}

func toAPI(r *slithub_signin_model.Session, currentID int64) *structs.SlithubSession {
	return &structs.SlithubSession{
		ID:         r.ID,
		IP:         r.IP,
		UserAgent:  r.UserAgent,
		CreatedAt:  r.CreatedUnix.AsTime().UTC(),
		LastSeenAt: r.LastSeenUnix.AsTime().UTC(),
		Remembered: r.RememberTokenID != "",
		Current:    currentID != 0 && r.ID == currentID,
		Passkey:    r.Passkey,
	}
}

// ListSessions returns a page of the doer's live sessions, newest first, and their total (BR-IAM-01-028 #1).
func ListSessions(ctx context.Context, doer *user_model.User, currentID int64, opts db.ListOptions) ([]*structs.SlithubSession, int64, error) {
	rows, err := liveSessions(ctx, doer.ID, timeNow())
	if err != nil {
		return nil, 0, err
	}
	total := int64(len(rows))
	if opts.PageSize > 0 {
		skip, take := opts.GetSkipTake()
		rows = rows[min(skip, len(rows)):min(skip+take, len(rows))]
	}
	res := make([]*structs.SlithubSession, 0, len(rows))
	for _, r := range rows {
		res = append(res, toAPI(r, currentID))
	}
	return res, total, nil
}

// RevokeSession deletes one of the doer's sessions and its remember-me token; another user's or an unknown ID is
// util.ErrNotExist (BR-IAM-01-028 #1, #2).
func RevokeSession(ctx context.Context, doer *user_model.User, id int64) error {
	row, err := slithub_signin_model.GetSession(ctx, id)
	if err != nil {
		return err
	}
	if row == nil || doer == nil || row.UserID != doer.ID {
		return util.NewNotExistErrorf("session %d does not exist", id)
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		if err := slithub_signin_model.DeleteSessions(ctx, row); err != nil {
			return err
		}
		if _, err := slithub_ssoenforce_model.DeleteUserSessions(ctx, row.UserID); err != nil { // contract X16 4.2, D-150
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionSessionRevoke, audit.ScopeFromUser(doer),
			map[string]any{"session_id": row.ID, "remembered": row.RememberTokenID != ""}, nil)
	})
}

// RevokeUserSessions deletes every session and remember-me token of target; only a site administrator may
// (BR-IAM-01-028, Reading d).
func RevokeUserSessions(ctx context.Context, doer, target *user_model.User) (int64, error) {
	if doer == nil || !doer.IsAdmin {
		return 0, util.ErrPermissionDenied
	}
	var n int64
	err := db.WithTx(ctx, func(ctx context.Context) error {
		var err error
		if n, err = slithub_signin_model.DeleteUserSessions(ctx, target.ID); err != nil {
			return err
		}
		if err := auth_model.DeleteAuthTokensByUserID(ctx, target.ID); err != nil {
			return err
		}
		if _, err := slithub_ssoenforce_model.DeleteUserSessions(ctx, target.ID); err != nil { // contract X16 4.2, D-150
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionUserSessionsRevoke, audit.ScopeFromUser(target), nil, map[string]any{"count": n})
	})
	return n, err
}
