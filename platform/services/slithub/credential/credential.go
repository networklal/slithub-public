// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package credential applies expiry and lifetime rules to access tokens and SSH keys (contract S1,
// BR-ADMIN-01-021, BR-ADMIN-01-023).
package credential

import (
	"context"
	"fmt"
	"net/http"
	"time"

	asymkey_model "gitea.dev/models/asymkey"
	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_credential_model "gitea.dev/models/slithub/credential"
	"gitea.dev/models/slithub/keyusage"
	slithub_placeholder_model "gitea.dev/models/slithub/placeholder"
	slithub_recovery_model "gitea.dev/models/slithub/recovery"
	"gitea.dev/models/slithub/serviceaccount"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_adminmode "gitea.dev/services/slithub/adminmode"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_setting "gitea.dev/services/slithub/setting"
	slithub_token "gitea.dev/services/slithub/token"
	user_service "gitea.dev/services/user"
)

var (
	ActionTokenExpirySet = audit_model.Define("token_expiry_set", "Set an access token expiry.")
	ActionKeyExpirySet   = audit_model.Define("key_expiry_set", "Set an SSH key expiry.")
	ActionBotDelete      = audit_model.Define("bot_delete", "Deleted an inactive bot.")
)

var instance = registry.Scope{Kind: registry.ScopeInstance}

// errSetupHoldsNone refuses every token and key of the setup account (contract S46 4.4, BR-IAM-03-023).
var errSetupHoldsNone = util.NewPermissionDeniedErrorf("the setup account holds no tokens or keys")

const day = 24 * time.Hour

// checkExpiry applies the rules required, min and max; what names the credential kind in the texts.
func checkExpiry(expiresAt *time.Time, requiredKey, lifetimeKey, what string) error {
	if expiresAt == nil {
		if registry.Bool(requiredKey, instance) {
			return util.ErrorWrap(util.ErrUnprocessableContent, "expires_at: rule required: an expiry date is required for new %s", what)
		}
		return nil
	}
	now := time.Now()
	if !expiresAt.After(now) {
		return util.ErrorWrap(util.ErrUnprocessableContent, "expires_at: rule min: the expiry must be in the future")
	}
	if n := registry.Int(lifetimeKey, instance); n > 0 && expiresAt.After(now.Add(time.Duration(n)*day)) {
		return util.ErrorWrap(util.ErrUnprocessableContent, "expires_at: rule max: the expiry is more than %d days ahead (%s)", n, lifetimeKey)
	}
	return nil
}

// ExpiryRule is the expiry rule in force for new access tokens of ownerID, for display (BR-ADMIN-01-021 Rule 1):
// a service account follows checkServiceAccountExpiry, any other owner checkExpiry with the personal keys.
func ExpiryRule(ctx context.Context, ownerID int64) (required bool, maxDays int64, err error) {
	row, err := serviceaccount.Get(ctx, ownerID)
	if err != nil {
		return false, 0, err
	}
	if row == nil {
		return registry.Bool(registry.KeyTokenExpiryRequired, instance), registry.Int(registry.KeyTokenMaxLifetimeDays, instance), nil
	}
	scope, err := accountScope(ctx, row)
	if err != nil {
		return false, 0, err
	}
	return !registry.Bool(registry.KeyServiceAccountTokenNoExpiry, scope),
		slithub_credential_model.MinCap(registry.Int(registry.KeyTokenSAMaxLifetimeDays, instance), registry.Int(registry.KeyTokenSAMaxLifetimeDays, scope)), nil
}

// mayCreateToken allows the owner, an administrator and the owner of an organisation-level service account's
// organisation (BR-IAM-05-030 #2, contract S15 D1).
func mayCreateToken(ctx context.Context, doer *user_model.User, ownerID int64) error {
	if doer == nil {
		return util.ErrPermissionDenied
	}
	if doer.ID == ownerID || doer.IsAdmin {
		return nil
	}
	ok, err := slithub_token.Manages(ctx, doer, ownerID)
	if err != nil {
		return err
	}
	if !ok {
		return util.ErrPermissionDenied
	}
	return nil
}

// accountScope is the registry scope of a service account: its organisation, else the instance.
func accountScope(ctx context.Context, row *serviceaccount.ServiceAccount) (registry.Scope, error) {
	if row.OrgID == 0 {
		return instance, nil
	}
	org, err := user_model.GetUserByID(ctx, row.OrgID)
	if err != nil {
		return registry.Scope{}, err
	}
	return slithub_setting.ScopeOfOrg(org), nil
}

// checkServiceAccountExpiry applies the service-account rules: an expiry unless service_account.token_no_expiry is on
// at the account's scope, and the effective token.sa_max_lifetime_days cap (BR-IAM-05-030 #2, BR-IAM-05-007).
func checkServiceAccountExpiry(ctx context.Context, row *serviceaccount.ServiceAccount, expiresAt *time.Time) error {
	scope, err := accountScope(ctx, row)
	if err != nil {
		return err
	}
	if expiresAt == nil {
		if !registry.Bool(registry.KeyServiceAccountTokenNoExpiry, scope) {
			return util.ErrorWrap(util.ErrUnprocessableContent, "expires_at: rule required: an expiry date is required for service account tokens (%s)", registry.KeyServiceAccountTokenNoExpiry)
		}
		return nil
	}
	now := time.Now()
	if !expiresAt.After(now) {
		return util.ErrorWrap(util.ErrUnprocessableContent, "expires_at: rule min: the expiry must be in the future")
	}
	n := slithub_credential_model.MinCap(registry.Int(registry.KeyTokenSAMaxLifetimeDays, instance), registry.Int(registry.KeyTokenSAMaxLifetimeDays, scope))
	if n > 0 && expiresAt.After(now.Add(time.Duration(n)*day)) {
		return util.ErrorWrap(util.ErrUnprocessableContent, "expires_at: rule max: the expiry is more than %d days ahead (%s)", n, registry.KeyTokenSAMaxLifetimeDays)
	}
	return nil
}

// NewAccessToken creates t for its owner t.UID after the permission check and the expiry rules of its type
// (BR-ADMIN-01-021 #1, BR-IAM-05-007, BR-IAM-05-030 #2); a description is kept in slithub_token_record (BR-IAM-05-002).
func NewAccessToken(ctx context.Context, doer *user_model.User, t *auth_model.AccessToken, expiresAt *time.Time, description string) error {
	if slithub_recovery_model.IsSetupUser(ctx, t.UID) { // contract S46 4.4
		return errSetupHoldsNone
	}
	if err := slithub_adminmode.RefuseAdminScope(ctx, doer, t.Scope); err != nil { // BR-IAM-06-018, D10
		return err
	}
	if err := mayCreateToken(ctx, doer, t.UID); err != nil {
		return err
	}
	row, err := serviceaccount.Get(ctx, t.UID)
	if err != nil {
		return err
	}
	if row != nil {
		err = checkServiceAccountExpiry(ctx, row, expiresAt)
	} else {
		err = checkExpiry(expiresAt, registry.KeyTokenExpiryRequired, registry.KeyTokenMaxLifetimeDays, "access tokens")
	}
	if err != nil {
		return err
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		if err := auth_model.NewAccessToken(ctx, t); err != nil {
			return err
		}
		if description != "" {
			if err := slithub_credential_model.SaveTokenRecord(ctx, &slithub_credential_model.TokenRecord{TokenID: t.ID, Description: description}); err != nil {
				return err
			}
		}
		// R8: every creation is recorded, also by an organisation owner for a service account; never the value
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
	})
}

// AddPublicKey adds an SSH key for ownerID after the permission check and the expiry rules (BR-ADMIN-01-023 #4).
func AddPublicKey(ctx context.Context, doer *user_model.User, ownerID int64, name, content string, expiresAt *time.Time) (*asymkey_model.PublicKey, error) {
	if slithub_recovery_model.IsSetupUser(ctx, ownerID) { // contract S46 4.4
		return nil, errSetupHoldsNone
	}
	if doer == nil || (doer.ID != ownerID && !doer.IsAdmin) {
		return nil, util.ErrPermissionDenied
	}
	if err := checkExpiry(expiresAt, registry.KeySSHKeyExpiryRequired, registry.KeySSHKeyMaxLifetimeDays, "SSH keys"); err != nil {
		return nil, err
	}
	return db.WithTx2(ctx, func(ctx context.Context) (*asymkey_model.PublicKey, error) {
		key, err := asymkey_model.AddPublicKey(ctx, ownerID, name, content, 0, false)
		if err != nil { // slithub: BR-GOV-02-001
			return nil, err // slithub: BR-GOV-02-001
		}
		if err := slithub_audit.RecordTxWith(ctx, doer, audit_model.UserKeySSHAdd, audit.ScopeFromUserID(ctx, ownerID), nil, // slithub: BR-GOV-02-001
			map[string]any{"key_id": key.ID, "name": key.Name, "fingerprint": key.Fingerprint}, map[string]any{"fingerprint": key.Fingerprint}); err != nil { // slithub: BR-GOV-02-001
			return nil, err // slithub: BR-GOV-02-001
		}
		if expiresAt == nil { // slithub: BR-GOV-02-001
			return key, nil // slithub: BR-GOV-02-001
		}
		if err := db.Insert(ctx, &slithub_credential_model.KeyExpiry{KeyID: key.ID, ExpiresUnix: timeutil.TimeStamp(expiresAt.Unix())}); err != nil {
			return nil, err
		}
		return key, slithub_audit.RecordTx(ctx, doer, ActionKeyExpirySet, audit.ScopeFromUserID(ctx, ownerID), nil,
			map[string]any{"key_id": key.ID, "name": key.Name, "expires_at": expiresAt.UTC().Format(time.RFC3339)})
	})
}

// PrivateContext is the part of the private (SSH) request context that RefuseKey writes to.
type PrivateContext interface {
	context.Context
	PrivateUserErrorf(status int, format string, args ...any)
	PrivateInternalErrorf(format string, args ...any)
}

// RefuseKey refuses a user key (not synced from a directory) whose expiry passed or that is older than
// ssh.key_max_lifetime_days; it writes the error and returns true (BR-ADMIN-01-023 #3).
func RefuseKey(ctx PrivateContext, key *asymkey_model.PublicKey) bool {
	if key.Type != asymkey_model.KeyTypeUser || key.LoginSourceID != 0 {
		return false
	}
	n := registry.Int(registry.KeySSHKeyMaxLifetimeDays, instance)
	expired, err := slithub_credential_model.KeyExpired(ctx, key.ID)
	if err != nil {
		ctx.PrivateInternalErrorf("Unable to read the expiry of key %d: %v", key.ID, err)
		return true
	}
	if !expired && n > 0 && key.CreatedUnix.AsTime().Add(time.Duration(n)*day).Before(time.Now()) {
		expired = true
	}
	if expired {
		ctx.PrivateUserErrorf(http.StatusForbidden, "SSH key %d has expired: delete it and add it again with an expiry within %d days", key.ID, n)
	}
	return expired
}

type tokenRow struct {
	ID          int64
	UID         int64
	Name        string
	CreatedUnix int64
	SAUser      int64 `xorm:"sa_user"`
	OrgID       int64
}

// deleteBotToken hard-deletes an inactive plain-bot token (Cleanup part (b), BR-ADMIN-01-021 #3); bot_inactive is an
// audit reason only, no slithub_token_record row is written.
func deleteBotToken(ctx context.Context, doer *user_model.User, t tokenRow) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		if err := auth_model.DeleteAccessTokenByID(ctx, t.ID, t.UID); err != nil {
			return err
		}
		if err := slithub_credential_model.DeleteTokenExpiry(ctx, t.ID); err != nil {
			return err
		}
		return slithub_audit.RecordTxWith(ctx, doer, slithub_token.ActionTokenRevoke, audit.ScopeFromUserID(ctx, t.UID),
			map[string]any{"token_id": t.ID, "name": t.Name, "reason": "bot_inactive"}, nil, map[string]any{"token": t.Name})
	})
}

// notRevoked leaves out kept revoked records (with a LEFT JOIN of slithub_token_record).
const notRevoked = "COALESCE(slithub_token_record.revoked_unix, 0) = 0"

// revokeAged revokes, as kept records, tokens older than the cap of their type plus the grace (Cleanup part (a)):
// personal tokens token.max_lifetime_days, service-account tokens their effective token.sa_max_lifetime_days.
func revokeAged(ctx context.Context, doer *user_model.User, now time.Time) error {
	grace := time.Duration(registry.Int(registry.KeyTokenRevokeGraceHours, instance)) * time.Hour
	personal := registry.Int(registry.KeyTokenMaxLifetimeDays, instance)
	var rows []tokenRow
	// a cap is at least one day, so younger tokens are never due
	if err := db.GetEngine(ctx).Table("access_token").
		Join("LEFT", "slithub_token_record", "slithub_token_record.token_id = access_token.id").
		Join("LEFT", "slithub_service_account", "slithub_service_account.user_id = access_token.uid").
		Where("access_token.created_unix < ? AND "+notRevoked, now.Add(-day-grace).Unix()).
		Select("access_token.id, access_token.uid, access_token.name, access_token.created_unix, " +
			"COALESCE(slithub_service_account.user_id, 0) AS sa_user, COALESCE(slithub_service_account.org_id, 0) AS org_id").
		Find(&rows); err != nil {
		return err
	}
	for _, t := range rows {
		n := personal
		if t.SAUser != 0 {
			n = slithub_credential_model.SACapDays(t.OrgID)
		}
		if n <= 0 || t.CreatedUnix >= now.Add(-time.Duration(n)*day-grace).Unix() {
			continue
		}
		at := &auth_model.AccessToken{ID: t.ID, UID: t.UID, Name: t.Name}
		if err := slithub_token.RevokeFor(ctx, doer, at, slithub_credential_model.RevokeReasonMaxLifetime); err != nil {
			return fmt.Errorf("revoke token %d: %w", t.ID, err)
		}
	}
	return nil
}

// Cleanup revokes tokens past the lifetime plus grace (kept records), deletes inactive plain-bot tokens and then
// the bots without an unrevoked token, and removes orphaned rows (BR-ADMIN-01-021 #2-#4, BR-IAM-05-005). A nil or
// system doer is the scheduled run.
func Cleanup(ctx context.Context, doer *user_model.User) error {
	if doer != nil && doer.ID > 0 && !doer.IsAdmin {
		return util.ErrPermissionDenied
	}
	now := time.Now()
	if err := revokeAged(ctx, doer, now); err != nil {
		return err
	}
	if n := registry.Int(registry.KeyTokenBotInactiveDays, instance); n > 0 {
		cutoff := now.Add(-time.Duration(n) * day).Unix()
		var rows []tokenRow
		if err := db.GetEngine(ctx).Table("access_token").
			Join("INNER", "`user`", "`user`.id = access_token.uid").
			Join("LEFT", "slithub_token_record", "slithub_token_record.token_id = access_token.id").
			// X13-30: S26 resource-token bots carry a slithub_service_account row and installable-app bots a slithub_app row
			// (read only, no import of the apps package); both stay out of the sweep.
			Join("LEFT", "slithub_service_account", "slithub_service_account.user_id = access_token.uid").
			Join("LEFT", "slithub_app", "slithub_app.bot_id = access_token.uid").
			Where("`user`.type = ? AND access_token.updated_unix < ? AND slithub_service_account.user_id IS NULL AND slithub_app.bot_id IS NULL AND "+notRevoked, user_model.UserTypeBot, cutoff).
			Cols("access_token.id", "access_token.uid", "access_token.name").Find(&rows); err != nil {
			return err
		}
		bots := map[int64]bool{}
		for _, t := range rows {
			if err := deleteBotToken(ctx, doer, t); err != nil {
				return fmt.Errorf("delete token %d: %w", t.ID, err)
			}
			bots[t.UID] = true
		}
		for id := range bots {
			deleteBot(ctx, doer, id)
		}
	}
	if err := deleteOrphanPlaceholders(ctx); err != nil {
		return err
	}
	if err := keyusage.DeleteOrphans(ctx); err != nil {
		return err
	}
	return slithub_credential_model.DeleteOrphans(ctx)
}

// deleteOrphanPlaceholders removes the placeholder accounts that nothing shows any more, with the names they hold
// (contract W19-CLEAN part B, BR-ORG-01-028); the user:delete event records each. A failed one is logged by ID only.
func deleteOrphanPlaceholders(ctx context.Context) error {
	ids, err := slithub_placeholder_model.OrphanAccounts(ctx)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if ctx.Err() != nil {
			return db.ErrCancelledf("slithub cleanup: placeholders") // cron shows this type as cancelled, not as an error
		}
		u, err := user_model.GetUserByID(ctx, id)
		if err == nil {
			err = user_service.DeleteUser(ctx, u, false)
		}
		if err != nil {
			log.Warn("slithub cleanup: placeholder %d kept: %v", id, err)
		}
	}
	return nil
}

// deleteBot deletes a bot that has no unrevoked token left; an error (such as owned repositories) skips it.
func deleteBot(ctx context.Context, doer *user_model.User, id int64) {
	left, err := db.GetEngine(ctx).Table("access_token").
		Join("LEFT", "slithub_token_record", "slithub_token_record.token_id = access_token.id").
		Where("access_token.uid = ? AND "+notRevoked, id).Count()
	if err != nil || left > 0 {
		return
	}
	bot, err := user_model.GetUserByID(ctx, id)
	if err != nil {
		log.Warn("slithub cleanup: load bot %d: %v", id, err)
		return
	}
	err = db.WithTx(ctx, func(ctx context.Context) error {
		if err := user_service.DeleteUser(ctx, bot, false); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionBotDelete, audit.ScopeSystem(), map[string]any{"user_id": bot.ID, "name": bot.Name}, nil)
	})
	if err != nil {
		log.Warn("slithub cleanup: bot %s kept: %v", bot.Name, err)
	}
}
