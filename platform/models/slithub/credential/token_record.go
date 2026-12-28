// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package credential

import (
	"context"
	"strings"

	"gitea.dev/models/db"
	_ "gitea.dev/models/slithub/serviceaccount" // registers slithub_service_account, which TokenStates joins
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/netaddr"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/timeutil"
)

func init() {
	db.RegisterModel(new(TokenRecord))
	db.RegisterModel(new(TokenUse))
}

// Revocation reasons stored in slithub_token_record.revoke_reason (contract S15 section 3).
const (
	RevokeReasonOwner       = "owner"
	RevokeReasonAdmin       = "admin"
	RevokeReasonMaxLifetime = "max_lifetime"
)

// credentialAccessToken is the kind services/auth records for a token-authenticated request.
const credentialAccessToken = "access-token"

// secondsPerDay converts a lifetime cap in days (unit constant, A-50).
const secondsPerDay = 24 * 3600

var instance = registry.Scope{Kind: registry.ScopeInstance}

// TokenRecord is the kept record of an access token: its description and its revocation (side table of access_token.id).
type TokenRecord struct {
	TokenID      int64              `xorm:"pk"`
	Description  string             `xorm:"VARCHAR(255) NOT NULL DEFAULT ''"`
	RevokedUnix  timeutil.TimeStamp `xorm:"INDEX NOT NULL DEFAULT 0"`
	RevokedBy    int64              `xorm:"NOT NULL DEFAULT 0"`
	RevokeReason string             `xorm:"VARCHAR(32) NOT NULL DEFAULT ''"`
}

func (TokenRecord) TableName() string { return "slithub_token_record" }

// TokenUse is one recent source address of an access token (BR-IAM-05-002 #4).
type TokenUse struct {
	ID       int64              `xorm:"pk autoincr"`
	TokenID  int64              `xorm:"UNIQUE(ti) INDEX NOT NULL"`
	IP       string             `xorm:"UNIQUE(ti) VARCHAR(64) NOT NULL"`
	UsedUnix timeutil.TimeStamp `xorm:"NOT NULL"`
}

func (TokenUse) TableName() string { return "slithub_token_use" }

// TokenState is what the slithub layer knows about one access token.
type TokenState struct {
	ID             int64
	CreatedUnix    int64
	ExpiresUnix    int64 // 0: no expiry
	RevokedUnix    int64 // 0: not revoked
	Description    string
	ServiceAccount int64 // the owner's user ID when it has a slithub_service_account row, else 0
	OrgID          int64
}

// Blocked reports a token whose lifetime exceeds the cap of its type (BR-IAM-05-007 #2); a token without expiry never is.
func (s *TokenState) Blocked() bool {
	if s.ExpiresUnix == 0 {
		return false
	}
	var capDays int64
	if s.ServiceAccount != 0 {
		capDays = SACapDays(s.OrgID)
	} else {
		capDays = registry.Int(registry.KeyTokenMaxLifetimeDays, instance)
	}
	return capDays > 0 && s.ExpiresUnix-s.CreatedUnix > capDays*secondsPerDay
}

// Expired reports a token whose expiry passed.
func (s *TokenState) Expired() bool {
	return s.ExpiresUnix != 0 && s.ExpiresUnix <= int64(timeutil.TimeStampNow())
}

// Usable is false for a revoked, expired or blocked token.
func (s *TokenState) Usable() bool {
	return s.RevokedUnix == 0 && !s.Expired() && !s.Blocked()
}

// SACapDays is the effective service-account token cap for an account of orgID: the smallest value above 0 of the
// instance value and the value at the organisation scope; 0 is no cap (contract S15 section 2).
func SACapDays(orgID int64) int64 {
	inst := registry.Int(registry.KeyTokenSAMaxLifetimeDays, instance)
	if orgID == 0 {
		return inst
	}
	org := registry.Int(registry.KeyTokenSAMaxLifetimeDays, registry.Scope{Kind: registry.ScopeOrg, ID: orgID, OrgID: orgID, Groups: grouptree.Ancestors(orgID)})
	return MinCap(inst, org)
}

// MinCap is the smallest of a and b that is above 0, or 0 when neither is.
func MinCap(a, b int64) int64 {
	switch {
	case a <= 0:
		return max(b, 0)
	case b <= 0 || a < b:
		return a
	default:
		return b
	}
}

const tokenStateSQL = "SELECT access_token.id, access_token.created_unix, " +
	"COALESCE(e.expires_unix, 0) AS expires_unix, COALESCE(r.revoked_unix, 0) AS revoked_unix, " +
	"COALESCE(r.description, '') AS description, COALESCE(s.user_id, 0) AS service_account, COALESCE(s.org_id, 0) AS org_id " +
	"FROM access_token " +
	"LEFT JOIN slithub_token_expiry e ON e.token_id = access_token.id " +
	"LEFT JOIN slithub_token_record r ON r.token_id = access_token.id " +
	"LEFT JOIN slithub_service_account s ON s.user_id = access_token.uid "

// TokenStates loads the state of the given tokens, keyed by token ID.
func TokenStates(ctx context.Context, ids []int64) (map[int64]*TokenState, error) {
	out := make(map[int64]*TokenState, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	marks := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
	var rows []*TokenState
	if err := db.GetEngine(ctx).SQL(tokenStateSQL+"WHERE access_token.id IN ("+marks+")", args...).Find(&rows); err != nil {
		return nil, err
	}
	for _, r := range rows {
		out[r.ID] = r
	}
	return out, nil
}

// TokenUsable is false when the token is revoked, expired or blocked; a lookup error or a missing token is false too
// (fail closed). models/auth calls it for every token authentication (BR-IAM-05-005, -007).
func TokenUsable(ctx context.Context, tokenID int64) bool {
	if registry.Bool(registry.KeyTokenAuthDisabled, instance) { // BR-IAM-05-008 #3: one switch disables every access token
		return false
	}
	states, err := TokenStates(ctx, []int64{tokenID})
	if err != nil {
		log.Error("slithub TokenUsable %d: %v", tokenID, err)
		return false
	}
	s, ok := states[tokenID]
	return ok && s.Usable()
}

// GetTokenRecord returns the record of a token, or a zero record with only TokenID set.
func GetTokenRecord(ctx context.Context, tokenID int64) (*TokenRecord, error) {
	r := &TokenRecord{}
	has, err := db.GetEngine(ctx).Where("token_id = ?", tokenID).Get(r)
	if err != nil {
		return nil, err
	}
	if !has {
		return &TokenRecord{TokenID: tokenID}, nil
	}
	return r, nil
}

// SaveTokenRecord inserts or updates the record of r.TokenID.
func SaveTokenRecord(ctx context.Context, r *TokenRecord) error {
	n, err := db.GetEngine(ctx).Where("token_id = ?", r.TokenID).Count(new(TokenRecord))
	if err != nil {
		return err
	}
	if n == 0 {
		return db.Insert(ctx, r)
	}
	_, err = db.GetEngine(ctx).Where("token_id = ?", r.TokenID).AllCols().Update(r)
	return err
}

// RecentIPs returns the stored source addresses per token, newest first, at most token.recent_ip_count each.
func RecentIPs(ctx context.Context, ids []int64) (map[int64][]string, error) {
	out := map[int64][]string{}
	if len(ids) == 0 {
		return out, nil
	}
	var rows []*TokenUse
	if err := db.GetEngine(ctx).In("token_id", ids).Desc("used_unix", "id").Find(&rows); err != nil {
		return nil, err
	}
	limit := int(registry.Int(registry.KeyTokenRecentIPCount, instance))
	for _, r := range rows {
		if len(out[r.TokenID]) < limit {
			out[r.TokenID] = append(out[r.TokenID], r.IP)
		}
	}
	return out, nil
}

// LastUsed returns the newest stored use time per token.
func LastUsed(ctx context.Context, ids []int64) (map[int64]timeutil.TimeStamp, error) {
	out := map[int64]timeutil.TimeStamp{}
	if len(ids) == 0 {
		return out, nil
	}
	var rows []struct {
		TokenID  int64
		UsedUnix int64
	}
	if err := db.GetEngine(ctx).Table("slithub_token_use").In("token_id", ids).GroupBy("token_id").
		Select("token_id, MAX(used_unix) AS used_unix").Find(&rows); err != nil {
		return nil, err
	}
	for _, r := range rows {
		out[r.TokenID] = timeutil.TimeStamp(r.UsedUnix)
	}
	return out, nil
}

type remoteAddrContext interface {
	context.Context
	RemoteAddr() string
}

// NoteCredentialUse stores the source address of a token-authenticated request (BR-IAM-05-002 #4); other kinds and
// stores without a request are skipped, errors are logged and never returned.
func NoteCredentialUse(store any, kind string, id int64) {
	if kind != credentialAccessToken {
		return
	}
	c, ok := store.(remoteAddrContext)
	if !ok {
		return
	}
	addr := c.RemoteAddr()
	host := netaddr.Host(addr)
	if host == "" {
		return
	}
	if err := noteUse(c, id, host, timeutil.TimeStampNow()); err != nil {
		log.Error("slithub NoteCredentialUse %d: %v", id, err)
	}
}

func noteUse(ctx context.Context, tokenID int64, ip string, now timeutil.TimeStamp) error {
	refresh := timeutil.TimeStamp(registry.Int(registry.KeyTokenIPRefreshSeconds, instance))
	row := &TokenUse{}
	has, err := db.GetEngine(ctx).Where("token_id = ? AND ip = ?", tokenID, ip).Get(row)
	if err != nil {
		return err
	}
	if has {
		if now-row.UsedUnix < refresh {
			return nil
		}
		if _, err := db.GetEngine(ctx).Where("id = ?", row.ID).Cols("used_unix").Update(&TokenUse{UsedUnix: now}); err != nil {
			return err
		}
	} else if err := db.Insert(ctx, &TokenUse{TokenID: tokenID, IP: ip, UsedUnix: now}); err != nil {
		return err
	}
	keep := int(registry.Int(registry.KeyTokenRecentIPCount, instance))
	var ids []int64
	if err := db.GetEngine(ctx).Table("slithub_token_use").Where("token_id = ?", tokenID).Desc("used_unix", "id").Cols("id").Find(&ids); err != nil {
		return err
	}
	if len(ids) <= keep {
		return nil
	}
	_, err = db.GetEngine(ctx).In("id", ids[keep:]).Delete(new(TokenUse))
	return err
}
