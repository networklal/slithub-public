// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package ssoenforce stores SSO enforcement (contract S33 section 3, BR-IAM-03-005, -007, -008): the enforcing
// units, the SSO sessions of SAML sign-ins, the credential authorizations and the removal records of enforcement.
package ssoenforce

import (
	"context"
	"encoding/json"
	"sync"
	"sync/atomic"

	"gitea.dev/models/db"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"

	"xorm.io/builder"
)

// Credential kinds of an authorization.
const (
	KindToken  = "token"
	KindSSHKey = "ssh_key"
)

// Enforcement is a row of slithub_sso_enforcement; OwnerID 0 is the instance.
type Enforcement struct {
	OwnerID      int64 `xorm:"pk"`
	EnforcedBy   int64 `xorm:"NOT NULL DEFAULT 0"`
	EnforcedUnix int64 `xorm:"NOT NULL"`
}

func (Enforcement) TableName() string { return "slithub_sso_enforcement" }

// Session is a row of slithub_sso_session.
type Session struct {
	ID          int64 `xorm:"pk autoincr"`
	UserID      int64 `xorm:"NOT NULL UNIQUE(user_source)"`
	SourceID    int64 `xorm:"NOT NULL UNIQUE(user_source)"`
	ExpiresUnix int64 `xorm:"NOT NULL"`
	CreatedUnix int64 `xorm:"NOT NULL"`
}

func (Session) TableName() string { return "slithub_sso_session" }

// Authorization is a row of slithub_sso_authorization.
type Authorization struct {
	ID           int64  `xorm:"pk autoincr"`
	OwnerID      int64  `xorm:"NOT NULL UNIQUE(owner_kind_cred)"`
	UserID       int64  `xorm:"NOT NULL INDEX"`
	Kind         string `xorm:"VARCHAR(16) NOT NULL UNIQUE(owner_kind_cred)"`
	CredentialID int64  `xorm:"NOT NULL UNIQUE(owner_kind_cred)"`
	CreatedBy    int64  `xorm:"NOT NULL"`
	CreatedUnix  int64  `xorm:"NOT NULL"`
}

func (Authorization) TableName() string { return "slithub_sso_authorization" }

// Removal is a row of slithub_sso_removal.
type Removal struct {
	ID          int64  `xorm:"pk autoincr"`
	OwnerID     int64  `xorm:"NOT NULL UNIQUE(owner_user)"`
	UserID      int64  `xorm:"NOT NULL UNIQUE(owner_user)"`
	TeamIDs     string `xorm:"'team_ids' TEXT NOT NULL"`
	RemovedBy   int64  `xorm:"NOT NULL DEFAULT 0"`
	RemovedUnix int64  `xorm:"NOT NULL"`
}

func (Removal) TableName() string { return "slithub_sso_removal" }

// Teams decodes TeamIDs.
func (r *Removal) Teams() []int64 {
	var ids []int64
	_ = json.Unmarshal([]byte(r.TeamIDs), &ids)
	return ids
}

func init() {
	db.RegisterModel(new(Enforcement))
	db.RegisterModel(new(Session))
	db.RegisterModel(new(Authorization))
	db.RegisterModel(new(Removal))
}

// enforcedCount caches the number of enforcement rows; -1 means not loaded. cacheGen counts resets: a load
// stores its count only if no reset ran since it read the generation, so a count read before a commit can never
// land after the reset that follows the commit (fail closed).
// shortcut: one process; a shared cache when slithub runs replicas
var (
	enforcedCount atomic.Int64
	cacheMu       sync.Mutex
	cacheGen      uint64
)

func init() { enforcedCount.Store(-1) }

// ResetCache forgets the cached count. Callers reset after the transaction of an enforcement write commits.
func ResetCache() {
	cacheMu.Lock()
	cacheGen++
	enforcedCount.Store(-1)
	cacheMu.Unlock()
}

func cacheGeneration() uint64 {
	cacheMu.Lock()
	defer cacheMu.Unlock()
	return cacheGen
}

// storeCount caches n unless a reset ran after gen was read.
func storeCount(gen uint64, n int64) {
	cacheMu.Lock()
	if cacheGen == gen {
		enforcedCount.Store(n)
	}
	cacheMu.Unlock()
}

// AnyEnforced reports whether any enforcement row exists; a lookup error answers true (fail closed).
func AnyEnforced(ctx context.Context) bool {
	if n := enforcedCount.Load(); n >= 0 {
		return n > 0
	}
	gen := cacheGeneration()
	n, err := db.GetEngine(ctx).Count(new(Enforcement))
	if err != nil {
		return true
	}
	storeCount(gen, n)
	return n > 0
}

// GetEnforcement returns the row of ownerID, nil without one.
func GetEnforcement(ctx context.Context, ownerID int64) (*Enforcement, error) {
	e := &Enforcement{}
	has, err := db.GetEngine(ctx).Where("owner_id = ?", ownerID).Get(e)
	if err != nil || !has {
		return nil, err
	}
	return e, nil
}

// EnforcingUnits returns the rows of the given owners (0 the instance).
func EnforcingUnits(ctx context.Context, ownerIDs []int64) ([]*Enforcement, error) {
	var rows []*Enforcement
	if len(ownerIDs) == 0 {
		return rows, nil
	}
	return rows, db.GetEngine(ctx).In("owner_id", ownerIDs).Asc("owner_id").Find(&rows)
}

// ListEnforcements returns every enforcement row.
func ListEnforcements(ctx context.Context) ([]*Enforcement, error) {
	var rows []*Enforcement
	return rows, db.GetEngine(ctx).Asc("owner_id").Find(&rows)
}

// InsertEnforcement stores the row of ownerID unless one exists; the caller calls ResetCache after commit.
func InsertEnforcement(ctx context.Context, ownerID, doerID int64) error {
	if e, err := GetEnforcement(ctx, ownerID); err != nil || e != nil {
		return err
	}
	_, err := db.GetEngine(ctx).Insert(&Enforcement{OwnerID: ownerID, EnforcedBy: doerID, EnforcedUnix: int64(timeutil.TimeStampNow())})
	return err
}

// DeleteEnforcement removes the row of ownerID and every credential authorization for it (contract X13 4.10); the
// caller calls ResetCache after commit.
func DeleteEnforcement(ctx context.Context, ownerID int64) error {
	if _, err := db.GetEngine(ctx).Where("owner_id = ?", ownerID).Delete(new(Enforcement)); err != nil {
		return err
	}
	_, err := db.GetEngine(ctx).Where("owner_id = ?", ownerID).Delete(new(Authorization))
	return err
}

// UpsertSession records an SSO sign-in of userID through sourceID that ends at expires.
func UpsertSession(ctx context.Context, userID, sourceID, expires int64) error {
	now := int64(timeutil.TimeStampNow())
	n, err := db.GetEngine(ctx).Where("user_id = ? AND source_id = ?", userID, sourceID).Cols("expires_unix", "created_unix").
		Update(&Session{ExpiresUnix: expires, CreatedUnix: now})
	if err != nil || n > 0 {
		return err
	}
	_, err = db.GetEngine(ctx).Insert(&Session{UserID: userID, SourceID: sourceID, ExpiresUnix: expires, CreatedUnix: now})
	return err
}

// DeleteSession removes the session row of userID for sourceID.
func DeleteSession(ctx context.Context, userID, sourceID int64) error {
	_, err := db.GetEngine(ctx).Where("user_id = ? AND source_id = ?", userID, sourceID).Delete(new(Session))
	return err
}

// ActiveSession reports whether userID has an unexpired session for one of sourceIDs created at or after after.
func ActiveSession(ctx context.Context, userID int64, sourceIDs []int64, after int64) (bool, error) {
	if len(sourceIDs) == 0 {
		return false, nil
	}
	return db.GetEngine(ctx).Where(builder.Eq{"user_id": userID}.And(builder.In("source_id", sourceIDs),
		builder.Gt{"expires_unix": int64(timeutil.TimeStampNow())}, builder.Gte{"created_unix": after})).Exist(new(Session))
}

// IsAuthorized reports whether the credential is authorized for ownerID.
func IsAuthorized(ctx context.Context, ownerID int64, kind string, id int64) (bool, error) {
	return db.GetEngine(ctx).Where("owner_id = ? AND kind = ? AND credential_id = ?", ownerID, kind, id).Exist(new(Authorization))
}

// InsertAuthorization stores an authorization; a duplicate is a no-op that answers false. A credential revoked for
// the unit, an ancestor or the instance is refused (contract S41 4.3, BR-IAM-06-029).
func InsertAuthorization(ctx context.Context, a *Authorization) (bool, error) {
	owners := append([]int64{0, a.OwnerID}, grouptree.Ancestors(a.OwnerID)...)
	rev, err := FindRevocation(ctx, owners, a.Kind, a.CredentialID, "")
	if err != nil {
		return false, err
	}
	if rev == nil && a.Kind == KindSSHKey { // a re-added key matches by fingerprint; looked up only when keys were revoked
		if rev, err = findKeyByFingerprint(ctx, owners, a.CredentialID); err != nil {
			return false, err
		}
	}
	if rev != nil {
		return false, util.NewPermissionDeniedErrorf("sso: rule sso_revoked: this credential was revoked for %s and cannot be authorized again", ownerName(ctx, rev.OwnerID))
	}
	has, err := IsAuthorized(ctx, a.OwnerID, a.Kind, a.CredentialID)
	if err != nil || has {
		return false, err
	}
	if a.CreatedUnix == 0 {
		a.CreatedUnix = int64(timeutil.TimeStampNow())
	}
	_, err = db.GetEngine(ctx).Insert(a)
	return err == nil, err
}

// DeleteAuthorization removes the authorization of userID's credential for ownerID.
func DeleteAuthorization(ctx context.Context, ownerID int64, kind string, credentialID, userID int64) (int64, error) {
	return db.GetEngine(ctx).Where("owner_id = ? AND kind = ? AND credential_id = ? AND user_id = ?", ownerID, kind, credentialID, userID).
		Delete(new(Authorization))
}

// DeleteUserAuthorizations removes every authorization of userID for ownerID (contract X13 4.10).
func DeleteUserAuthorizations(ctx context.Context, userID, ownerID int64) (int64, error) {
	return db.GetEngine(ctx).Where("user_id = ? AND owner_id = ?", userID, ownerID).Delete(new(Authorization))
}

// ListAuthorizationsPage returns one page of the authorizations of userID for ownerID and their total (contract X13 4.16).
func ListAuthorizationsPage(ctx context.Context, userID, ownerID int64, opts db.ListOptions) ([]*Authorization, int64, error) {
	sess := db.GetEngine(ctx).Where("user_id = ? AND owner_id = ?", userID, ownerID).Asc("id")
	db.SetSessionPagination(sess, &opts)
	var rows []*Authorization
	total, err := sess.FindAndCount(&rows)
	return rows, total, err
}

// ListAuthorizations returns the authorizations of userID.
func ListAuthorizations(ctx context.Context, userID int64) ([]*Authorization, error) {
	var rows []*Authorization
	return rows, db.GetEngine(ctx).Where("user_id = ?", userID).Asc("id").Find(&rows)
}

// InsertRemoval records that userID was removed from ownerID with teamIDs; an older row of the pair is replaced.
func InsertRemoval(ctx context.Context, ownerID, userID int64, teamIDs []int64, doerID int64) error {
	if teamIDs == nil {
		teamIDs = []int64{}
	}
	b, err := json.Marshal(teamIDs)
	if err != nil {
		return err
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		if _, err := db.GetEngine(ctx).Where("owner_id = ? AND user_id = ?", ownerID, userID).Delete(new(Removal)); err != nil {
			return err
		}
		_, err := db.GetEngine(ctx).Insert(&Removal{OwnerID: ownerID, UserID: userID, TeamIDs: string(b), RemovedBy: doerID, RemovedUnix: int64(timeutil.TimeStampNow())})
		return err
	})
}

// TakeRemoval selects and deletes the removal row of userID in ownerID in one transaction; nil without one.
func TakeRemoval(ctx context.Context, ownerID, userID int64) (*Removal, error) {
	var r *Removal
	err := db.WithTx(ctx, func(ctx context.Context) error {
		row := &Removal{}
		has, err := db.GetEngine(ctx).Where("owner_id = ? AND user_id = ?", ownerID, userID).Get(row)
		if err != nil || !has {
			return err
		}
		if _, err := db.GetEngine(ctx).Where("id = ?", row.ID).Delete(new(Removal)); err != nil {
			return err
		}
		r = row
		return nil
	})
	return r, err
}

// DeleteUserRows removes the session, authorization, removal and revocation rows of userID and clears userID as
// the actor of other revocations (erasure cleaner slithub_sso, A-99).
func DeleteUserRows(ctx context.Context, userID int64) (int64, error) {
	var total int64
	for _, bean := range []any{new(Session), new(Authorization), new(Removal), new(Revocation)} {
		n, err := db.GetEngine(ctx).Where("user_id = ?", userID).Delete(bean)
		if err != nil {
			return total, err
		}
		total += n
	}
	_, err := db.GetEngine(ctx).Where("revoked_by = ?", userID).Cols("revoked_by").Update(&Revocation{RevokedBy: 0})
	return total, err
}
