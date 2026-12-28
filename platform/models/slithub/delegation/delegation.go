// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package delegation stores the grants that let an organisation service account act for members and the members'
// consents (contract S40 section 3, BR-GOV-02-008).
package delegation

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/models/slithub/erasure"
	"gitea.dev/modules/timeutil"
)

// Grant lets the org-level service account ServiceAccountID act for consenting members of OrgID.
type Grant struct {
	ServiceAccountID int64              `xorm:"pk"`
	OrgID            int64              `xorm:"INDEX NOT NULL"`
	GrantedBy        int64              `xorm:"NOT NULL"`
	CreatedUnix      timeutil.TimeStamp `xorm:"NOT NULL"`
}

func (Grant) TableName() string { return "slithub_delegation_grant" }

// Consent lets the service accounts with a grant of OrgID act for UserID.
type Consent struct {
	UserID      int64              `xorm:"pk"`
	OrgID       int64              `xorm:"pk"`
	CreatedUnix timeutil.TimeStamp `xorm:"NOT NULL"`
}

func (Consent) TableName() string { return "slithub_delegation_consent" }

func init() {
	db.RegisterModel(new(Grant))
	db.RegisterModel(new(Consent))
	erasure.RegisterCleaner("slithub_delegation", DeleteUserRows)
}

// GetGrant returns the grant of saID, or nil.
func GetGrant(ctx context.Context, saID int64) (*Grant, error) {
	g := &Grant{}
	has, err := db.GetEngine(ctx).Where("service_account_id = ?", saID).Get(g)
	if err != nil || !has {
		return nil, err
	}
	return g, nil
}

// SetGrant stores g, replacing an existing grant of the account.
func SetGrant(ctx context.Context, g *Grant) error {
	if err := DeleteGrant(ctx, g.ServiceAccountID); err != nil {
		return err
	}
	return db.Insert(ctx, g)
}

// DeleteGrant removes the grant of saID.
func DeleteGrant(ctx context.Context, saID int64) error {
	_, err := db.GetEngine(ctx).Where("service_account_id = ?", saID).Delete(new(Grant))
	return err
}

// HasConsent reports whether userID consented for orgID.
func HasConsent(ctx context.Context, userID, orgID int64) (bool, error) {
	return db.GetEngine(ctx).Where("user_id = ? AND org_id = ?", userID, orgID).Exist(new(Consent))
}

// SetConsent stores the consent of userID for orgID; an existing consent stays.
func SetConsent(ctx context.Context, userID, orgID int64) error {
	if ok, err := HasConsent(ctx, userID, orgID); err != nil || ok {
		return err
	}
	return db.Insert(ctx, &Consent{UserID: userID, OrgID: orgID, CreatedUnix: timeutil.TimeStampNow()})
}

// DeleteConsent removes the consent of userID for orgID.
func DeleteConsent(ctx context.Context, userID, orgID int64) error {
	_, err := db.GetEngine(ctx).Where("user_id = ? AND org_id = ?", userID, orgID).Delete(new(Consent))
	return err
}

// ListConsents returns a page of the consents of userID ordered by organisation name, and the total count.
func ListConsents(ctx context.Context, userID int64, opts db.ListOptions) ([]*Consent, int64, error) {
	total, err := db.GetEngine(ctx).Where("user_id = ?", userID).Count(new(Consent))
	if err != nil {
		return nil, 0, err
	}
	sess := db.GetEngine(ctx).Table("slithub_delegation_consent").Select("slithub_delegation_consent.*").
		Join("INNER", "`user`", "`user`.id = slithub_delegation_consent.org_id").
		Where("slithub_delegation_consent.user_id = ?", userID).Asc("`user`.lower_name")
	if opts.PageSize > 0 {
		db.SetSessionPagination(sess, &opts)
	}
	var cs []*Consent
	return cs, total, sess.Find(&cs)
}

// DeleteUserRows deletes the consents of userID and the grant of the account userID, and clears granted_by (A-99).
func DeleteUserRows(ctx context.Context, userID int64) (int64, error) {
	n, err := db.GetEngine(ctx).Where("user_id = ?", userID).Delete(new(Consent))
	if err != nil {
		return n, err
	}
	m, err := db.GetEngine(ctx).Where("service_account_id = ?", userID).Delete(new(Grant))
	if err != nil {
		return n + m, err
	}
	k, err := db.GetEngine(ctx).Exec("UPDATE slithub_delegation_grant SET granted_by = 0 WHERE granted_by = ?", userID)
	if err != nil {
		return n + m, err
	}
	c, _ := k.RowsAffected()
	return n + m + c, nil
}
