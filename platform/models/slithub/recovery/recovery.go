// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package recovery stores the setup record of the instance (shortcode, setup account, switched-off SSO sources) and
// the hashed recovery codes of the setup account (contract S46 section 3, BR-IAM-03-023).
package recovery

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"

	"gitea.dev/models/db"
	slithub_adminmode_model "gitea.dev/models/slithub/adminmode"
	"gitea.dev/models/slithub/erasure"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/auth/password/hash"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
)

// Shortcode widths of Reading (c): letters and digits, 3 to 8 (mirrors the column VARCHAR(8), A-50).
const (
	shortcodeMin = 3
	shortcodeMax = 8
)

var shortcodeRule = regexp.MustCompile(`^[a-z0-9]{3,8}$`)

// ErrSetupPassword refuses every password path of the setup account with the normal wrong-password result.
var ErrSetupPassword = util.NewInvalidArgumentErrorf("username or password incorrect")

// Setup is the one row of slithub_recovery_setup.
type Setup struct {
	ID               int64              `xorm:"pk autoincr"`
	Shortcode        string             `xorm:"VARCHAR(8) UNIQUE NOT NULL"`
	UserID           int64              `xorm:"INDEX NOT NULL"`
	CodesCreatedUnix timeutil.TimeStamp `xorm:"NOT NULL DEFAULT 0"`
	DisabledSources  string             `xorm:"TEXT NOT NULL DEFAULT ''"`
	CreatedUnix      timeutil.TimeStamp `xorm:"created"`
}

func (Setup) TableName() string { return "slithub_recovery_setup" }

// Code is a row of slithub_recovery_code; the code itself is never stored.
type Code struct {
	ID          int64              `xorm:"pk autoincr"`
	UserID      int64              `xorm:"INDEX NOT NULL"`
	Hash        string             `xorm:"TEXT NOT NULL"`
	Salt        string             `xorm:"VARCHAR(32) NOT NULL"`
	Algo        string             `xorm:"VARCHAR(255) NOT NULL"`
	UsedUnix    timeutil.TimeStamp `xorm:"NOT NULL DEFAULT 0"`
	CreatedUnix timeutil.TimeStamp `xorm:"created"`
}

func (Code) TableName() string { return "slithub_recovery_code" }

func init() {
	db.RegisterModel(new(Setup))
	db.RegisterModel(new(Code))
	// two names, one per table: the erasure test wants a cleaner named after each table with a user_id column
	erasure.RegisterCleaner("slithub_recovery_code", deleteCodes)
	erasure.RegisterCleaner("slithub_recovery_setup", clearSetupUser)
}

func deleteCodes(ctx context.Context, uid int64) (int64, error) {
	return db.GetEngine(ctx).Where("user_id = ?", uid).Delete(new(Code))
}

func clearSetupUser(ctx context.Context, uid int64) (int64, error) {
	return db.GetEngine(ctx).Where("user_id = ?", uid).Cols("user_id").Update(&Setup{UserID: 0})
}

// DeleteUserRows deletes the codes of uid and clears uid from the setup row (C2 cleaner, contract S46 3.1).
func DeleteUserRows(ctx context.Context, uid int64) (int64, error) {
	n, err := deleteCodes(ctx, uid)
	if err != nil {
		return n, err
	}
	m, err := clearSetupUser(ctx, uid)
	return n + m, err
}

// GetSetup returns the setup row or nil.
func GetSetup(ctx context.Context) (*Setup, error) {
	s := new(Setup)
	has, err := db.GetEngine(ctx).OrderBy("id").Get(s)
	if err != nil || !has {
		return nil, err
	}
	return s, nil
}

// InsertSetup inserts the setup row; nothing updates the shortcode afterwards (Reading (c)).
func InsertSetup(ctx context.Context, s *Setup) error {
	return db.Insert(ctx, s)
}

// IsSetupUser reports whether userID is the setup account. A read error is logged and answers true, so a failing
// database refuses rather than admits. shortcut: one primary-key read per check, cache when profiles show it.
func IsSetupUser(ctx context.Context, userID int64) bool {
	if userID <= 0 {
		return false
	}
	s, err := GetSetup(ctx)
	if err != nil {
		log.Error("slithub recovery: setup read: %v", err)
		return true
	}
	return s != nil && s.UserID == userID
}

// ReplaceCodes deletes every code of userID and stores the hashes of codes (Rule 4).
func ReplaceCodes(ctx context.Context, userID int64, codes []string) error {
	algo := hash.Parse(setting.PasswordHashAlgo)
	return db.WithTx(ctx, func(ctx context.Context) error {
		// The user row exists even when there are no code rows to lock.
		if err := slithub_adminmode_model.LockUser(ctx, userID); err != nil {
			return err
		}
		if _, err := db.GetEngine(ctx).Where("user_id = ?", userID).Delete(new(Code)); err != nil {
			return err
		}
		for _, c := range codes {
			salt, err := user_model.GetUserSalt()
			if err != nil {
				return err
			}
			h, err := algo.Hash(c, salt)
			if err != nil {
				return err
			}
			if err := db.Insert(ctx, &Code{UserID: userID, Hash: h, Salt: salt, Algo: algo.Specification}); err != nil {
				return err
			}
		}
		_, err := db.GetEngine(ctx).Where("user_id = ?", userID).Cols("codes_created_unix").Update(&Setup{CodesCreatedUnix: timeutil.TimeStampNow()})
		return err
	})
}

// UseCode marks the unused code of userID that matches code as used; false when none matches or a parallel use won.
func UseCode(ctx context.Context, userID int64, code string) (bool, error) {
	if code == "" {
		return false, nil
	}
	var rows []*Code
	if err := db.GetEngine(ctx).Where("user_id = ? AND used_unix = 0", userID).Find(&rows); err != nil {
		return false, err
	}
	for _, r := range rows {
		algo := hash.Parse(r.Algo)
		if algo == nil || !algo.VerifyPassword(code, r.Hash, r.Salt) {
			continue
		}
		n, err := db.GetEngine(ctx).Where("id = ? AND used_unix = 0", r.ID).Cols("used_unix").Update(&Code{UsedUnix: timeutil.TimeStampNow()})
		return n == 1, err
	}
	return false, nil
}

// CountUnused counts the unused codes of userID.
func CountUnused(ctx context.Context, userID int64) (int64, error) {
	return db.GetEngine(ctx).Where("user_id = ? AND used_unix = 0", userID).Count(new(Code))
}

// DisabledSourceIDs decodes the stored set of switched-off source IDs.
func (s *Setup) DisabledSourceIDs() []int64 {
	var ids []int64
	if s.DisabledSources != "" {
		if err := json.Unmarshal([]byte(s.DisabledSources), &ids); err != nil {
			log.Error("slithub recovery: disabled sources: %v", err)
		}
	}
	return ids
}

// SetDisabledSources stores ids as the set of switched-off sources (empty clears it).
func SetDisabledSources(ctx context.Context, ids []int64) error {
	val := ""
	if len(ids) > 0 {
		b, err := json.Marshal(ids)
		if err != nil {
			return err
		}
		val = string(b)
	}
	_, err := db.GetEngine(ctx).Where("id > 0").Cols("disabled_sources").Update(&Setup{DisabledSources: val})
	return err
}

// ValidShortcode checks the rule ^[a-z0-9]{3,8}$ on the lower-cased value.
func ValidShortcode(s string) bool {
	return shortcodeRule.MatchString(strings.ToLower(s))
}

// DeriveShortcode makes a shortcode from the application name: lower case, a-z and 0-9 only, cut to 8, padded with 0.
func DeriveShortcode(appName string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(appName) {
		if b.Len() == shortcodeMax {
			break
		}
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	s := b.String()
	for len(s) < shortcodeMin {
		s += "0"
	}
	return s
}
