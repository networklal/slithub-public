// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package erasure

import (
	"context"
	"fmt"
	"regexp"
	"sync"

	"gitea.dev/models/db"
	slithub_credential_model "gitea.dev/models/slithub/credential"
	"gitea.dev/models/slithub/keyusage"
	_ "gitea.dev/models/slithub/mirror"                                  // slithub: BR-REPO-03-029 (slithub_mirror_ssh, cleared below)
	slithub_oauthapproval_model "gitea.dev/models/slithub/oauthapproval" // slithub: BR-IAM-05-015
	_ "gitea.dev/models/slithub/policy"                                  // slithub_git_hook, cleared below: the table exists wherever a cleaner runs
	slithub_scim_model "gitea.dev/models/slithub/scim"
	"gitea.dev/models/slithub/serviceaccount"
	_ "gitea.dev/models/slithub/setting"                           // slithub_setting, cleared below
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce" // slithub: BR-IAM-03-007
	_ "gitea.dev/models/slithub/stream"                            // slithub_audit_stream_receiver, cleared below
	slithub_tokenscope_model "gitea.dev/models/slithub/tokenscope"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
)

// The credential model cannot import this package (models/auth imports it), so its cleaners are registered here (X4-29).
func init() {
	RegisterCleaner("slithub_token_expiry", slithub_credential_model.DeleteTokenExpiryRows)
	RegisterCleaner("slithub_key_expiry", slithub_credential_model.DeleteKeyExpiryRows)
	RegisterCleaner("slithub_token_record", slithub_credential_model.DeleteTokenRecordRows)
	RegisterCleaner("slithub_token_use", slithub_credential_model.DeleteTokenUseRows)
	RegisterCleaner("slithub_service_account", serviceaccount.DeleteRow)
	RegisterCleaner("slithub_key_usage", keyusage.DeleteRows)
	RegisterCleaner("slithub_user_class", slithub_userclass_model.DeleteRow)                 // slithub: BR-IAM-04-026
	RegisterCleaner("slithub_scim_mapping", slithub_scim_model.DeleteUserRows)               // slithub: BR-IAM-03-015
	RegisterCleaner("slithub_token_restriction", slithub_tokenscope_model.DeleteUserRows)    // slithub: BR-IAM-05-003
	RegisterCleaner("slithub_sso", slithub_ssoenforce_model.DeleteUserRows)                  // slithub: BR-IAM-03-007
	RegisterCleaner("slithub_oauth_app_request", slithub_oauthapproval_model.DeleteUserRows) // slithub: BR-IAM-05-015
	// Actor columns: the record stays, the account reference becomes 0 (X8-23, A-99, C2:26).
	RegisterActorColumn("slithub_git_hook", "updated_by")
	RegisterActorColumn("slithub_mirror_ssh", "accepted_by") // slithub: BR-REPO-03-029
	RegisterActorColumn("slithub_setting", "updated_by")
	RegisterActorColumn("slithub_audit_stream_receiver", "created_by")
	// slithub_org_repo_role.updated_by is registered by models/slithub/team, which imports this package.
	RegisterActorColumn("slithub_token_record", "revoked_by")
	RegisterActorColumn("slithub_service_account", "created_by")
	RegisterActorColumn("slithub_token_restriction", "created_by")  // slithub: BR-IAM-05-003
	RegisterActorColumn("slithub_resource_token", "created_by")     // slithub: BR-IAM-05-013
	RegisterActorColumn("slithub_sso_enforcement", "enforced_by")   // slithub: BR-IAM-03-007
	RegisterActorColumn("slithub_sso_authorization", "created_by")  // slithub: BR-IAM-03-007
	RegisterActorColumn("slithub_sso_removal", "removed_by")        // slithub: BR-IAM-03-007
	RegisterActorColumn("slithub_runner_auth", "created_by")        // slithub: BR-IAM-05-016
	RegisterActorColumn("slithub_oauth_app_approval", "decided_by") // slithub: BR-IAM-05-015
}

type cleaner struct {
	name string
	fn   func(ctx context.Context, userID int64) (int64, error)
}

var (
	cleanersMu sync.RWMutex
	cleaners   []cleaner
)

// RegisterCleaner adds a function that deletes a slithub table's rows of an account; call it at init (C2 4.4).
func RegisterCleaner(name string, fn func(ctx context.Context, userID int64) (int64, error)) {
	cleanersMu.Lock()
	defer cleanersMu.Unlock()
	cleaners = append(cleaners, cleaner{name, fn})
}

// actorIdent is the form of a table or column name that RegisterActorColumn puts into SQL (X9-08).
var actorIdent = regexp.MustCompile("^[a-z_]+$")

// RegisterActorColumn registers the cleaner "<table>.<column>" that sets the column to 0 where it holds the
// account; table and column are code constants, never input, and it panics unless both match ^[a-z_]+$.
func RegisterActorColumn(table, column string) {
	if !actorIdent.MatchString(table) || !actorIdent.MatchString(column) {
		panic(fmt.Sprintf("erasure: invalid actor column %s.%s", table, column))
	}
	RegisterCleaner(table+"."+column, func(ctx context.Context, userID int64) (int64, error) {
		res, err := db.GetEngine(ctx).Exec("UPDATE "+table+" SET "+column+" = 0 WHERE "+column+" = ?", userID)
		if err != nil {
			return 0, err
		}
		return res.RowsAffected()
	})
}

// CleanerNames lists the registered cleaners in order.
func CleanerNames() []string {
	cleanersMu.RLock()
	defer cleanersMu.RUnlock()
	names := make([]string, len(cleaners))
	for i, c := range cleaners {
		names[i] = c.name
	}
	return names
}

// RunCleaners runs every registered cleaner for the account and returns the rows each removed.
func RunCleaners(ctx context.Context, userID int64) (map[string]int64, error) {
	cleanersMu.RLock()
	list := append([]cleaner(nil), cleaners...)
	cleanersMu.RUnlock()
	out := make(map[string]int64, len(list))
	for _, c := range list {
		n, err := c.fn(ctx, userID)
		if err != nil {
			return out, fmt.Errorf("cleaner %s: %w", c.name, err)
		}
		out[c.name] = n
	}
	return out, nil
}
