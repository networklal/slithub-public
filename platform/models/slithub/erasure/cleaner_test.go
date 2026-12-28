// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package erasure_test

import (
	"maps"
	"slices"
	"strings"
	"testing"

	asymkey_model "gitea.dev/models/asymkey"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/perm"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	_ "gitea.dev/models/slithub/conversation" // slithub: BR-COLLAB-02-001
	slithub_credential_model "gitea.dev/models/slithub/credential"
	slithub_delegation_model "gitea.dev/models/slithub/delegation"
	erasure_model "gitea.dev/models/slithub/erasure"
	_ "gitea.dev/models/slithub/group"
	slithub_identity_model "gitea.dev/models/slithub/identity"
	"gitea.dev/models/slithub/lfsuser" // slithub: BR-REPO-07-002
	_ "gitea.dev/models/slithub/mergerule"
	slithub_policy_model "gitea.dev/models/slithub/policy"
	_ "gitea.dev/models/slithub/repodeletion"
	slithub_runner_model "gitea.dev/models/slithub/runner" // slithub_runner_auth, cleaned at cleaner.go:51; linked so the table exists in the test database
	"gitea.dev/models/slithub/serviceaccount"
	slithub_setting_model "gitea.dev/models/slithub/setting"
	slithub_signin_model "gitea.dev/models/slithub/signin"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	slithub_stream_model "gitea.dev/models/slithub/stream"
	slithub_team_model "gitea.dev/models/slithub/team"
	slithub_tokenscope_model "gitea.dev/models/slithub/tokenscope"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/timeutil"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// exempt are the slithub tables with a user_id column whose rows outlive the account, each with its reason.
var exempt = []string{
	"slithub_erasure",           // C2: the request record is kept (the person's identifiers are pseudonymised)
	"slithub_deleted_bot_email", // BR-ADMIN-01-021: the address of a deleted bot keeps mapping its commits to Ghost
}

// groupCleaner (A-183 (4b)) names the slithub tables whose rows a cleaner registered under a group label removes;
// the guard accepts such a table only with its label and a case in TestCleanersRemovePerTable.
var groupCleaner = map[string]string{
	"slithub_sso_session": "slithub_sso", "slithub_sso_authorization": "slithub_sso",
	"slithub_sso_removal": "slithub_sso", "slithub_sso_revocation": "slithub_sso",
	"slithub_delegation_consent": "slithub_delegation", "slithub_delegation_grant": "slithub_delegation",
	"slithub_resource_token": "slithub_token_restriction",
}

// perTableCase is the behaviour case of a groupCleaner table: the column of the subject's own row and its actor columns.
type perTableCase struct {
	own    string
	actors []string
}

// perTableCases (A-183 (4b)): one case per groupCleaner table, checked by TestCleanersRemovePerTable.
var perTableCases = map[string]perTableCase{
	"slithub_sso_session":        {own: "user_id"},                                            // ssoenforce.go:305-306
	"slithub_sso_authorization":  {own: "user_id", actors: []string{"created_by"}},            // ssoenforce.go:305-306, cleaner.go:49
	"slithub_sso_removal":        {own: "user_id", actors: []string{"removed_by"}},            // ssoenforce.go:305-306, cleaner.go:50
	"slithub_sso_revocation":     {own: "user_id", actors: []string{"revoked_by"}},            // ssoenforce.go:305-306, :312
	"slithub_delegation_consent": {own: "user_id"},                                            // delegation.go:102
	"slithub_delegation_grant":   {own: "service_account_id", actors: []string{"granted_by"}}, // delegation.go:106, :110
	"slithub_resource_token":     {own: "user_id", actors: []string{"created_by"}},            // restriction.go:113, cleaner.go:47
}

// TestCleanerRegisteredForEverySlithubUserTable (X4-29, A-52 c, X8-23) covers uid and created_by columns: every
// slithub table with a user_id or uid column has a cleaner of its name, every column ending in _by a cleaner named
// <table>.<column> or <table> (requester_id of S16 too, A-103 candidate); the two expiry side tables of tokens and keys have their cleaners; RunCleaners
// leaves none of a user's rows and no actor column holding the account. A table of groupCleaner passes by its label and its behaviour case (A-183 (4b)).
func TestCleanerRegisteredForEverySlithubUserTable(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	tables, err := unittest.GetXORMEngine().DBMetas()
	require.NoError(t, err)
	names := erasure_model.CleanerNames()
	for _, w := range []string{"slithub_token_expiry", "slithub_key_expiry"} {
		assert.Contains(t, names, w, "cleaner for %s", w)
	}
	for _, tb := range tables {
		if !strings.HasPrefix(tb.Name, "slithub_") || slices.Contains(exempt, tb.Name) {
			continue
		}
		if label, ok := groupCleaner[tb.Name]; ok {
			assert.Contains(t, names, label, "group cleaner %s for %s", label, tb.Name)
			assert.Contains(t, perTableCases, tb.Name, "behaviour case for %s in TestCleanersRemovePerTable", tb.Name)
			continue
		}
		if tb.GetColumn("user_id") != nil || tb.GetColumn("uid") != nil {
			assert.Contains(t, names, tb.Name, "cleaner for %s", tb.Name)
		}
		for _, col := range tb.Columns() {
			if strings.HasSuffix(col.Name, "_by") || col.Name == "requester_id" {
				assert.True(t, slices.Contains(names, tb.Name+"."+col.Name) || slices.Contains(names, tb.Name), "cleaner for %s.%s", tb.Name, col.Name)
			}
		}
	}

	ctx := t.Context()
	const uid = 2
	tok := &auth_model.AccessToken{UID: uid, Name: "cleaner-test"}
	require.NoError(t, auth_model.NewAccessToken(ctx, tok))
	key := &asymkey_model.PublicKey{OwnerID: uid, Name: "cleaner-test", Fingerprint: "SHA256:cleaner-test", Content: "ssh-ed25519 AAAA cleaner-test", Mode: 2, Type: asymkey_model.KeyTypeUser}
	require.NoError(t, db.Insert(ctx, key))
	now := timeutil.TimeStampNow()
	for _, bean := range []any{
		&slithub_identity_model.PendingSignup{UserID: uid, HeldUnix: now},
		&slithub_identity_model.GitSession{UserID: uid, VerifiedUnix: now},
		&slithub_identity_model.DeletedBotEmail{LowerEmail: "cleaner-bot@example.com", UserID: uid, DeletedUnix: now},
		&slithub_credential_model.TokenExpiry{TokenID: tok.ID, ExpiresUnix: now},
		&slithub_credential_model.KeyExpiry{KeyID: key.ID, ExpiresUnix: now},
		&slithub_signin_model.Session{UserID: uid},
		&slithub_signin_model.SigninLock{UserID: uid, Failures: 1},
		&slithub_signin_model.TwofactorGrace{UserID: uid, StartedUnix: now},
		&lfsuser.UserOff{UserID: uid, CreatedUnix: now}, // slithub: BR-REPO-07-002
	} {
		require.NoError(t, db.Insert(ctx, bean))
	}
	_, err = erasure_model.RunCleaners(ctx, uid)
	require.NoError(t, err)
	for _, bean := range []any{new(slithub_identity_model.PendingSignup), new(slithub_identity_model.GitSession), new(slithub_credential_model.TokenExpiry),
		new(slithub_credential_model.KeyExpiry), new(slithub_signin_model.Session), new(slithub_signin_model.SigninLock), new(slithub_signin_model.TwofactorGrace), new(lfsuser.UserOff)} {
		n, err := db.GetEngine(ctx).Count(bean)
		require.NoError(t, err)
		assert.Zero(t, n, "%T", bean)
	}
	has, err := db.GetEngine(ctx).Where("user_id = ?", uid).Exist(new(slithub_identity_model.DeletedBotEmail))
	require.NoError(t, err)
	assert.True(t, has, "the deleted bot address stays")
}

// The actor columns of X8-23 are set to 0 and the record stays; the access grants of the account are deleted.
func TestActorColumnsClearedAndGrantsDeleted(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	const uid = 2
	now := timeutil.TimeStampNow()
	for _, bean := range []any{
		&slithub_policy_model.GitHook{HookType: "pre-receive", Name: "x8-cleaner", Mode: "x8", UpdatedBy: uid, UpdatedUnix: now},
		&slithub_setting_model.Setting{ScopeKind: "instance", SettingKey: "x8.cleaner", Value: "1", UpdatedBy: uid, UpdatedUnix: now},
		&slithub_stream_model.Receiver{OwnerID: 3, URL: "http://x8.invalid/", Actions: "[]", CreatedBy: uid},
		&slithub_team_model.OrgRepoRole{OrgID: 3, UID: 4, Mode: perm.AccessModeRead, UpdatedBy: uid},
		&slithub_credential_model.TokenRecord{TokenID: 99999, RevokedBy: uid},
		&serviceaccount.ServiceAccount{UserID: 99998, Level: serviceaccount.LevelOrg, OrgID: 3, CreatedBy: uid, CreatedUnix: now},
		&slithub_audit_model.Export{RequesterID: uid, View: "instance", Filter: "{}", Format: "csv", Status: slithub_audit_model.ExportDone, CreatedUnix: int64(now)},
		&slithub_team_model.TeamMaintainer{TeamID: 1, UID: uid, OrgID: 3},
		&slithub_team_model.OrgRepoRole{OrgID: 3, UID: uid, Mode: perm.AccessModeRead},
		&lfsuser.UserOff{UserID: 99997, SetBy: uid, CreatedUnix: now}, // slithub: BR-REPO-07-002
	} {
		require.NoError(t, db.Insert(ctx, bean))
	}
	_, err := erasure_model.RunCleaners(ctx, uid)
	require.NoError(t, err)
	for _, tc := range [][2]string{
		{"slithub_git_hook", "updated_by"}, {"slithub_setting", "updated_by"}, {"slithub_audit_stream_receiver", "created_by"},
		{"slithub_org_repo_role", "updated_by"}, {"slithub_token_record", "revoked_by"}, {"slithub_service_account", "created_by"},
		{"slithub_audit_export", "requester_id"},
		{"slithub_lfs_user_off", "set_by"}, // slithub: BR-REPO-07-002
	} {
		n, err := db.GetEngine(ctx).Table(tc[0]).Where(tc[1]+" = ?", uid).Count()
		require.NoError(t, err)
		assert.Zero(t, n, "%s.%s", tc[0], tc[1])
		kept, err := db.GetEngine(ctx).Table(tc[0]).Where(tc[1] + " = 0").Count()
		require.NoError(t, err)
		assert.Positive(t, kept, "%s keeps its record", tc[0])
	}
	for _, table := range []string{"slithub_team_maintainer", "slithub_org_repo_role"} {
		n, err := db.GetEngine(ctx).Table(table).Where("uid = ?", uid).Count()
		require.NoError(t, err)
		assert.Zero(t, n, "%s grant of the account", table)
	}
}

// TestRegisterActorColumnRejectsBadIdentifier (X9-08): a table or column name outside ^[a-z_]+$ panics and
// registers nothing.
func TestRegisterActorColumnRejectsBadIdentifier(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	before := erasure_model.CleanerNames()
	for _, c := range [][2]string{
		{"slithub_x; DROP TABLE user", "updated_by"},
		{"slithub_x", "Updated_By"},
		{"slithub_x", "updated_by2"},
		{"", "updated_by"},
	} {
		assert.Panics(t, func() { erasure_model.RegisterActorColumn(c[0], c[1]) }, "%s.%s", c[0], c[1])
	}
	assert.Equal(t, before, erasure_model.CleanerNames())
}

// TestCleanersRemovePerTable (A-183 (4b), NFR-020, C2, A-99): for each table of groupCleaner, RunCleaners removes the
// subject's own rows and clears the subject from every actor column, while the rows of another user stay; the runner
// authentication row keeps its runner and loses its creator.
func TestCleanersRemovePerTable(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	// these tables have no fixture file; earlier tests of the binary may have left rows in them
	for _, bean := range []any{
		new(slithub_ssoenforce_model.Session), new(slithub_ssoenforce_model.Authorization), new(slithub_ssoenforce_model.Removal),
		new(slithub_ssoenforce_model.Revocation), new(slithub_delegation_model.Consent), new(slithub_delegation_model.Grant),
		new(slithub_tokenscope_model.ResourceToken), new(slithub_runner_model.Auth),
	} {
		_, err := db.GetEngine(ctx).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.Equal(t, slices.Sorted(maps.Keys(groupCleaner)), slices.Sorted(maps.Keys(perTableCases)))

	tables, err := unittest.GetXORMEngine().DBMetas()
	require.NoError(t, err)
	for _, tb := range tables {
		tc, ok := perTableCases[tb.Name]
		if !ok {
			continue
		}
		for _, col := range tb.Columns() {
			if col.Name == "user_id" || col.Name == "uid" || strings.HasSuffix(col.Name, "_by") {
				assert.True(t, col.Name == tc.own || slices.Contains(tc.actors, col.Name), "column %s.%s not in its case", tb.Name, col.Name)
			}
		}
	}

	const uid, other = 2, 5
	now := timeutil.TimeStampNow()
	for _, bean := range []any{
		&slithub_ssoenforce_model.Session{UserID: uid, SourceID: 1, ExpiresUnix: int64(now), CreatedUnix: int64(now)},
		&slithub_ssoenforce_model.Session{UserID: other, SourceID: 1, ExpiresUnix: int64(now), CreatedUnix: int64(now)},
		&slithub_ssoenforce_model.Authorization{OwnerID: 3, UserID: uid, Kind: "token", CredentialID: 17001, CreatedBy: other, CreatedUnix: int64(now)},
		&slithub_ssoenforce_model.Authorization{OwnerID: 3, UserID: other, Kind: "token", CredentialID: 17002, CreatedBy: uid, CreatedUnix: int64(now)},
		&slithub_ssoenforce_model.Removal{OwnerID: 3, UserID: uid, TeamIDs: "[]", RemovedBy: other, RemovedUnix: int64(now)},
		&slithub_ssoenforce_model.Removal{OwnerID: 3, UserID: other, TeamIDs: "[]", RemovedBy: uid, RemovedUnix: int64(now)},
		&slithub_ssoenforce_model.Revocation{OwnerID: 3, Kind: "token", CredentialID: 17003, UserID: uid, Fingerprint: "x17d-subject", RevokedBy: other, RevokedUnix: int64(now)},
		&slithub_ssoenforce_model.Revocation{OwnerID: 3, Kind: "token", CredentialID: 17004, UserID: other, Fingerprint: "x17d-other", RevokedBy: uid, RevokedUnix: int64(now)},
		&slithub_delegation_model.Consent{UserID: uid, OrgID: 3, CreatedUnix: now},
		&slithub_delegation_model.Consent{UserID: other, OrgID: 3, CreatedUnix: now},
		&slithub_delegation_model.Grant{ServiceAccountID: uid, OrgID: 3, GrantedBy: other, CreatedUnix: now},
		&slithub_delegation_model.Grant{ServiceAccountID: other, OrgID: 3, GrantedBy: uid, CreatedUnix: now},
		&slithub_tokenscope_model.ResourceToken{UserID: uid, Kind: "project", Role: "reporter", RepoID: 1, CreatedBy: other, CreatedUnix: now},
		&slithub_tokenscope_model.ResourceToken{UserID: other, Kind: "project", Role: "reporter", RepoID: 1, CreatedBy: uid, CreatedUnix: now},
		&slithub_runner_model.Auth{RunnerID: 17001, TokenLastEight: "x17dtest", CreatedBy: uid, CreatedUnix: now},
	} {
		require.NoError(t, db.Insert(ctx, bean))
	}

	_, err = erasure_model.RunCleaners(ctx, uid)
	require.NoError(t, err)

	count := func(table, cond string, args ...any) int64 {
		n, err := db.GetEngine(ctx).Table(table).Where(cond, args...).Count()
		require.NoError(t, err)
		return n
	}
	for table, tc := range perTableCases {
		assert.Zero(t, count(table, tc.own+" = ?", uid), "%s.%s: the subject's rows are gone", table, tc.own)
		assert.EqualValues(t, 1, count(table, tc.own+" = ?", other), "%s.%s: the other user's row stays", table, tc.own)
		for _, actor := range tc.actors {
			assert.Zero(t, count(table, actor+" = ?", uid), "%s.%s: no actor column holds the subject", table, actor)
			assert.EqualValues(t, 1, count(table, tc.own+" = ? AND "+actor+" = 0", other), "%s.%s: the row stays, the reference is cleared", table, actor)
		}
	}
	assert.Zero(t, count("slithub_runner_auth", "created_by = ?", uid), "slithub_runner_auth.created_by")
	assert.EqualValues(t, 1, count("slithub_runner_auth", "runner_id = ? AND created_by = 0", 17001), "slithub_runner_auth: the row stays, the creator is cleared")
}
