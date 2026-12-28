// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package migrations is the slithub migration track: its own ordered list,
// versioned in slithub_version, run right after upstream's Migrate.
package migrations

import (
	"context"
	"fmt"

	"gitea.dev/models/db"
	"gitea.dev/modules/log"
	"gitea.dev/modules/timeutil"

	"xorm.io/xorm/names"
)

// Version is the single row (id 1) holding the last applied slithub migration; 0 means none.
type Version struct {
	ID      int64 `xorm:"pk"`
	Version int64 `xorm:"NOT NULL"`
}

func (Version) TableName() string { return "slithub_version" }

type migration struct {
	version     int64
	description string
	migrate     func(ctx context.Context, x db.EngineMigration) error
}

// Add new migrations to the bottom. Never renumber, never remove.
var migrationList = []migration{
	{1, "create slithub_migration", v1CreateMigrationTable},
	{2, "create audit chain and chain existing events", v2CreateAuditChain},
	{3, "create slithub_setting", v3CreateSetting},
	{4, "create slithub_group_tree and slithub_group_path_redirect", v4CreateGroupTree},
	{5, "create slithub identity and credential tables", v5CreateIdentityTables}, // slithub: BR-ADMIN-01-012
	{6, "create slithub_git_hook and slithub_variable_protection", v6CreatePolicy},
	{7, "create slithub_erasure, slithub_audit_redaction and slithub_erased_email", v7CreateErasure},                                        // slithub: NFR-020
	{8, "create slithub_session, slithub_signin_lock and slithub_twofactor_grace", v8CreateSignin},                                          // slithub: BR-IAM-01-028
	{9, "create slithub_group_deletion and slithub_group_deletion_repo", v9CreateGroupDeletion},                                             // slithub: BR-ORG-01-028
	{10, "create slithub_audit_stream_receiver", v10CreateAuditStreamReceiver},                                                              // slithub: BR-GOV-02-021
	{11, "add signed_in_unix to slithub_session", v11SessionSignedIn},                                                                       // slithub: BR-ADMIN-01-020
	{12, "create slithub_task_stop", v12CreateTaskStop},                                                                                     // slithub: BR-PLANS-06-010
	{13, "create slithub_team_maintainer, slithub_team_parent and slithub_org_repo_role", v13CreateTeamRoles},                               // slithub: BR-IAM-04-027
	{14, "create slithub_alert and slithub_obs_cursor", v14CreateObservability},                                                             // slithub: NFR-026
	{15, "create slithub_token_record, slithub_token_use and slithub_service_account", v15CreateTokenTables},                                // slithub: BR-IAM-05-005
	{16, "create slithub_repo_deletion", v16CreateRepoDeletion},                                                                             // slithub: BR-ORG-03-005
	{17, "create slithub_auth_source and seal LDAP bind DNs", v17Directory},                                                                 // slithub: BR-IAM-02-011
	{18, "create slithub_audit_export", v18CreateAuditExport},                                                                               // slithub: BR-GOV-02-016
	{19, "create slithub_oauth_token and slithub_oauth_app_scope", v19CreateOAuthTokens},                                                    // slithub: BR-API-04-009
	{20, "create slithub_key_usage", v20CreateKeyUsage},                                                                                     // slithub: BR-IAM-05-022
	{21, "create slithub_user_class", v21CreateUserClass},                                                                                   // slithub: BR-IAM-04-026
	{22, "create slithub_scim_mapping", v22CreateSCIM},                                                                                      // slithub: BR-IAM-03-015
	{23, "create slithub token restriction and resource token tables", v23CreateResourceTokens},                                             // slithub: BR-IAM-05-003
	{24, "add prior_is_active to slithub_scim_mapping", v24AddSCIMPriorActive},                                                              // slithub: BR-IAM-03-017
	{25, "create slithub_role and slithub_role_assignment", v25CreateRoles},                                                                 // slithub: BR-IAM-04-013
	{26, "create slithub invitation, access expiry and share tables", v26CreateInvitationsSharing},                                          // slithub: BR-ORG-02-005
	{27, "create slithub app, installation, request, key and token tables", v27CreateInstallableApps},                                       // slithub: BR-API-04-001
	{28, "create slithub role directory group, directory member and access snapshot tables", v28CreateRoleDirgroupsSnapshots},               // slithub: BR-IAM-04-016
	{29, "create slithub_sso_enforcement, slithub_sso_session, slithub_sso_authorization and slithub_sso_removal", v29CreateSSOEnforcement}, // slithub: BR-IAM-03-007
	{30, "create slithub block message, admin mode and admin session tables", v30CreateAccountAdmin},                                        // slithub: BR-IAM-06-018
	{31, "create slithub_backup_run", v31CreateBackupRun},                                                                                   // slithub: BR-ADMIN-06-010
	{32, "create slithub delegation grant, delegation consent and audit drop tables", v32CreateDelegationAuditDrop},                         // slithub: BR-GOV-02-008
	{33, "create slithub_secret_alert and slithub_security_setting", v33CreateSecretAlerts},                                                 // slithub: BR-IAM-04-003
	{34, "create slithub_runner_auth", v34CreateRunnerAuth},                                                                                 // slithub: BR-IAM-05-016
	{35, "create slithub_sso_revocation", v35CreateSSORevocation},                                                                           // slithub: BR-IAM-06-029
	{36, "create slithub_oauth_app_approval and slithub_oauth_app_request", v36CreateOAuthAppApproval},                                      // slithub: BR-IAM-05-015
	{37, "create slithub_deploy_token", v37CreateDeployToken},                                                                               // slithub: BR-IAM-05-020
	{38, "create slithub_group_transfer", v38CreateGroupTransfer},                                                                           // slithub: BR-ORG-01-034
	{39, "create slithub_recovery_setup and slithub_recovery_code", v39CreateRecovery},                                                      // slithub: BR-IAM-03-023
	{40, "add login_hold to slithub_erasure and create slithub_purge_hold", v40AddAdminRemoval},                                             // slithub: BR-ORG-02-001
	{41, "create slithub_ip_allow", v41CreateIPAllow},                                                                                       // slithub: BR-ORG-04-018
	{42, "create slithub_group_tree_version", v42CreateGroupTreeVersion},                                                                    // slithub: BR-ORG-01-028
	{43, "create slithub_pull_version", v43CreatePullVersion},                                                                               // slithub: BR-CR-02-012
	{44, "create slithub_merge_override", v44CreateMergeOverride},                                                                           // slithub: BR-CR-04-005
	{45, "add regenerated_unix to slithub_deploy_token", v45DeployTokenRegenerated},                                                         // slithub: BR-IAM-05-020
	{46, "widen commit_status.state to VARCHAR(20)", v46CommitStatusState},                                                                  // slithub: BR-CR-06-002
	{47, "create slithub_status_check_source and slithub_rule_suite", v47CreateRuleSuiteAndCheckSource},                                     // slithub: BR-REPO-05-007
	{48, "add names to slithub_erasure", v48AddErasureNames},                                                                                // slithub: NFR-020
	{49, "create slithub_repo_visibility", v49CreateRepoVisibility},                                                                         // slithub: BR-REPO-01-029
	{50, "create slithub_mirror_ssh", v50CreateMirrorSSH},                                                                                   // slithub: BR-REPO-03-029
	{51, "create slithub_rebase_note", v51CreateRebaseNote},                                                                                 // slithub: BR-CR-05-028
	{52, "create slithub_scan_finding", v52CreateScanFinding},                                                                               // slithub: BR-CR-02-019
	{53, "create slithub_review_comment", v53CreateReviewComment},                                                                           // slithub: BR-CR-03-001
	{54, "create slithub_gpg_key_revocation and slithub_gpg_verified_object", v54CreateGPGKeyState},                                         // slithub: BR-REPO-06-027
	{55, "create the slithub placeholder tables", v55CreatePlaceholder},                                                                     // slithub: BR-MIG-04-001
	{56, "create slithub_lfs_user_off", v56CreateLFSUserOff},                                                                                // slithub: BR-REPO-07-002
	{57, "create slithub merge queue tables", v57CreateMergeQueue},                                                                          // slithub: BR-CR-05-017
	{58, "create slithub_snippet", v58CreateSnippet},                                                                                        // slithub: BR-COLLAB-03-021
	{59, "create slithub_snippet_finding", v59CreateSnippetFinding},                                                                         // slithub: BR-COLLAB-03-029
	{60, "create slithub_default_branch_rule and slithub_branch_rule_actor", v60CreateBranchRule},                                           // slithub: BR-REPO-05-001
	{61, "create the slithub_environment tables and slithub_deployment_review", v61CreateEnvironment},                                       // slithub: BR-PLANS-01-011
	{62, "create slithub_repo_readme", v62CreateRepoReadme},                                                                                 // slithub: BR-SEARCH-01-023
	{63, "create slithub_approval_rule and slithub_approval_rule_approver", v63CreateApprovalRule},                                          // slithub: BR-CR-04-008
	{64, "create slithub_comment_thread", v64CreateCommentThread},                                                                           // slithub: BR-COLLAB-02-001
	{65, "add slithub_invitation.signup", v65InvitationSignup},                                                                              // slithub: BR-IAM-02-001
	{66, "add slithub_session.passkey", v66SessionPasskey},                                                                                  // slithub: BR-IAM-01-001
	{67, "seal or hash stored credentials", v67StoredCredentials},                                                                           // slithub: 0016
	{68, "move accounts to the slithub theme", v68Theme},                                                                                    // slithub: NFR-030
}

// Migrate runs every slithub migration newer than slithub_version. A fresh database is not
// skipped: every migration must be safe to run twice.
func Migrate(ctx context.Context, x db.EngineMigration) error {
	x.SetMapper(names.GonicMapper{})
	if err := x.Sync(new(Version)); err != nil {
		return fmt.Errorf("slithub sync: %w", err)
	}

	cur := &Version{ID: 1}
	has, err := x.Get(cur)
	if err != nil {
		return fmt.Errorf("slithub get version: %w", err)
	}
	if !has {
		cur = &Version{ID: 1, Version: 0}
		if _, err := x.Insert(cur); err != nil {
			return fmt.Errorf("slithub insert version: %w", err)
		}
	}
	if cur.Version > int64(len(migrationList)) {
		return fmt.Errorf("slithub database version %d is newer than this binary supports (%d)", cur.Version, len(migrationList))
	}

	for _, m := range migrationList {
		if m.version <= cur.Version {
			continue
		}
		log.Info("slithub migration[%d]: %s", m.version, m.description)
		x.SetMapper(names.GonicMapper{})
		if err := m.migrate(ctx, x); err != nil {
			return fmt.Errorf("slithub migration[%d]: %s failed: %w", m.version, m.description, err)
		}
		if err := record(x, m); err != nil {
			return fmt.Errorf("slithub migration[%d]: record: %w", m.version, err)
		}
	}
	return nil
}

// record writes the log row and advances slithub_version in one transaction.
func record(x db.EngineMigration, m migration) error {
	sess := x.NewSession()
	defer sess.Close()
	if err := sess.Begin(); err != nil {
		return err
	}
	if _, err := sess.Insert(&slithubMigration{Version: m.version, Description: m.description, AppliedUnix: timeutil.TimeStampNow()}); err != nil {
		return err
	}
	if _, err := sess.ID(1).Cols("version").Update(&Version{Version: m.version}); err != nil {
		return err
	}
	return sess.Commit()
}
