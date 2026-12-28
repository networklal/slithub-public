// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package cron // slithub: BR-ADMIN-01-021

import (
	"context"

	user_model "gitea.dev/models/user"
	slithub_cargoindex "gitea.dev/services/slithub/cargoindex"
	slithub_credential "gitea.dev/services/slithub/credential"
	slithub_erasure "gitea.dev/services/slithub/erasure"
	slithub_groupdeletion "gitea.dev/services/slithub/groupdeletion"
	slithub_grouptransfer "gitea.dev/services/slithub/grouptransfer"
	slithub_invite "gitea.dev/services/slithub/invite"
	slithub_readmeindex "gitea.dev/services/slithub/readmeindex" // slithub: BR-SEARCH-01-023
	slithub_repodeletion "gitea.dev/services/slithub/repodeletion"
	slithub_transferpolicy "gitea.dev/services/slithub/transferpolicy"
)

// registerSlithubCredentialCleanup revokes tokens past the lifetime and removes inactive bot tokens and bots
// (contract S1, BR-ADMIN-01-021 #2-#4); the periods are registry entries, the schedule is cron configuration.
func registerSlithubCredentialCleanup() {
	RegisterTaskFatal("slithub_credential_cleanup", &BaseConfig{
		Enabled:    true,
		RunAtStart: false,
		Schedule:   "@every 1h",
	}, func(ctx context.Context, doer *user_model.User, _ *BaseConfig) error {
		return slithub_credential.Cleanup(ctx, doer)
	})
}

// registerSlithubRunDueErasures runs due erasure requests and ends requests an earlier process left running (C2 H9).
func registerSlithubRunDueErasures() {
	RegisterTaskFatal("slithub_run_due_erasures", &BaseConfig{
		Enabled:    true,
		RunAtStart: true,
		Schedule:   "@every 1m",
	}, func(ctx context.Context, doer *user_model.User, _ *BaseConfig) error {
		return slithub_erasure.RunDue(ctx, doer)
	})
}

// registerSlithubPurgeDueGroups removes groups whose deletion retention period has passed, or restores them when the
// deleter lost access (contract S11, BR-ORG-01-028 #3); the schedule is cron configuration.
func registerSlithubPurgeDueGroups() {
	RegisterTaskFatal("slithub_purge_due_groups", &BaseConfig{
		Enabled:    true,
		RunAtStart: false,
		Schedule:   "@every 1h",
	}, func(ctx context.Context, doer *user_model.User, _ *BaseConfig) error {
		return slithub_groupdeletion.RunDue(ctx, doer)
	})
}

// registerSlithubPurgeDueRepos purges repositories whose deletion retention period has passed (contract S18,
// BR-ORG-03-005 #4); the schedule is cron configuration.
func registerSlithubPurgeDueRepos() {
	RegisterTaskFatal("slithub_purge_due_repos", &BaseConfig{
		Enabled:    true,
		RunAtStart: false,
		Schedule:   "@every 1h",
	}, func(ctx context.Context, doer *user_model.User, _ *BaseConfig) error {
		return slithub_repodeletion.RunDue(ctx, doer)
	})
}

// registerSlithubLapseTransfers cancels repository transfers the recipient did not confirm in time (BR-REPO-01-020 #3);
// the window is the registry entry repos.transfer_confirm_hours, the schedule is cron configuration.
func registerSlithubLapseTransfers() {
	RegisterTaskFatal("slithub_lapse_transfers", &BaseConfig{
		Enabled:    true,
		RunAtStart: false,
		Schedule:   "@every 1h",
	}, func(ctx context.Context, _ *user_model.User, _ *BaseConfig) error {
		return slithub_transferpolicy.LapseDue(ctx)
	})
}

// registerSlithubInvitations sends invitation reminders, deletes unaccepted invitations, ends expired access and
// sweeps orphan rows (contract S31, BR-ORG-02-005 #1, #2); the periods are registry entries, the schedule is cron
// configuration.
func registerSlithubInvitations() {
	RegisterTaskFatal("slithub_invitations", &BaseConfig{
		Enabled:    true,
		RunAtStart: false,
		Schedule:   "@every 1h",
	}, func(ctx context.Context, doer *user_model.User, _ *BaseConfig) error {
		return slithub_invite.RunDue(ctx, doer)
	})
}

// registerSlithubGroupTransfers runs queued group transfers within seconds (contract S44 4.4, BR-ORG-01-034); the
// period is cron configuration, the stale limit is the registry entry groups.transfer_stale_minutes.
func registerSlithubGroupTransfers() {
	RegisterTaskFatal("slithub_group_transfers", &BaseConfig{
		Enabled:    true,
		RunAtStart: true,
		Schedule:   "@every 10s",
	}, func(ctx context.Context, _ *user_model.User, _ *BaseConfig) error {
		return slithub_grouptransfer.RunDue(ctx)
	})
}

// registerSlithubCargoIndexHosts moves stored cargo indexes to the address the registries give now (contract S50b 4.4,
// BR-ADMIN-08-011); the period is cron configuration.
func registerSlithubCargoIndexHosts() {
	RegisterTaskFatal("slithub_cargo_index_hosts", &BaseConfig{
		Enabled:    true,
		RunAtStart: true,
		Schedule:   "@every 10s",
	}, func(ctx context.Context, doer *user_model.User, _ *BaseConfig) error {
		return slithub_cargoindex.RunDue(ctx, doer)
	})
}

// registerSlithubReadmeIndex refreshes the README copy of the repository search for what no push wrote (contract
// W18-SEARCH01a SA-17, BR-SEARCH-01-023); the period is cron configuration.
func registerSlithubReadmeIndex() {
	RegisterTaskFatal("slithub_readme_index", &BaseConfig{
		Enabled:    true,
		RunAtStart: true,
		Schedule:   "@every 24h",
	}, func(ctx context.Context, _ *user_model.User, _ *BaseConfig) error {
		return slithub_readmeindex.RunBackfill(ctx)
	})
}
