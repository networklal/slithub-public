// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package actionvar

import (
	"context"

	repo_model "gitea.dev/models/repo"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	notify_service "gitea.dev/services/notify"
)

func init() {
	notify_service.RegisterNotifier(new(notifier))
}

// notifier copies the switch actions.pull_protected_variables_runners into new repositories (D7, RV-6).
// Runs after the creation commit, as pushrule; a failed copy leaves the default, which is off.
type notifier struct {
	notify_service.NullNotifier
}

func copyDefaults(ctx context.Context, doer *user_model.User, repo *repo_model.Repository) {
	if err := CopyDefaults(ctx, doer, repo); err != nil {
		log.Error("pull pipeline switch: copy defaults into %s: %v", repo.FullName(), err)
	}
}

func (*notifier) CreateRepository(ctx context.Context, doer, _ *user_model.User, repo *repo_model.Repository) {
	copyDefaults(ctx, doer, repo)
}

func (*notifier) AdoptRepository(ctx context.Context, doer, _ *user_model.User, repo *repo_model.Repository) {
	copyDefaults(ctx, doer, repo)
}

func (*notifier) ForkRepository(ctx context.Context, doer *user_model.User, _, repo *repo_model.Repository) {
	copyDefaults(ctx, doer, repo)
}

func (*notifier) MigrateRepository(ctx context.Context, doer, _ *user_model.User, repo *repo_model.Repository) {
	copyDefaults(ctx, doer, repo)
}
