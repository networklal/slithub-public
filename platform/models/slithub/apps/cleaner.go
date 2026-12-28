// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package apps

import (
	"context"
	"errors"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_credential_model "gitea.dev/models/slithub/credential"
	"gitea.dev/models/slithub/erasure"
	"gitea.dev/models/slithub/tokenscope"
	user_model "gitea.dev/models/user"
	webhook_model "gitea.dev/models/webhook"
	"gitea.dev/modules/util"
)

func init() {
	erasure.RegisterActorColumn("slithub_app", "created_by")
	erasure.RegisterActorColumn("slithub_app_installation", "created_by")
	erasure.RegisterActorColumn("slithub_app_request", "decided_by")
	erasure.RegisterActorColumn("slithub_app_key", "created_by")
	erasure.RegisterCleaner("slithub_app", CleanUser)
}

// DeleteRepoInstallationRows deletes the installation repository rows of a purged repository; the installation row
// stays (contract X16b item 4). The webhooks of those rows are repository webhooks and go with the repository.
func DeleteRepoInstallationRows(ctx context.Context, repoID int64) error {
	_, err := db.GetEngine(ctx).Where("repo_id = ?", repoID).Delete(new(InstallationRepo))
	return err
}

// DeleteInstallationRows deletes an installation with its repository and token rows, the webhooks of its repositories
// and its owner hook, and the access tokens of its token rows with their expiry and restriction rows (X13-32); rows
// already gone are ignored.
func DeleteInstallationRows(ctx context.Context, inst *Installation) (int64, error) {
	e := db.GetEngine(ctx)
	var n int64
	repos, err := InstallationRepos(ctx, inst.ID)
	if err != nil {
		return n, err
	}
	hookIDs := []int64{inst.OwnerHookID}
	for _, r := range repos {
		hookIDs = append(hookIDs, r.WebhookID)
	}
	for _, id := range hookIDs {
		if id == 0 {
			continue
		}
		// not DeleteWebhookByID: its not-exist error inside the caller's transaction would close it
		if _, err := db.DeleteByID[webhook_model.Webhook](ctx, id); err != nil {
			return n, err
		}
		if _, err := db.DeleteByBean(ctx, &webhook_model.HookTask{HookID: id}); err != nil {
			return n, err
		}
	}
	tokens, err := InstallationTokens(ctx, inst.ID)
	if err != nil {
		return n, err
	}
	for _, t := range tokens {
		if _, err := db.DeleteByID[auth_model.AccessToken](ctx, t.TokenID); err != nil {
			return n, err
		}
		for _, bean := range []any{new(slithub_credential_model.TokenExpiry), new(tokenscope.RestrictionRepo), new(tokenscope.Restriction)} {
			if _, err := e.Where("token_id = ?", t.TokenID).Delete(bean); err != nil {
				return n, err
			}
		}
	}
	for _, bean := range []any{new(InstallationRepo), new(Token)} {
		c, err := e.Where("installation_id = ?", inst.ID).Delete(bean)
		if err != nil {
			return n, err
		}
		n += c
	}
	c, err := e.ID(inst.ID).Delete(new(Installation))
	return n + c, err
}

// CleanUser deletes the erased user's requests, the installations on the account and the apps the user owns with
// their rows; the bots of those apps lose their access tokens, collaborations and access rows and may no longer sign in (contract S34 section 3, A-99).
func CleanUser(ctx context.Context, userID int64) (int64, error) {
	e := db.GetEngine(ctx)
	n, err := e.Where("requester_id = ?", userID).Delete(new(Request))
	if err != nil {
		return n, err
	}
	insts, err := ListInstallations(ctx, "account_id = ? AND target <> ?", userID, TargetInstance)
	if err != nil {
		return n, err
	}
	var owned []*App
	if err := e.Where("owner_id = ?", userID).Find(&owned); err != nil {
		return n, err
	}
	for _, a := range owned {
		more, err := ListInstallations(ctx, "app_id = ?", a.ID)
		if err != nil {
			return n, err
		}
		insts = append(insts, more...)
	}
	for _, i := range insts {
		c, err := DeleteInstallationRows(ctx, i)
		n += c
		if err != nil {
			return n, err
		}
	}
	for _, a := range owned {
		for _, bean := range []any{new(Key), new(Request)} {
			c, err := e.Where("app_id = ?", a.ID).Delete(bean)
			n += c
			if err != nil {
				return n, err
			}
		}
		tokens, err := db.Find[auth_model.AccessToken](ctx, auth_model.ListAccessTokensOptions{UserID: a.BotID})
		if err != nil {
			return n, err
		}
		for _, t := range tokens {
			if err := auth_model.DeleteAccessTokenByID(ctx, t.ID, a.BotID); err != nil && !errors.Is(err, util.ErrNotExist) {
				return n, err
			}
		}
		// The disabled bot keeps no collaboration and no access row (X13-32; the bot row stays, SEC-S34c residual).
		if err := db.DeleteBeans(ctx, &repo_model.Collaboration{UserID: a.BotID}, &access_model.Access{UserID: a.BotID}); err != nil {
			return n, err
		}
		if bot, err := user_model.GetUserByID(ctx, a.BotID); err == nil {
			bot.ProhibitLogin = true
			if err := user_model.UpdateUserCols(ctx, bot, "prohibit_login"); err != nil {
				return n, err
			}
		}
		c, err := e.ID(a.ID).Delete(new(App))
		n += c
		if err != nil {
			return n, err
		}
	}
	return n, nil
}
