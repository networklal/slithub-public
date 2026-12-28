// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"

	repo_model "gitea.dev/models/repo"
	slithub_mirror_model "gitea.dev/models/slithub/mirror"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	slithub_mirror "gitea.dev/services/slithub/mirror"
	slithub_setting "gitea.dev/services/slithub/setting"
)

// MirrorSettingsData fills the mirror switch and the SSH rows of the repository settings page.
func MirrorSettingsData(ctx *context.Context) {
	repo := ctx.Repo.Repository
	rows, err := slithub_mirror_model.ListByRepo(ctx, repo.ID)
	if err != nil {
		ctx.ServerError("ListByRepo", err)
		return
	}
	ctx.Data["SlithubMirrorSSH"] = rows
	ctx.Data["SlithubMirrorInstanceOff"] = !setting.Mirror.Enabled
	ctx.Data["SlithubMirrorRepoEnabled"] = registry.Bool(registry.KeyMirrorRepoEnabled, registry.Scope{Kind: registry.ScopeRepo, ID: repo.ID})
}

// MirrorRepoSwitchPost stores the administrator's per-repository mirror switch.
func MirrorRepoSwitchPost(ctx *context.Context) {
	s, err := slithub_setting.ScopeOfRepo(ctx, ctx.Repo.Repository)
	if err == nil {
		_, err = slithub_setting.Set(ctx, ctx.Doer, s, registry.KeyMirrorRepoEnabled, ctx.FormBool("slithub_mirror_enabled"))
	}
	if err != nil {
		if !flashRefusal(ctx, err, "MirrorRepoSwitchPost") {
			return
		}
	} else {
		ctx.Flash.Success(ctx.Tr("repo.settings.update_settings_success"))
	}
	ctx.Redirect(ctx.Repo.Repository.Link() + "/settings")
}

// mirrorHostKey runs act on the SSH row of the posted push mirror of this repository.
func mirrorHostKey(ctx *context.Context, act func(row *slithub_mirror_model.MirrorSSH) error) {
	repo := ctx.Repo.Repository
	if !slithub_mirror.Enabled(ctx, repo) || repo.IsArchived {
		ctx.NotFound(nil)
		return
	}
	m, _, err := repo_model.GetPushMirrorByIDAndRepoID(ctx, ctx.FormInt64("push_mirror_id"), repo.ID)
	if err != nil {
		ctx.ServerError("GetPushMirrorByIDAndRepoID", err)
		return
	}
	var row *slithub_mirror_model.MirrorSSH
	if m != nil {
		if row, err = slithub_mirror_model.Get(ctx, m.ID); err != nil {
			ctx.ServerError("GetMirrorSSH", err)
			return
		}
	}
	if row == nil {
		ctx.NotFound(nil)
		return
	}
	if err := act(row); errors.Is(err, util.ErrUnprocessableContent) {
		ctx.Flash.Error(err.Error()) // names the field and the rule
	} else if err != nil {
		log.Warn("mirror host key, repository %d: %v", repo.ID, err)
		ctx.Flash.Error(ctx.Tr("slithub.mirror.hostkey_failed"))
	} else {
		ctx.Flash.Success(ctx.Tr("repo.settings.update_settings_success"))
	}
	ctx.Redirect(repo.Link() + "/settings")
}

// MirrorHostKeyAccept accepts the shown host key.
func MirrorHostKeyAccept(ctx *context.Context) {
	mirrorHostKey(ctx, func(row *slithub_mirror_model.MirrorSSH) error {
		return slithub_mirror.Accept(ctx, ctx.Repo.Repository, row, ctx.FormString("fingerprint"), ctx.Doer)
	})
}

// MirrorHostKeyDetect reads the server's host key again.
func MirrorHostKeyDetect(ctx *context.Context) {
	mirrorHostKey(ctx, func(row *slithub_mirror_model.MirrorSSH) error {
		return slithub_mirror.Detect(ctx, ctx.Repo.Repository, row, ctx.Doer)
	})
}

// MirrorHostKeyManual stores an entered host key.
func MirrorHostKeyManual(ctx *context.Context) {
	mirrorHostKey(ctx, func(row *slithub_mirror_model.MirrorSSH) error {
		return slithub_mirror.SetManual(ctx, ctx.Repo.Repository, row, ctx.FormString("slithub_host_key"), ctx.Doer)
	})
}
