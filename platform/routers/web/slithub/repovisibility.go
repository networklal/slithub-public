// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"

	access_model "gitea.dev/models/perm/access"
	model "gitea.dev/models/slithub/repovisibility"
	"gitea.dev/modules/log"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	slithub_invite "gitea.dev/services/slithub/invite"
	slithub_repovisibility "gitea.dev/services/slithub/repovisibility"
)

// repoVisibilityTarget is one level the danger zone offers: a trigger and its modal.
type repoVisibilityTarget struct {
	Level, ModalID string
	Restrictive    bool
}

// repoVisibilityData is the visibility item of the repository settings page.
type repoVisibilityData struct {
	Level   string
	Targets []repoVisibilityTarget
}

// RepoVisibilitySettingsData sets the effective level and the levels the doer may choose (BR-REPO-01-030, D8).
func RepoVisibilitySettingsData(ctx *context.Context) {
	repo := ctx.Repo.Repository
	view, err := slithub_repovisibility.View(ctx, repo)
	if err != nil {
		ctx.ServerError("slithub repository visibility", err)
		return
	}
	current, ceiling := model.Level(view.Visibility), model.Level(view.Ceiling)
	// the default trigger is the next level and keeps the id the dialog always had
	next := model.Private
	if current == model.Private {
		next = model.Internal
	}
	data := &repoVisibilityData{Level: view.Visibility}
	for _, l := range []model.Level{model.Private, model.Internal, model.Public} {
		if l == current || l.Rank() > ceiling.Rank() {
			continue
		}
		if err := slithub_repovisibility.CheckRules(ctx, ctx.Doer, repo, l); err != nil {
			if !errors.Is(err, util.ErrPermissionDenied) && !errors.Is(err, util.ErrUnprocessableContent) {
				log.Error("slithub repository visibility %d: %v", repo.ID, err) // not offered (fail closed)
			}
			continue
		}
		t := repoVisibilityTarget{Level: string(l), ModalID: "slithub-visibility-" + string(l) + "-modal", Restrictive: l.Rank() < current.Rank()}
		if l == next {
			t.ModalID = "visibility-repo-modal"
			data.Targets = append([]repoVisibilityTarget{t}, data.Targets...)
			continue
		}
		data.Targets = append(data.Targets, t)
	}
	ctx.Data["SlithubVisibility"] = data
}

// RepoVisibilityPost answers the visibility action of the repository settings page and returns true. The field level
// names the target; without it the former field private is read (D4).
func RepoVisibilityPost(ctx *context.Context) bool {
	repo := ctx.Repo.Repository
	if !access_model.CanDoerManageRepoDangerZone(ctx, ctx.Doer, repo, &ctx.Repo.Permission) {
		ctx.JSONErrorNotFound()
		return true
	}
	target := model.Level(ctx.FormString("level"))
	if target == "" {
		if err := repo.LoadOwner(ctx); err != nil {
			ctx.ServerError("LoadOwner", err)
			return true
		}
		private := ctx.FormOptionalBool("private").ValueOrDefault(true) // default to true for privacy & safety
		target = slithub_repovisibility.FromPrivateFlag(repo.Owner, private)
	}
	if target == model.Private && repo.FullName() != ctx.FormString("confirm_repo_name") {
		ctx.JSONError(ctx.Tr("form.enterred_invalid_repo_name"))
		return true
	}
	if err := slithub_repovisibility.Change(ctx, ctx.Doer, repo, target); err != nil {
		if _, ok := slithub_invite.AsError(err); ok {
			ShareRefused(ctx, err, "slithub.share.refused_private")
		} else if errors.Is(err, util.ErrPermissionDenied) || errors.Is(err, util.ErrUnprocessableContent) {
			ctx.JSONError(err.Error())
		} else {
			log.Error("Tried to change the visibility of the repo: %s", err)
			ctx.JSONError(ctx.Tr("repo.settings.visibility.error"))
		}
		return true
	}
	ctx.Flash.Success(ctx.Tr("repo.settings.visibility.success"))
	ctx.JSONRedirect(ctx.Repo.RepoLink + "/settings")
	return true
}
