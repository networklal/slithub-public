// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo // slithub: BR-REPO-06-021

import (
	repo_model "gitea.dev/models/repo"
	"gitea.dev/services/context"
	slithub_tagbadge "gitea.dev/services/slithub/tagbadge"
)

func slithubSetTagVerification(ctx *context.Context, releases []*repo_model.Release) {
	ctx.Data["SlithubTagVerification"] = slithub_tagbadge.Load(ctx, ctx.Repo.Repository, ctx.Repo.GitRepo, releases)
}

func slithubInfoReleases(infos []*ReleaseInfo) []*repo_model.Release {
	releases := make([]*repo_model.Release, len(infos))
	for i, info := range infos {
		releases[i] = info.Release
	}
	return releases
}
