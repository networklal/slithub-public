// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package history // slithub: BR-REPO-02-051

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"

	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unit"
	"gitea.dev/modules/cache"
	"gitea.dev/modules/httplib"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	repo_service "gitea.dev/services/repository"
)

// ErrGenerating is returned while the contributor statistics are being generated (the API answers 202).
var ErrGenerating = errors.New("contributor statistics are being generated")

// Contributors lists the authors of the default branch's history. It takes no ref: it makes the exact call of the web
// contributors graph, so both share one cache entry and one generation lock per repository (RD-16, SEC-05).
func Contributors(ctx context.Context, c cache.StringCache, perm access_model.Permission, repo *repo_model.Repository) ([]*api.SlithubContributor, error) {
	if !perm.CanRead(unit.TypeCode) {
		return nil, util.ErrNotExist
	}
	if repo.IsEmpty { // generation caches an error on an empty repository
		return []*api.SlithubContributor{}, nil
	}
	stats, err := repo_service.GetContributorStats(ctx, c, repo, repo.DefaultBranch)
	if err != nil {
		if errors.Is(err, repo_service.ErrAwaitGeneration) {
			return nil, ErrGenerating
		}
		return nil, err
	}
	return contributorList(ctx, stats), nil
}

// contributorList maps the statistics to the API shape (no e-mail field), without the "total" entry, sorted.
func contributorList(ctx context.Context, stats map[string]*repo_service.ContributorData) []*api.SlithubContributor {
	list := make([]*api.SlithubContributor, 0, len(stats))
	for key, d := range stats {
		if key == "total" {
			continue
		}
		list = append(list, &api.SlithubContributor{Name: d.Name, Login: d.Login, AvatarURL: absURL(ctx, d.AvatarLink), HTMLURL: absURL(ctx, d.HomeLink), TotalCommits: d.TotalCommits})
	}
	sortContributors(list)
	return list
}

func sortContributors(list []*api.SlithubContributor) {
	slices.SortFunc(list, func(a, b *api.SlithubContributor) int {
		return cmp.Or(cmp.Compare(b.TotalCommits, a.TotalCommits), strings.Compare(a.Name, b.Name))
	})
}

func absURL(ctx context.Context, link string) string {
	if link == "" {
		return ""
	}
	return httplib.MakeAbsoluteURL(ctx, link)
}
