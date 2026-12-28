// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package explore // slithub: BR-SEARCH-01-023

import (
	"strings"
	"unicode/utf8"

	"gitea.dev/services/context"
	slithub_search "gitea.dev/services/slithub/search"
	slithub_ssoenforce "gitea.dev/services/slithub/ssoenforce"

	"xorm.io/builder"
)

// slithubRepoQuery reads the repository qualifiers of keyword (BR-SEARCH-01-023, SA-18). With one it returns an empty
// keyword and the whole match as a condition; else keyword and nil. ok is false after it has answered with an error.
func slithubRepoQuery(ctx *context.Context, keyword string) (rest string, cond builder.Cond, ok bool) {
	if strings.ContainsRune(keyword, 0) || !utf8.ValidString(keyword) || utf8.RuneCountInString(keyword) > slithub_search.MaxQueryChars {
		return keyword, nil, true
	}
	opts := slithub_search.ReadmeOptions{Off: ctx.DoerNeedTwoFactorAuth()} // slithub: BR-IAM-01-024
	if slithub_ssoenforce.Gated(ctx) {                                     // slithub: BR-ORG-04-018
		opts.Hide = slithub_ssoenforce.HiddenWeb(ctx, ctx.Data, ctx.Session, ctx.Doer)
	}
	cond, active, err := slithub_search.RepoQuery(ctx, ctx.Doer, keyword, opts)
	if err != nil {
		ctx.ServerError("RepoQuery", err)
		return "", nil, false
	}
	if !active {
		return keyword, nil, true
	}
	return "", cond, true
}
