// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package branchdelete tells the branch list which open pull requests a deletion closes (contract W18-CR07,
// BR-CR-07-022, D10): counts only, no title or number.
package branchdelete

import (
	"context"
	"strings"

	slithub_model "gitea.dev/models/slithub/branchdelete"
	"gitea.dev/modules/log"
	"gitea.dev/modules/translation"
)

// Open is the number of open pull requests a deleted branch closes (Head) and closes or retargets (Base).
type Open struct{ Head, Base int }

// OpenPulls returns, per branch name of repository repoID, the counts of open pull requests from and into it;
// names with both zero are left out.
func OpenPulls(ctx context.Context, repoID int64, names []string) (map[string]Open, error) {
	heads, err := slithub_model.OpenHeads(ctx, repoID, names)
	if err != nil {
		return nil, err
	}
	bases, err := slithub_model.OpenBases(ctx, repoID, names)
	if err != nil {
		return nil, err
	}
	out := map[string]Open{}
	for _, n := range names {
		if h, b := heads[n], bases[n]; h > 0 || b > 0 {
			out[n] = Open{Head: h, Base: b}
		}
	}
	return out, nil
}

// Warnings returns, per branch name, the text the delete modal shows: the head count, then the base count, each only
// when above zero. A viewer who cannot delete gets an empty map and no query; an error is logged and gives an empty map
// (the deletion itself is unchanged).
func Warnings(ctx context.Context, locale translation.Locale, repoID int64, canDelete bool, names []string) map[string]string {
	out := map[string]string{}
	if !canDelete || len(names) == 0 {
		return out
	}
	pulls, err := OpenPulls(ctx, repoID, names)
	if err != nil {
		log.Error("branch delete warning of repository %d: %v", repoID, err)
		return out
	}
	for name, o := range pulls {
		var parts []string
		if o.Head > 0 {
			parts = append(parts, locale.TrString("slithub.branch.delete_open_head_pulls", o.Head))
		}
		if o.Base > 0 {
			parts = append(parts, locale.TrString("slithub.branch.delete_open_base_pulls", o.Base))
		}
		out[name] = strings.Join(parts, " ")
	}
	return out
}
