// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package mergerule

import (
	"context"
	"slices"

	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	mergerule_model "gitea.dev/models/slithub/mergerule"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/translation"
)

// RulesView is what the merge box shows of the applicable rules (D8): one line per rule by name, and the reviewers
// whose requested changes block.
type RulesView struct {
	Met              bool
	Lines            []string
	ChangesRequested []string
}

// MergeBoxRules returns nil when no rule applies.
func MergeBoxRules(ctx context.Context, pb *git_model.ProtectedBranch, pr *issues_model.PullRequest, locale translation.Locale) (*RulesView, error) {
	res, err := mergerule_model.Evaluate(ctx, pb, pr)
	if err != nil || len(res.Rules) == 0 {
		return nil, err
	}
	v := &RulesView{Met: res.Met()}
	for _, s := range res.Rules {
		var line string
		switch {
		case s.Invalid:
			line = locale.TrString("slithub.approval_rule.state_invalid", s.Rule.Name, s.Eligible, s.Rule.RequiredApprovals)
		case s.Optional:
			line = locale.TrString("slithub.approval_rule.state_optional", s.Rule.Name, s.Approvals)
		default:
			line = locale.TrString("slithub.approval_rule.state_count", s.Rule.Name, s.Approvals, s.Rule.RequiredApprovals)
		}
		if s.Changed {
			line += locale.TrString("slithub.approval_rule.changed")
		}
		v.Lines = append(v.Lines, line)
	}
	for _, id := range res.ChangesRequested {
		_, u, err := user_model.GetPossibleUserByID(ctx, id)
		if err != nil {
			return nil, err
		}
		v.ChangesRequested = append(v.ChangesRequested, u.Name)
	}
	slices.Sort(v.ChangesRequested)
	return v, nil
}
