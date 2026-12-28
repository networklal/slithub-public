// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package share

import (
	"context"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/grouprole"
	slithub_role_model "gitea.dev/models/slithub/role"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"

	"xorm.io/builder"
)

// GroupRoleKey maps the D8 role of user in a group to an S29 predefined key: owner Owner, maintainer Maintain,
// member Reporter; "" when the user is not a member (contract S31 section 2). Only rows of the group and its
// ancestors count (restricted accounts: the group itself, grouprole), so a share never passes on a share.
func GroupRoleKey(ctx context.Context, user *user_model.User, groupID int64) (string, error) {
	for _, c := range []struct {
		f   func(context.Context, *user_model.User, int64) (bool, error)
		key string
	}{{grouprole.IsOwner, slithub_role_model.KeyOwner}, {grouprole.IsMaintainer, slithub_role_model.KeyMaintain}, {grouprole.IsMember, slithub_role_model.KeyReporter}} {
		ok, err := c.f(ctx, user, groupID)
		if err != nil || ok {
			return c.key, err
		}
	}
	return "", nil
}

// Cap is the lower of two predefined keys by rank.
func Cap(a, b string) string {
	ra, okA := slithub_role_model.Predefined(a)
	rb, okB := slithub_role_model.Predefined(b)
	if !okA || !okB {
		return ""
	}
	if rb.Rank < ra.Rank {
		return b
	}
	return a
}

// CappedKey is the role user gets through s: the lower of the mapped group role and the share's maximum, "" for none.
func CappedKey(ctx context.Context, user *user_model.User, s *Share) (string, error) {
	k, err := GroupRoleKey(ctx, user, s.GroupID)
	if err != nil || k == "" {
		return "", err
	}
	return Cap(k, s.MaxRole), nil
}

// RolesFor is the S29 ExtraRolesFunc of group sharing (BR-ORG-02-027 #1): per share that reaches repo through a
// receiving group of user, the capped key and the role assigned to that group (a predefined key or a custom role ID).
func RolesFor(ctx context.Context, repo *repo_model.Repository, user *user_model.User) (keys []string, ids []int64, err error) {
	if repo == nil || user == nil || user.ID <= 0 {
		return nil, nil, nil
	}
	shares, err := SharesReaching(ctx, repo)
	if err != nil {
		return nil, nil, err
	}
	for _, s := range shares {
		k, err := CappedKey(ctx, user, s)
		if err != nil {
			return nil, nil, err
		}
		if k == "" {
			continue
		}
		gk, gids, err := groupAssigned(ctx, s)
		if err != nil {
			return nil, nil, err
		}
		keys = append(append(keys, k), gk...)
		ids = append(ids, gids...)
	}
	return keys, ids, nil
}

// SharesReaching lists the unexpired shares that reach repo: of the repository and of its owner group and that
// group's ancestors.
func SharesReaching(ctx context.Context, repo *repo_model.Repository) ([]*Share, error) {
	rows := make([]*Share, 0)
	cond := builder.Or(
		builder.Eq{"kind": KindRepo, "target_id": repo.ID},
		builder.Eq{"kind": KindGroup}.And(builder.In("target_id", append([]int64{repo.OwnerID}, grouptree.Ancestors(repo.OwnerID)...))),
	)
	return rows, db.GetEngine(ctx).Where(cond.And(activeCond("expires_unix"))).OrderBy("id").Find(&rows)
}

// groupAssigned is the role assigned to the share's group at the share's object, capped by the share (contract
// S32 section 2, 016 Rule 2 and Rule 4): a predefined key within the max_role row (Row.Within, X15-22) kept, else the max_role key; a custom role within the max_role
// row (Row.Within, X13-14) kept as its ID, else the max_role key. An assignment older than the share does not count.
func groupAssigned(ctx context.Context, s *Share) (keys []string, ids []int64, err error) {
	target := slithub_role_model.ScopeRepo
	if s.Kind == KindGroup {
		target = slithub_role_model.ScopeOrg
	}
	a, err := slithub_role_model.GetAssignment(ctx, target, s.TargetID, slithub_role_model.PrincipalGroup, s.GroupID)
	if err != nil || a == nil || int64(a.CreatedUnix) < s.CreatedUnix {
		return nil, nil, err
	}
	if a.RoleID == 0 { // X15-22 (c): a predefined key within the max_role row on every axis, else the max_role key
		row, ok := slithub_role_model.Predefined(a.RoleKey)
		maxRow, okM := slithub_role_model.Predefined(s.MaxRole)
		if !ok || !okM {
			return nil, nil, nil
		}
		if row.Within(maxRow) {
			return []string{a.RoleKey}, nil, nil
		}
		return []string{s.MaxRole}, nil, nil
	}
	r, err := slithub_role_model.GetRole(ctx, a.RoleID)
	if err != nil {
		return nil, nil, err
	}
	maxRow, ok := slithub_role_model.Predefined(s.MaxRole)
	if !ok {
		return nil, nil, nil
	}
	if !r.Row().Within(maxRow) { // X13-14: rank, every unit mode and every extra permission within max_role
		return []string{s.MaxRole}, nil, nil
	}
	return nil, []int64{r.ID}, nil
}
