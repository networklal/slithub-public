// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package group

import (
	"context"
	"slices"

	"gitea.dev/models/db"
	"gitea.dev/models/slithub/delegation"
	"gitea.dev/modules/slithub/grouptree"

	"xorm.io/builder"
)

// SubtreeIDs reads orgID and its descendants from the database, parents first.
func SubtreeIDs(ctx context.Context, orgID int64) ([]int64, error) {
	ids := []int64{orgID}
	seen := map[int64]struct{}{orgID: {}}
	for first := 0; first < len(ids); {
		end := len(ids)
		var children []int64
		if err := db.GetEngine(ctx).Table(new(GroupTree)).In("parent_id", ids[first:end]).
			Cols("org_id").Asc("org_id").Find(&children); err != nil {
			return nil, err
		}
		for _, id := range children {
			if _, ok := seen[id]; !ok {
				seen[id] = struct{}{}
				ids = append(ids, id)
			}
		}
		first = end
	}
	return ids, nil
}

// shiftDepth moves the depth of every group below orgID by delta.
func shiftDepth(ctx context.Context, orgID int64, delta int) error {
	return withVersion(ctx, func(ctx context.Context) error {
		ids, err := SubtreeIDs(ctx, orgID)
		if err != nil {
			return err
		}
		below := ids[1:]
		if delta == 0 || len(below) == 0 {
			return nil
		}
		_, err = db.GetEngine(ctx).In("org_id", below).Incr("depth", delta).Update(&GroupTree{})
		return err
	})
}

// Attach inserts the row of a former top-level group below parentID at depth; its descendants move down by the
// same number of levels (depth - 1, a root is level 1) (BR-ORG-01-034).
func Attach(ctx context.Context, orgID, parentID int64, segment string, depth int) error {
	return withVersion(ctx, func(ctx context.Context) error {
		if err := Insert(ctx, &GroupTree{OrgID: orgID, ParentID: parentID, Segment: segment, Depth: depth}); err != nil {
			return err
		}
		return shiftDepth(ctx, orgID, depth-1)
	})
}

// Detach deletes the row of a subgroup that becomes top-level, keeping its redirects; its descendants move up by
// the levels it loses (BR-ORG-01-034).
func Detach(ctx context.Context, orgID int64) error {
	return withVersion(ctx, func(ctx context.Context) error {
		old := grouptree.Depth(orgID)
		if _, err := db.GetEngine(ctx).Where("org_id = ?", orgID).Delete(&GroupTree{}); err != nil {
			return err
		}
		return shiftDepth(ctx, orgID, 1-old)
	})
}

// DeleteOwnerSecrets deletes the Actions secrets owned by the groups orgIDs (not those of their repositories) and
// returns how many (BR-ORG-01-034 Rule 1).
func DeleteOwnerSecrets(ctx context.Context, orgIDs []int64) (int64, error) {
	if len(orgIDs) == 0 {
		return 0, nil
	}
	// shortcut: table by name; models/secret imports models/actions, which this model package must not pull in
	sql, args, err := builder.Delete(builder.In("owner_id", orgIDs).And(builder.Eq{"repo_id": 0})).From("secret").ToSQL()
	if err != nil {
		return 0, err
	}
	res, err := db.GetEngine(ctx).Exec(append([]any{sql}, args...)...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DeleteLostConsents deletes the delegation consents of the groups orgIDs (moved group first, then its subtree)
// whose user is a member neither of that group, nor of a group between it and the moved group, nor of one of
// newAncestors (D-143, BR-ORG-01-034 Rule 1). It returns how many.
func DeleteLostConsents(ctx context.Context, orgIDs, newAncestors []int64) (int64, error) {
	var total int64
	for _, id := range orgIDs {
		keep := []int64{id}
		if id != orgIDs[0] {
			for _, a := range grouptree.Ancestors(id) {
				keep = append(keep, a)
				if a == orgIDs[0] {
					break
				}
			}
		}
		keep = append(keep, newAncestors...)
		keep = slices.Compact(keep)
		n, err := db.GetEngine(ctx).Where(builder.Eq{"org_id": id}.
			And(builder.NotIn("user_id", builder.Select("uid").From("org_user").Where(builder.In("org_id", keep))))).
			Delete(new(delegation.Consent))
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}
