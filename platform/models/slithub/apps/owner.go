// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package apps

import (
	"context"
	"sort"
	"strings"

	"gitea.dev/models/db"
	slithub_delegation_model "gitea.dev/models/slithub/delegation"
	"gitea.dev/models/slithub/share"
	"gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/modules/util"
)

// OwnedAppNames lists the names of the apps the owners own, sorted (X13-32, D-116).
func OwnedAppNames(ctx context.Context, ownerIDs []int64) ([]string, error) {
	names := []string{}
	if len(ownerIDs) == 0 {
		return names, nil
	}
	if err := db.GetEngine(ctx).Table(new(App)).In("owner_id", ownerIDs).Cols("name").Find(&names); err != nil {
		return nil, err
	}
	sort.Strings(names)
	return names, nil
}

// RefuseOwnerWithApps refuses to delete an owner (path names it) that still owns apps: 409 rule apps (D-116).
func RefuseOwnerWithApps(ctx context.Context, ownerID int64, path string) error {
	names, err := OwnedAppNames(ctx, []int64{ownerID})
	if err != nil || len(names) == 0 {
		return err
	}
	return util.NewAlreadyExistErrorf("group: rule apps: %s owns apps %s; delete them first", path, strings.Join(names, ", "))
}

// DeleteOwnerRows deletes the slithub rows of a deleted organisation: its app installations and requests (CleanUser),
// the shares to or from it, its share policy, invitations and SSO enforcement, authorization and removal rows (X13-32),
// and the delegation grants and consents of its service accounts and members (X15-19, D-143).
func DeleteOwnerRows(ctx context.Context, ownerID int64) (int64, error) {
	n, err := CleanUser(ctx, ownerID)
	if err != nil {
		return n, err
	}
	e := db.GetEngine(ctx)
	c, err := e.Where("(kind = ? AND target_id = ?) OR group_id = ?", share.KindGroup, ownerID, ownerID).Delete(new(share.Share))
	n += c
	if err != nil {
		return n, err
	}
	for _, d := range []struct {
		col  string
		bean any
	}{
		{"org_id", new(share.SharePolicy)},
		{"org_id", new(share.Invitation)},
		{"owner_id", new(ssoenforce.Enforcement)},
		{"owner_id", new(ssoenforce.Authorization)},
		{"owner_id", new(ssoenforce.Removal)},
		{"org_id", new(slithub_delegation_model.Grant)},
		{"org_id", new(slithub_delegation_model.Consent)},
	} {
		c, err := e.Where(d.col+" = ?", ownerID).Delete(d.bean)
		n += c
		if err != nil {
			return n, err
		}
	}
	ssoenforce.ResetCache() // the AnyEnforced count may have changed
	return n, nil
}
