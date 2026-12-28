// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package group stores the group tree and the redirects of moved groups (F5).
package group

import (
	"context"
	"strings"
	"sync"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/slithub/grouprole"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"

	"xorm.io/builder"
	"xorm.io/xorm"
)

// GroupTree is the row of one subgroup.
type GroupTree struct {
	OrgID        int64  `xorm:"pk"`
	ParentID     int64  `xorm:"NOT NULL INDEX UNIQUE(s)"`
	Segment      string `xorm:"VARCHAR(40) NOT NULL"`
	LowerSegment string `xorm:"VARCHAR(40) NOT NULL UNIQUE(s)"`
	Depth        int    `xorm:"NOT NULL"`
}

func (GroupTree) TableName() string { return "slithub_group_tree" }

// GroupPathRedirect maps an old path of a moved group to the group.
type GroupPathRedirect struct {
	ID           int64              `xorm:"pk autoincr"`
	LowerOldPath string             `xorm:"VARCHAR(820) NOT NULL UNIQUE"`
	OrgID        int64              `xorm:"NOT NULL INDEX"`
	CreatedUnix  timeutil.TimeStamp `xorm:"NOT NULL"`
}

func (GroupPathRedirect) TableName() string { return "slithub_group_path_redirect" }

func init() {
	db.RegisterModel(new(GroupTree))
	db.RegisterModel(new(GroupPathRedirect))
}

// loadMu serializes refreshes so their pending, tree and version publications cannot interleave (A-314).
var loadMu sync.Mutex

// Load reads every row and the names of the roots and swaps the grouptree cache.
func Load(ctx context.Context) error {
	return load(ctx, loadPending)
}

func load(ctx context.Context, readPending func(context.Context) error) error {
	// Publish only committed data (A-183).
	if db.InTransaction(ctx) {
		return nil
	}
	loadMu.Lock()
	defer loadMu.Unlock()

	v, err := readVersion(ctx)
	if err != nil {
		return err
	}
	var rows []*GroupTree
	if err := db.GetEngine(ctx).Find(&rows); err != nil {
		return err
	}
	var redirects []*GroupPathRedirect
	if err := db.GetEngine(ctx).Find(&redirects); err != nil {
		return err
	}
	inTree := make(map[int64]bool, len(rows))
	for _, r := range rows {
		inTree[r.OrgID] = true
	}
	var rootIDs []int64
	for _, r := range rows {
		if !inTree[r.ParentID] {
			rootIDs = append(rootIDs, r.ParentID)
		}
	}
	for _, r := range redirects {
		if !inTree[r.OrgID] { // a moved group that became top-level keeps its old paths (BR-ORG-01-034)
			rootIDs = append(rootIDs, r.OrgID)
		}
	}
	rootNames := map[int64]string{}
	if len(rootIDs) > 0 {
		var users []*user_model.User
		if err := db.GetEngine(ctx).In("id", rootIDs).Cols("id", "name").Find(&users); err != nil {
			return err
		}
		for _, u := range users {
			rootNames[u.ID] = u.Name
		}
	}
	nodes := make([]grouptree.Node, 0, len(rows))
	for _, r := range rows {
		nodes = append(nodes, grouptree.Node{OrgID: r.OrgID, ParentID: r.ParentID, Segment: r.Segment, Depth: r.Depth})
	}
	rs := make([]grouptree.Redirect, 0, len(redirects))
	for _, r := range redirects {
		rs = append(rs, grouptree.Redirect{LowerOldPath: r.LowerOldPath, OrgID: r.OrgID})
	}
	if err := readPending(ctx); err != nil { // BR-ORG-01-028
		return err
	}
	grouptree.Replace(nodes, rootNames, rs)
	loadedVersion.Store(v)
	return nil
}

// Reload loads the tree again and logs a failure; the hooks after an organisation or user change call it (X-17).
func Reload(ctx context.Context) {
	if err := Load(ctx); err != nil {
		log.Error("slithub group tree: reload failed")
	}
}

// Insert adds the row of a new subgroup.
func Insert(ctx context.Context, n *GroupTree) error {
	return withVersion(ctx, func(ctx context.Context) error {
		n.LowerSegment = strings.ToLower(n.Segment)
		return db.Insert(ctx, n)
	})
}

// SetInternalName renames a new subgroup's organisation to sg-<id> (D6).
func SetInternalName(ctx context.Context, orgID int64) error {
	return withVersion(ctx, func(ctx context.Context) error {
		name := grouptree.InternalName(orgID)
		// one UPDATE ... WHERE id = ?; through xorm so the table name is quoted for every database
		_, err := db.GetEngine(ctx).ID(orgID).Cols("name", "lower_name").NoAutoTime().Update(&user_model.User{Name: name, LowerName: name})
		return err
	})
}

// Move gives a subgroup a new parent and segment; its descendants' depth moves by the same delta.
func Move(ctx context.Context, orgID, newParentID int64, newSegment string, newDepth int) error {
	return withVersion(ctx, func(ctx context.Context) error {
		delta := newDepth - grouptree.Depth(orgID)
		if _, err := db.GetEngine(ctx).Where("org_id = ?", orgID).Cols("parent_id", "segment", "lower_segment", "depth").
			Update(&GroupTree{ParentID: newParentID, Segment: newSegment, LowerSegment: strings.ToLower(newSegment), Depth: newDepth}); err != nil {
			return err
		}
		return shiftDepth(ctx, orgID, delta)
	})
}

// AddRedirect stores lowerOldPath -> orgID, replacing a row with the same path.
func AddRedirect(ctx context.Context, lowerOldPath string, orgID int64) error {
	return withVersion(ctx, func(ctx context.Context) error {
		if err := DeleteRedirect(ctx, lowerOldPath); err != nil {
			return err
		}
		return db.Insert(ctx, &GroupPathRedirect{LowerOldPath: lowerOldPath, OrgID: orgID, CreatedUnix: timeutil.TimeStampNow()})
	})
}

// DeleteRedirect removes the redirect of one path.
func DeleteRedirect(ctx context.Context, lowerPath string) error {
	return withVersion(ctx, func(ctx context.Context) error {
		_, err := db.GetEngine(ctx).Where("lower_old_path = ?", lowerPath).Delete(&GroupPathRedirect{})
		return err
	})
}

// DeleteRedirectsUnder removes every redirect whose path starts with lowerPrefix ("g1/").
func DeleteRedirectsUnder(ctx context.Context, lowerPrefix string) error {
	return withVersion(ctx, func(ctx context.Context) error {
		var cands []*GroupPathRedirect
		if err := db.GetEngine(ctx).Where(builder.Like{"lower_old_path", lowerPrefix + "%"}).Find(&cands); err != nil {
			return err
		}
		var ids []int64
		for _, c := range cands {
			if strings.HasPrefix(c.LowerOldPath, lowerPrefix) { // drops "_" wildcard matches
				ids = append(ids, c.ID)
			}
		}
		if len(ids) == 0 {
			return nil
		}
		_, err := db.GetEngine(ctx).In("id", ids).Delete(&GroupPathRedirect{})
		return err
	})
}

// HasChildren checks for direct subgroups using the caller's database context.
func HasChildren(ctx context.Context, orgID int64) (bool, error) {
	return db.GetEngine(ctx).Where("parent_id = ?", orgID).Exist(new(GroupTree))
}

// DeleteNode removes the row and redirects of a deleted subgroup; a group with subgroups is refused.
func DeleteNode(ctx context.Context, orgID int64) error {
	return withVersion(ctx, func(ctx context.Context) error {
		has, err := HasChildren(ctx, orgID)
		if err != nil {
			return err
		}
		if has {
			return util.ErrorWrap(util.ErrInvalidArgument, "group has subgroups; delete them first")
		}
		if _, err := db.GetEngine(ctx).Where("org_id = ?", orgID).Delete(&GroupTree{}); err != nil {
			return err
		}
		_, err = db.GetEngine(ctx).Where("org_id = ?", orgID).Delete(&GroupPathRedirect{})
		return err
	})
}

// InheritedTeams adds the doer's owner and all-repository teams of every ancestor of ownerID to teams (D9).
func InheritedTeams(ctx context.Context, teams organization.TeamList, ownerID int64, doer *user_model.User) (organization.TeamList, error) {
	if doer == nil || doer.IsRestricted {
		return teams, nil
	}
	for _, anc := range grouptree.Ancestors(ownerID) {
		ts, err := organization.GetUserOrgTeams(ctx, anc, doer.ID)
		if err != nil {
			return nil, err
		}
		for _, t := range ts {
			if t.IsOwnerTeam() || t.IncludesAllRepositories {
				teams = append(teams, t)
			}
		}
	}
	return teams, nil
}

// ListChildren lists the subgroups of parentID the doer may see, filtered in SQL before paging; publicOnly keeps
// only public subgroups (a public-only token, X-04).
func ListChildren(ctx context.Context, parentID int64, doer *user_model.User, publicOnly bool, opts db.ListOptions) ([]*organization.Organization, int64, error) {
	cond := builder.NewCond().And(builder.Eq{"slithub_group_tree.parent_id": parentID})
	if publicOnly {
		cond = cond.And(builder.Eq{"`user`.visibility": structs.VisibleTypePublic})
	}
	if doer == nil || !doer.IsAdmin {
		member := false
		if doer != nil && !doer.IsRestricted {
			var err error
			if member, err = grouprole.IsMember(ctx, doer, parentID); err != nil {
				return nil, 0, err
			}
		}
		if !member {
			if c := user_model.BuildCanSeeUserCondition(doer); c != nil {
				cond = cond.And(c)
			}
		}
	}
	join := func() *xorm.Session {
		return db.GetEngine(ctx).Table("user").Join("INNER", "slithub_group_tree", "slithub_group_tree.org_id = `user`.id").Where(cond)
	}
	total, err := join().Count(new(user_model.User))
	if err != nil {
		return nil, 0, err
	}
	sess := join().OrderBy("slithub_group_tree.lower_segment")
	if opts.PageSize > 0 {
		db.SetSessionPagination(sess, &opts)
	}
	orgs := make([]*organization.Organization, 0, opts.PageSize)
	if err := sess.Select("`user`.*").Find(&orgs); err != nil {
		return nil, 0, err
	}
	return orgs, total, nil
}

// FirstOpenChild returns the first direct child of orgID that is more visible than v: kind "subgroup" and its segment,
// or kind "repository" and its name; ("", "", nil) when none (BR-ORG-01-015). Subgroups come first, ordered by lower
// segment, then repositories by lower name; a repository has no internal level, so only a private v checks them.
func FirstOpenChild(ctx context.Context, orgID int64, v structs.VisibleType) (kind, name string, err error) {
	var segs []string
	if err = db.GetEngine(ctx).Table("user").
		Join("INNER", "slithub_group_tree", "slithub_group_tree.org_id = `user`.id").
		Where(builder.Eq{"slithub_group_tree.parent_id": orgID}.And(builder.Lt{"`user`.visibility": v})).
		OrderBy("slithub_group_tree.lower_segment").Limit(1).
		Select("slithub_group_tree.segment").Find(&segs); err != nil {
		return "", "", err
	}
	if len(segs) > 0 {
		return "subgroup", segs[0], nil
	}
	if v != structs.VisibleTypePrivate {
		return "", "", nil
	}
	var repos []string
	if err = db.GetEngine(ctx).Table("repository").
		Where(builder.Eq{"owner_id": orgID, "is_private": false}).
		OrderBy("lower_name").Limit(1).Cols("name").Find(&repos); err != nil {
		return "", "", err
	}
	if len(repos) > 0 {
		return "repository", repos[0], nil
	}
	return "", "", nil
}
