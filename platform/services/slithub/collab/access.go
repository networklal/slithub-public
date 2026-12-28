// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package collab

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/grouprole"
	slithub_role_model "gitea.dev/models/slithub/role"
	slithub_share "gitea.dev/models/slithub/share"
	slithub_team_model "gitea.dev/models/slithub/team"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/services/convert"

	"xorm.io/builder"
)

// source kinds of the access list (contract S14 section 5)
const (
	SourceDirect      = "direct"
	SourceTeam        = "team"
	SourceParentTeam  = "parent_team"
	SourceOrgBase     = "org_base"
	SourceAllRepoRole = "all_repo_role"
	SourceOwner       = "owner"
	SourceGroup       = "group"
	SourceRole        = "role"  // an assigned role (X21b finding 13)
	SourceShare       = "share" // a group share; unnamed: the receiving group may be hidden from a repository admin
)

type sources map[int64][]*api.SlithubAccessSource

func (s sources) add(uid int64, kind, name string) {
	for _, x := range s[uid] {
		if x.Kind == kind && x.Name == name {
			return
		}
	}
	s[uid] = append(s[uid], &api.SlithubAccessSource{Kind: kind, Name: name})
}

func (s sources) addAll(uids []int64, kind, name string) {
	for _, id := range uids {
		s.add(id, kind, name)
	}
}

// gatherSources collects every user with a source of access to the repository.
func gatherSources(ctx context.Context, repo *repo_model.Repository) (sources, error) {
	src := sources{}
	collabs, _, err := repo_model.GetCollaborators(ctx, &repo_model.FindCollaborationOptions{RepoID: repo.ID, ListOptions: db.ListOptionsAll})
	if err != nil {
		return nil, err
	}
	for _, c := range collabs {
		src.add(c.ID, SourceDirect, "")
	}
	if err := repo.LoadOwner(ctx); err != nil {
		return nil, err
	}
	holders, err := slithub_role_model.RepoRoleHolders(ctx, repo)
	if err != nil {
		return nil, err
	}
	src.addAll(holders, SourceRole, "")
	shares, err := slithub_share.SharesReaching(ctx, repo)
	if err != nil {
		return nil, err
	}
	for _, s := range shares {
		if s.MaxRole == slithub_role_model.KeyMinimal { // grants no read unit
			continue
		}
		ids, err := grouprole.MemberIDs(ctx, s.GroupID)
		if err != nil {
			return nil, err
		}
		src.addAll(ids, SourceShare, "")
	}
	if !repo.Owner.IsOrganization() {
		src.add(repo.OwnerID, SourceOwner, "")
		return src, nil
	}
	orgID := repo.OwnerID
	teams, err := organization.FindOrgTeams(ctx, orgID)
	if err != nil {
		return nil, err
	}
	parents, err := slithub_team_model.OrgParents(ctx, orgID)
	if err != nil {
		return nil, err
	}
	byID := make(map[int64]*organization.Team, len(teams))
	for _, t := range teams {
		byID[t.ID] = t
	}
	for _, t := range teams {
		if !slithub_team_model.ReachesRepo(ctx, t, repo.ID) {
			continue
		}
		ids, err := teamUIDs(ctx, t.ID)
		if err != nil {
			return nil, err
		}
		if t.IsOwnerTeam() {
			src.addAll(ids, SourceOwner, "")
			continue
		}
		src.addAll(ids, SourceTeam, t.Name)
		for _, d := range slithub_team_model.Descendants(parents, t.ID) {
			if byID[d] == nil {
				continue
			}
			ids, err := teamUIDs(ctx, d)
			if err != nil {
				return nil, err
			}
			src.addAll(ids, SourceParentTeam, t.Name)
		}
	}
	nonRestricted := func(cond builder.Cond) ([]int64, error) {
		ids := make([]int64, 0)
		err := db.GetEngine(ctx).Table("`user`").Where(cond.And(builder.Eq{"is_restricted": false})).Cols("id").Find(&ids)
		return ids, err
	}
	orgIDs := append([]int64{orgID}, grouptree.Ancestors(orgID)...)
	if slithub_team_model.BasePermission(orgID) > perm.AccessModeNone {
		ids, err := nonRestricted(builder.In("id", builder.Select("uid").From("org_user").Where(builder.In("org_id", orgIDs))))
		if err != nil {
			return nil, err
		}
		src.addAll(ids, SourceOrgBase, "")
	}
	ids, err := nonRestricted(builder.In("id", builder.Select("uid").From("slithub_org_repo_role").Where(builder.In("org_id", orgIDs))))
	if err != nil {
		return nil, err
	}
	src.addAll(ids, SourceAllRepoRole, "")
	for _, anc := range orgIDs[1:] {
		ancOrg, err := organization.GetOrgByID(ctx, anc)
		if err != nil {
			continue
		}
		ts, err := organization.FindOrgTeams(ctx, anc)
		if err != nil {
			return nil, err
		}
		for _, t := range ts {
			if !t.IsOwnerTeam() && !t.IncludesAllRepositories {
				continue
			}
			ids, err := nonRestricted(builder.In("id", builder.Select("uid").From("team_user").Where(builder.Eq{"team_id": t.ID})))
			if err != nil {
				return nil, err
			}
			src.addAll(ids, SourceGroup, ancOrg.Name)
		}
	}
	return src, nil
}

func effectiveMode(p access_model.Permission) perm.AccessMode {
	m := p.AccessMode
	for _, u := range []unit.Type{unit.TypeCode, unit.TypeIssues, unit.TypePullRequests, unit.TypeWiki, unit.TypeReleases} {
		m = max(m, p.UnitAccessMode(u))
	}
	return m
}

// AccessList lists every user with access to the repository with the effective mode and each source (008 #3).
func AccessList(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, opts db.ListOptions) ([]*api.SlithubAccessEntry, int64, error) {
	if doer == nil {
		return nil, 0, util.ErrNotExist
	}
	p, err := access_model.GetDoerRepoPermission(ctx, repo, doer) // slithub: BR-GOV-02-008
	if err != nil {
		return nil, 0, err
	}
	if !p.HasAnyUnitAccess() {
		return nil, 0, util.ErrNotExist
	}
	if !p.IsAdmin() {
		return nil, 0, refuse(util.ErrPermissionDenied, "repo", "admin", "only repository administrators view the access list")
	}
	src, err := gatherSources(ctx, repo)
	if err != nil {
		return nil, 0, err
	}
	ids := make([]int64, 0, len(src))
	for id := range src {
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return []*api.SlithubAccessEntry{}, 0, nil
	}
	sess := db.GetEngine(ctx).Where(builder.In("id", ids)).OrderBy("lower_name")
	if !opts.ListAll {
		db.SetSessionPagination(sess, &opts)
	}
	users := make([]*user_model.User, 0)
	total, err := sess.FindAndCount(&users)
	if err != nil {
		return nil, 0, err
	}
	res := make([]*api.SlithubAccessEntry, 0, len(users))
	for _, u := range users {
		up, err := access_model.GetIndividualUserRepoPermission(ctx, repo, u)
		if err != nil {
			return nil, 0, err
		}
		res = append(res, &api.SlithubAccessEntry{User: convert.ToUser(ctx, u, doer), Permission: modeName(effectiveMode(up)), Sources: src[u.ID]})
	}
	return res, total, nil
}
