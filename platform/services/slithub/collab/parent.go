// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package collab

import (
	"context"
	"sort"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	slithub_team_model "gitea.dev/models/slithub/team"
	user_model "gitea.dev/models/user"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
)

// AllRepos is the access change row standing for every repository of the organisation.
const AllRepos = "*"

// GetParent returns the parent and child teams of a team to organisation members.
func GetParent(ctx context.Context, doer *user_model.User, team *organization.Team) (*api.SlithubTeamParent, error) {
	if _, err := memberOrOwner(ctx, doer, team.OrgID); err != nil {
		return nil, err
	}
	parents, err := slithub_team_model.OrgParents(ctx, team.OrgID)
	if err != nil {
		return nil, err
	}
	res := &api.SlithubTeamParent{TeamID: team.ID, ParentID: parents[team.ID], ChildIDs: []int64{}}
	for c, p := range parents {
		if p == team.ID {
			res.ChildIDs = append(res.ChildIDs, c)
		}
	}
	sort.Slice(res.ChildIDs, func(i, j int) bool { return res.ChildIDs[i] < res.ChildIDs[j] })
	return res, nil
}

// checkParent applies the parent rules (028 #2) and returns the organisation's parent map.
func checkParent(ctx context.Context, doer *user_model.User, team *organization.Team, parentID int64) (map[int64]int64, error) {
	owner, err := memberOrOwner(ctx, doer, team.OrgID)
	if err != nil {
		return nil, err
	}
	parents, err := slithub_team_model.OrgParents(ctx, team.OrgID)
	if err != nil {
		return nil, err
	}
	if !owner {
		ok := !team.IsOwnerTeam()
		for _, id := range []int64{team.ID, parents[team.ID], parentID} {
			if ok && id != 0 {
				if ok, err = slithub_team_model.IsMaintainer(ctx, id, doer.ID); err != nil {
					return nil, err
				}
			}
		}
		if !ok {
			return nil, refuse(util.ErrPermissionDenied, "team", "parent", "changing the parent of a team needs an owner or a maintainer of both teams")
		}
	}
	if team.IsOwnerTeam() {
		return nil, refuse(invalid, "team", "owner_team", "the Owners team cannot be nested")
	}
	if parentID == 0 {
		return parents, nil
	}
	org, err := organization.GetOrgByID(ctx, team.OrgID)
	if err != nil {
		return nil, err
	}
	parent, err := organization.GetTeamByID(ctx, parentID)
	if err != nil && !organization.IsErrTeamNotExist(err) {
		return nil, err
	}
	if parent == nil || parent.OrgID != team.OrgID {
		return nil, refuse(invalid, "team", "parent_org", "the parent must be a team of %s", org.Name)
	}
	if parent.IsOwnerTeam() {
		return nil, refuse(invalid, "team", "owner_team", "the Owners team cannot be nested")
	}
	if slithub_team_model.WouldCycle(parents, team.ID, parentID) {
		return nil, refuse(invalid, "team", "parent_cycle", "%s is %s or one of its child teams; the change would create a cycle", parent.Name, team.Name)
	}
	return parents, nil
}

// chainModes is the effective mode of a team and its ancestors: on every repository (all) and per repository.
func chainModes(ctx context.Context, parents map[int64]int64, team *organization.Team) (all perm.AccessMode, per map[string]perm.AccessMode, err error) {
	per = map[string]perm.AccessMode{}
	ids := append([]int64{team.ID}, slithub_team_model.Ancestors(parents, team.ID)...)
	for _, id := range ids {
		t := team
		if id != team.ID {
			if t, err = organization.GetTeamByID(ctx, id); err != nil {
				if organization.IsErrTeamNotExist(err) {
					err = nil
					continue
				}
				return all, per, err
			}
		}
		mode := teamHighestMode(ctx, t)
		if t.IncludesAllRepositories {
			all = max(all, mode)
			continue
		}
		repos, err := repo_model.GetTeamRepositories(ctx, &repo_model.SearchTeamRepoOptions{TeamID: t.ID, SlithubHidePending: true}) // only the preview reads it: a pending repository is not named
		if err != nil {
			return all, per, err
		}
		for _, r := range repos {
			per[r.Name] = max(per[r.Name], mode)
		}
	}
	return all, per, nil
}

func modeName(m perm.AccessMode) string {
	if m == perm.AccessModeNone {
		return "none"
	}
	return m.ToString()
}

// preview computes the access change of moving team under parentID.
func preview(ctx context.Context, parents map[int64]int64, team *organization.Team, parentID int64) (*api.SlithubTeamAccessChange, error) {
	allB, perB, err := chainModes(ctx, parents, team)
	if err != nil {
		return nil, err
	}
	after := make(map[int64]int64, len(parents)+1)
	for k, v := range parents {
		after[k] = v
	}
	if parentID == 0 {
		delete(after, team.ID)
	} else {
		after[team.ID] = parentID
	}
	allA, perA, err := chainModes(ctx, after, team)
	if err != nil {
		return nil, err
	}
	res := &api.SlithubTeamAccessChange{TeamID: team.ID, ParentIDBefore: parents[team.ID], ParentIDAfter: parentID, Changes: []*api.SlithubRepoAccessChange{}}
	if allB != allA {
		res.Changes = append(res.Changes, &api.SlithubRepoAccessChange{Repo: AllRepos, Before: modeName(allB), After: modeName(allA)})
	}
	names := map[string]bool{}
	for n := range perB {
		names[n] = true
	}
	for n := range perA {
		names[n] = true
	}
	sorted := make([]string, 0, len(names))
	for n := range names {
		sorted = append(sorted, n)
	}
	sort.Strings(sorted)
	for _, n := range sorted {
		b, a := max(perB[n], allB), max(perA[n], allA)
		if a != b {
			res.Changes = append(res.Changes, &api.SlithubRepoAccessChange{Repo: n, Before: modeName(b), After: modeName(a)})
		}
	}
	res.Members = int64(team.NumMembers)
	for _, d := range slithub_team_model.Descendants(parents, team.ID) {
		if t, err := organization.GetTeamByID(ctx, d); err == nil {
			res.Members += int64(t.NumMembers)
		}
	}
	return res, nil
}

// PreviewParent returns the access change of a parent change and writes nothing (028 #3).
func PreviewParent(ctx context.Context, doer *user_model.User, team *organization.Team, parentID int64) (*api.SlithubTeamAccessChange, error) {
	parents, err := checkParent(ctx, doer, team, parentID)
	if err != nil {
		return nil, err
	}
	return preview(ctx, parents, team, parentID)
}

// SetParent applies a parent change and records team_parent_set.
func SetParent(ctx context.Context, doer *user_model.User, team *organization.Team, parentID int64) (*api.SlithubTeamAccessChange, error) {
	parents, err := checkParent(ctx, doer, team, parentID)
	if err != nil {
		return nil, err
	}
	res, err := preview(ctx, parents, team, parentID)
	if err != nil {
		return nil, err
	}
	org, err := organization.GetOrgByID(ctx, team.OrgID)
	if err != nil {
		return nil, err
	}
	if err := db.WithTx(ctx, func(ctx context.Context) error {
		if err := slithub_team_model.SetParent(ctx, team.ID, team.OrgID, parentID); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionTeamParentSet, audit.ScopeFromUser(org.AsUser()),
			map[string]any{"team_id": team.ID, "parent_id": res.ParentIDBefore},
			map[string]any{"team_id": team.ID, "parent_id": parentID})
	}); err != nil {
		return nil, err
	}
	res.Applied = true
	return res, nil
}
