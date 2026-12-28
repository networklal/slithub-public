// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package branchrule

import (
	"context"
	"slices"
	"strconv"

	git_model "gitea.dev/models/git"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	slithub_apps_model "gitea.dev/models/slithub/apps"
	branchrule_model "gitea.dev/models/slithub/branchrule"
	"gitea.dev/models/slithub/role"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
)

func init() {
	git_model.SlithubPushListed = PushListed
	git_model.SlithubMergeListed = MergeListed
	git_model.SlithubBypassListed = BypassListed
}

// rank is the higher of the user's role grant and collaboration mode on the repository (R-7).
func rank(ctx context.Context, pb *git_model.ProtectedBranch, user *user_model.User, p access_model.Permission) (int, error) {
	grant, err := role.RepoGrant(ctx, pb.Repo, user)
	if err != nil {
		return 0, err
	}
	key := ""
	switch mode := p.UnitAccessMode(unit.TypeCode); {
	case mode >= perm.AccessModeAdmin:
		key = role.KeyOwner
	case mode == perm.AccessModeWrite:
		key = role.KeyDeveloper
	}
	row, _ := role.Predefined(key)
	return max(grant.Rank, row.Rank), nil
}

// matches reports whether an entry of one of the lists admits the user. A slithub entry admits only a real account
// that holds code write (R-24); any lookup error admits nobody.
func matches(ctx context.Context, pb *git_model.ProtectedBranch, user *user_model.User, p access_model.Permission, lists ...string) bool {
	if user == nil || user.ID <= 0 || !p.CanWrite(unit.TypeCode) {
		return false
	}
	ok, err := match(ctx, pb, user, p, lists)
	if err != nil {
		log.Error("branch rules: evaluate rule %d for user %d: %v", pb.ID, user.ID, err)
		return false
	}
	return ok
}

func match(ctx context.Context, pb *git_model.ProtectedBranch, user *user_model.User, p access_model.Permission, lists []string) (bool, error) {
	entries, err := branchrule_model.Entries(ctx, pb.ID)
	if err != nil {
		return false, err
	}
	userRank := -1
	for _, e := range entries {
		if !slices.Contains(lists, e.List) {
			continue
		}
		if err := pb.LoadRepo(ctx); err != nil {
			return false, err
		}
		if e.Kind == branchrule_model.KindRole {
			if userRank < 0 {
				if userRank, err = rank(ctx, pb, user, p); err != nil {
					return false, err
				}
			}
			row, known := role.Predefined(roleRanks[e.Value])
			if known && userRank >= row.Rank {
				return true, nil
			}
			continue
		}
		id, err := strconv.ParseInt(e.Value, 10, 64)
		if err != nil {
			return false, err
		}
		ok := false
		switch e.Kind {
		case branchrule_model.KindUser:
			ok = id == user.ID
		case branchrule_model.KindTeam:
			ok, err = organization.IsUserInTeams(ctx, user.ID, []int64{id})
		case branchrule_model.KindGroup: // direct members of a group that still has access (R-8)
			if ok, err = organization.IsOrganizationMember(ctx, id, user.ID); err == nil && ok {
				ok, err = groupHasAccess(ctx, pb.Repo, id)
			}
		case branchrule_model.KindApp:
			var app *slithub_apps_model.App
			if app, err = slithub_apps_model.GetApp(ctx, id); err == nil && app != nil && app.BotID == user.ID {
				ok, err = appCovers(ctx, app.ID, pb.Repo)
			}
		}
		if err != nil || ok {
			return ok && err == nil, err
		}
	}
	return false, nil
}

// PushListed reports whether a role, group or app entry of the push list admits the user (BR-REPO-05-013).
func PushListed(ctx context.Context, pb *git_model.ProtectedBranch, user *user_model.User, p access_model.Permission) bool {
	return matches(ctx, pb, user, p, branchrule_model.ListPush)
}

// MergeListed reports whether the user may merge through a role, group or app entry of the merge list, or because the
// rule has a push list that names them ("allowed to push and merge", R-11). Both need code write.
func MergeListed(ctx context.Context, pb *git_model.ProtectedBranch, userID int64, p access_model.Permission) bool {
	if userID <= 0 || !p.CanWrite(unit.TypeCode) {
		return false
	}
	user, err := user_model.GetUserByID(ctx, userID)
	if err != nil {
		log.Error("branch rules: merge list of rule %d, user %d: %v", pb.ID, userID, err)
		return false
	}
	return matches(ctx, pb, user, p, branchrule_model.ListMerge) || pb.CanPush && pb.EnableWhitelist && pb.CanUserPush(ctx, user, p)
}

func permissionOf(ctx context.Context, pb *git_model.ProtectedBranch, user *user_model.User) (p access_model.Permission, ok bool) {
	if user == nil || user.ID <= 0 {
		return p, false
	}
	err := pb.LoadRepo(ctx)
	if err == nil {
		p, err = access_model.GetIndividualUserRepoPermission(ctx, pb.Repo, user)
	}
	if err != nil {
		log.Error("branch rules: permission of user %d for rule %d: %v", user.ID, pb.ID, err)
		return p, false
	}
	return p, true
}

// BypassListed reports whether the user may force a merge through a role or app entry of the bypass list, or through
// any entry of the pull-request-only list (BR-REPO-05-016).
func BypassListed(ctx context.Context, pb *git_model.ProtectedBranch, user *user_model.User) bool {
	p, ok := permissionOf(ctx, pb, user)
	return ok && matches(ctx, pb, user, p, branchrule_model.ListBypass, branchrule_model.ListBypassPR)
}

// MayBypassPush reports whether the user may push past the push restriction: a member of the base bypass list or of a
// role or app entry of the "always" list. Pull-request-only entries and administrator status never count (R-13).
func MayBypassPush(ctx context.Context, pb *git_model.ProtectedBranch, user *user_model.User) bool {
	if !pb.EnableBypassAllowlist || user == nil || user.ID <= 0 {
		return false
	}
	// a delegated request: the service account is on the list too (BR-GOV-02-008)
	if !git_model.SlithubDelegateMay(ctx, pb.RepoID, user.ID, func(sa *user_model.User, _ access_model.Permission) bool {
		return MayBypassPush(ctx, pb, sa)
	}) {
		return false
	}
	if slices.Contains(pb.BypassAllowlistUserIDs, user.ID) {
		return true
	}
	if len(pb.BypassAllowlistTeamIDs) > 0 {
		in, err := organization.IsUserInTeams(ctx, user.ID, pb.BypassAllowlistTeamIDs)
		if err != nil {
			log.Error("branch rules: bypass teams of rule %d, user %d: %v", pb.ID, user.ID, err)
			return false
		}
		if in {
			return true
		}
	}
	p, ok := permissionOf(ctx, pb, user)
	return ok && matches(ctx, pb, user, p, branchrule_model.ListBypass)
}
