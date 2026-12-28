// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package collab

import (
	"testing"
	"time"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	slithub_role_model "gitea.dev/models/slithub/role"
	slithub_share "gitea.dev/models/slithub/share"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func kindUsers(src sources, kind string) []int64 {
	ids := []int64{}
	for id, list := range src {
		for _, s := range list {
			if s.Kind == kind {
				ids = append(ids, id)
				break
			}
		}
	}
	return ids
}

func assign(t *testing.T, a slithub_role_model.Assignment) {
	_, err := slithub_role_model.SetAssignment(t.Context(), &a)
	require.NoError(t, err)
}

// X21b finding 13, the role source: every principal type whose role reaches the repository, and nobody else.
func TestAccessListRoleSource(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3}) // of organisation 3
	row := func(target string, targetID int64, principal string, id int64, key string) {
		assign(t, slithub_role_model.Assignment{TargetType: target, TargetID: targetID, PrincipalType: principal, PrincipalID: id, RoleKey: key})
	}
	custom := func(scope, base, name string, owner int64) int64 {
		r := &slithub_role_model.Role{Scope: scope, OwnerID: owner, Name: name, BaseRole: base}
		require.NoError(t, slithub_role_model.CreateRole(ctx, r))
		return r.ID
	}
	const user, repoScope = slithub_role_model.PrincipalUser, slithub_role_model.ScopeRepo
	row(repoScope, repo.ID, user, 5, "guest")
	row(repoScope, repo.ID, user, 11, "minimal")              // no read unit
	row(slithub_role_model.ScopeOrg, 3, user, 10, "reporter") // organisation role of a non-member
	row(slithub_role_model.ScopeOrg, 3, user, 4, "reporter")  // organisation role of a member
	row(repoScope, 1, user, 14, "reporter")                   // another repository
	assign(t, slithub_role_model.Assignment{TargetType: repoScope, TargetID: repo.ID, PrincipalType: user, PrincipalID: 9,
		RoleID: custom(repoScope, "triage", "c", repo.ID)})
	assign(t, slithub_role_model.Assignment{TargetType: slithub_role_model.ScopeInstance, PrincipalType: user, PrincipalID: 12,
		RoleID: custom(slithub_role_model.ScopeInstance, slithub_role_model.KeySecurityManager, "i", 0)})

	team := newTeam(t, "p21-role", false)
	require.NoError(t, db.Insert(ctx, &organization.TeamUser{OrgID: 3, TeamID: team.ID, UID: 8}))
	row(repoScope, repo.ID, slithub_role_model.PrincipalTeam, team.ID, "developer")

	_, err := db.GetEngine(ctx).Exec("INSERT INTO login_source (id, type, name, is_active) VALUES (99, 2, 'p21', ?)", true)
	require.NoError(t, err)
	orgGroup, err := slithub_role_model.GetOrCreateDirGroup(ctx, 99, "org-devs", 1)
	require.NoError(t, err)
	repoGroup, err := slithub_role_model.GetOrCreateDirGroup(ctx, 99, "repo-devs", 1)
	require.NoError(t, err)
	require.NoError(t, db.Insert(ctx, &slithub_role_model.DirMember{DirgroupID: orgGroup.ID, UserID: 13}))
	require.NoError(t, db.Insert(ctx, &slithub_role_model.DirMember{DirgroupID: repoGroup.ID, UserID: 15}))
	row(slithub_role_model.ScopeOrg, 3, slithub_role_model.PrincipalDirGroup, orgGroup.ID, "developer") // user 13 is no member
	row(repoScope, repo.ID, slithub_role_model.PrincipalDirGroup, repoGroup.ID, "developer")

	src, err := gatherSources(ctx, repo)
	require.NoError(t, err)
	got := kindUsers(src, "role")
	assert.ElementsMatch(t, []int64{4, 5, 8, 9, 12, 15}, got)
	for _, id := range got {
		g, err := slithub_role_model.ResolveRepoRole(ctx, repo, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id}))
		require.NoError(t, err)
		assert.True(t, g.Found, "user %d: the list and the permission check agree", id)
	}
}

// X21b finding 13, the share source: direct and inherited members of the receiving group of an active share.
func TestAccessListShareSource(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	grouptree.Replace([]grouptree.Node{{OrgID: 6, ParentID: 19, Segment: "c", Depth: 2}}, map[int64]string{19: "org19"}, nil)
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
	for uid, org := range map[int64]int64{14: 6, 16: 19, 18: 19, 27: 7, 21: 17} {
		require.NoError(t, db.Insert(ctx, &organization.OrgUser{UID: uid, OrgID: org}))
	}
	_, err := db.GetEngine(ctx).Exec("UPDATE `user` SET is_restricted = ? WHERE id = ?", true, 18)
	require.NoError(t, err)
	share := func(kind string, target, group int64, role string, expires int64) {
		require.NoError(t, db.Insert(ctx, &slithub_share.Share{Kind: kind, TargetID: target, GroupID: group, MaxRole: role, ExpiresUnix: expires}))
	}
	share(slithub_share.KindRepo, repo.ID, 6, "developer", 0)
	share(slithub_share.KindRepo, repo.ID, 7, "developer", time.Now().Add(-time.Hour).Unix()) // expired
	share(slithub_share.KindRepo, repo.ID, 17, "minimal", 0)                                  // grants no read unit

	src, err := gatherSources(ctx, repo)
	require.NoError(t, err)
	got := kindUsers(src, "share")
	assert.Contains(t, got, int64(14), "direct member")
	assert.Contains(t, got, int64(16), "member of the parent of the receiving group")
	for _, id := range []int64{18, 27, 21} {
		assert.NotContains(t, got, id)
	}
}
