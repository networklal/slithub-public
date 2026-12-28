// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migimport // slithub: BR-MIG-04-015

import (
	"context"
	"fmt"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	perm_model "gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_placeholder_model "gitea.dev/models/slithub/placeholder"
	slithub_role_model "gitea.dev/models/slithub/role"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web/middleware"
	slithub_role "gitea.dev/services/slithub/role"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMapRole(t *testing.T) {
	for source, want := range map[string]string{"owner": "maintain", "admin": "maintain", "write": "write", "read": "read", "none": "", "": ""} {
		assert.Equal(t, want, MapRole(source), source)
	}
}

type members struct {
	ctx    context.Context
	doer   *user_model.User // owner of org3
	target *user_model.User // no member
	repo   *repo_model.Repository
}

func setupMembers(t *testing.T) members {
	require.NoError(t, unittest.PrepareTestDatabase())
	return members{
		ctx:    t.Context(),
		doer:   unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}),
		target: unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5}),
		repo:   unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3}),
	}
}

func (m members) mode(t *testing.T, userID int64) perm_model.AccessMode {
	c := &repo_model.Collaboration{}
	has, err := db.GetEngine(m.ctx).Where("repo_id = ? AND user_id = ?", m.repo.ID, userID).Get(c)
	require.NoError(t, err)
	if !has {
		return perm_model.AccessModeNone
	}
	return c.Mode
}

func (m members) roleRows(t *testing.T) map[int64]string {
	rows, err := slithub_role.CollaboratorRoles(m.ctx, m.repo)
	require.NoError(t, err)
	return rows
}

func TestApplyMembershipRank(t *testing.T) {
	m := setupMembers(t)
	apply := func(role string) {
		require.NoError(t, ApplyMembership(m.ctx, m.doer, m.repo, m.target, role))
	}
	// a doer who does not administer the repository applies nothing
	require.NoError(t, ApplyMembership(m.ctx, m.target, m.repo, m.target, "write"))
	assert.Equal(t, perm_model.AccessModeNone, m.mode(t, 5))
	apply("read")
	assert.Equal(t, perm_model.AccessModeRead, m.mode(t, 5))
	apply("write")
	assert.Equal(t, perm_model.AccessModeWrite, m.mode(t, 5))
	apply("read") // never lowered
	apply("write")
	assert.Equal(t, perm_model.AccessModeWrite, m.mode(t, 5))
	apply("maintain")
	assert.Equal(t, "maintain", m.roleRows(t)[5])

	for _, row := range []*slithub_role_model.Assignment{{RoleKey: "security_manager"}, {RoleKey: "triage"}, {RoleID: 77}} {
		m = setupMembers(t)
		row.TargetType, row.TargetID, row.PrincipalType, row.PrincipalID = slithub_role_model.ScopeRepo, m.repo.ID, slithub_role_model.PrincipalUser, 5
		require.NoError(t, db.Insert(m.ctx, row))
		before := m.roleRows(t)[5]
		require.NoError(t, ApplyMembership(m.ctx, m.doer, m.repo, m.target, "maintain"))
		assert.Equal(t, before, m.roleRows(t)[5])
		assert.Equal(t, perm_model.AccessModeNone, m.mode(t, 5), before)
	}

	m = setupMembers(t) // a plain read collaborator is raised
	require.NoError(t, ApplyMembership(m.ctx, m.doer, m.repo, m.target, "read"))
	require.NoError(t, ApplyMembership(m.ctx, m.doer, m.repo, m.target, "maintain"))
	assert.Equal(t, "maintain", m.roleRows(t)[5])

	m = setupMembers(t) // a team with rights per unit counts
	team := &organization.Team{OrgID: 3, Name: "coders", LowerName: "coders"}
	require.NoError(t, db.Insert(m.ctx, team))
	require.NoError(t, db.Insert(m.ctx, &organization.TeamUnit{OrgID: 3, TeamID: team.ID, Type: unit.TypeCode, AccessMode: perm_model.AccessModeWrite}))
	require.NoError(t, db.Insert(m.ctx, &organization.TeamUser{OrgID: 3, TeamID: team.ID, UID: 5}))
	require.NoError(t, db.Insert(m.ctx, &organization.TeamRepo{OrgID: 3, TeamID: team.ID, RepoID: m.repo.ID}))
	require.NoError(t, ApplyMembership(m.ctx, m.doer, m.repo, m.target, "read"))
	assert.Equal(t, perm_model.AccessModeNone, m.mode(t, 5))
}

func (m members) held(t *testing.T, placeholderID, repoID int64, mode perm_model.AccessMode) {
	require.NoError(t, db.Insert(m.ctx, &slithub_placeholder_model.Membership{PlaceholderID: placeholderID, RepoID: repoID, AccessMode: int(mode)}))
}

// A direct role that the organisation's two-factor rule hides from the effective access is never lowered.
func TestApplyMembershipKeepsStoredMode(t *testing.T) {
	m := setupMembers(t)
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeOrg, ScopeID: 3, Key: registry.KeyAuthOrgTwofactorRequired, Value: true}})
	defer registry.Replace(nil)
	require.NoError(t, db.Insert(m.ctx, &repo_model.Collaboration{RepoID: m.repo.ID, UserID: 5, Mode: perm_model.AccessModeAdmin}))
	cur, err := access_model.GetIndividualUserRepoPermission(m.ctx, m.repo, m.target)
	require.NoError(t, err)
	require.False(t, cur.IsAdmin(), "the rule must hide the stored mode")
	for _, role := range []string{"write", "maintain"} {
		require.NoError(t, ApplyMembership(m.ctx, m.doer, m.repo, m.target, role))
		assert.Equal(t, perm_model.AccessModeAdmin, m.mode(t, 5), role)
		assert.Empty(t, m.roleRows(t)[5], role)
	}
}

func TestApplyHeld(t *testing.T) {
	m := setupMembers(t)
	defer test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase)()
	signedIn := reqctx.NewRequestContextForTest(t) // the target accepts in their own request
	signedIn.GetData()[middleware.ContextDataKeySignedUser] = m.target
	require.NoError(t, ApplyHeld(m.ctx, 1, 5, 2), "a placeholder without rows")
	m.held(t, 1, 99999, perm_model.AccessModeWrite) // a deleted repository
	m.held(t, 1, m.repo.ID, perm_model.AccessModeWrite)
	m.held(t, 1, 1, perm_model.AccessModeAdmin)
	require.NoError(t, ApplyHeld(signedIn, 1, 5, 0), "the requester is gone")
	assert.Equal(t, perm_model.AccessModeNone, m.mode(t, 5))
	require.NoError(t, ApplyHeld(signedIn, 1, 5, 2))
	assert.Equal(t, perm_model.AccessModeWrite, m.mode(t, 5))
	m.repo = unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	assert.Equal(t, "maintain", m.roleRows(t)[5])
	for _, action := range []any{audit_model.RepositoryCollaboratorAdd, "role_assign"} {
		events := []*audit_model.Event{}
		require.NoError(t, db.GetEngine(m.ctx).Where("action = ?", action).Find(&events))
		require.NotEmpty(t, events, action)
		for _, e := range events {
			assert.EqualValues(t, 2, e.ActorID, "the requester is the actor of %v", action)
		}
	}
}

func TestApplyMembershipRefusalsSkip(t *testing.T) {
	for _, refused := range []struct {
		name    string
		breakIt func(m members)
	}{
		{"blocked", func(m members) {
			require.NoError(t, db.Insert(m.ctx, &user_model.Blocking{BlockerID: m.repo.OwnerID, BlockeeID: 5}))
		}},
		{"inactive", func(m members) {
			_, err := db.GetEngine(m.ctx).ID(5).Cols("is_active").Update(&user_model.User{})
			require.NoError(t, err)
		}},
		{"auditor", func(m members) {
			require.NoError(t, db.Insert(m.ctx, &slithub_userclass_model.UserClass{UserID: 5, Class: slithub_userclass_model.ClassAuditor}))
		}},
	} {
		for _, mode := range []perm_model.AccessMode{perm_model.AccessModeAdmin, perm_model.AccessModeWrite} {
			t.Run(fmt.Sprintf("%s %s", refused.name, mode.ToString()), func(t *testing.T) {
				m := setupMembers(t)
				refused.breakIt(m)
				m.held(t, 1, m.repo.ID, mode)
				valid := refused.name == "blocked" // only this refusal is per repository
				if valid {
					m.held(t, 1, 1, mode)
				}
				require.NoError(t, db.WithTx(m.ctx, func(ctx context.Context) error {
					require.NoError(t, db.Insert(ctx, &slithub_placeholder_model.Membership{PlaceholderID: 50, RepoID: 50}))
					return ApplyHeld(ctx, 1, 5, 2)
				}))
				unittest.AssertExistsAndLoadBean(t, &slithub_placeholder_model.Membership{PlaceholderID: 50})
				assert.Equal(t, perm_model.AccessModeNone, m.mode(t, 5))
				assert.Empty(t, m.roleRows(t)[5])
				if valid {
					m.repo = unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
					if mode == perm_model.AccessModeAdmin {
						assert.Equal(t, "maintain", m.roleRows(t)[5])
					} else {
						assert.Equal(t, mode, m.mode(t, 5))
					}
				}
			})
		}
	}

	m := setupMembers(t)
	m.held(t, 1, m.repo.ID, perm_model.AccessModeWrite)
	cancelled, cancel := context.WithCancel(m.ctx)
	cancel()
	assert.Error(t, ApplyHeld(cancelled, 1, 5, 2))
}

func TestApplyMembershipLostTransaction(t *testing.T) {
	m := setupMembers(t)
	m.held(t, 1, m.repo.ID, perm_model.AccessModeAdmin)
	defer test.MockVariableValue(&setCollaboratorRole, func(ctx context.Context, _ *user_model.User, _ *repo_model.Repository, _ *user_model.User, _ string, _ int64) error {
		return db.WithTx(ctx, func(context.Context) error { return util.ErrorWrap(util.ErrPermissionDenied, "no") })
	})()
	err := db.WithTx(m.ctx, func(ctx context.Context) error {
		if err := db.Insert(ctx, &slithub_placeholder_model.Membership{PlaceholderID: 50, RepoID: 50}); err != nil {
			return err
		}
		return ApplyHeld(ctx, 1, 5, 2)
	})
	assert.Error(t, err)
	unittest.AssertNotExistsBean(t, &slithub_placeholder_model.Membership{PlaceholderID: 50})
}
