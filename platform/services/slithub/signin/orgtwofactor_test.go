// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package signin

import (
	"context"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/organization"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_setting_model "gitea.dev/models/slithub/setting"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	org_service "gitea.dev/services/org"
	slithub_group "gitea.dev/services/slithub/group"
	slithub_setting "gitea.dev/services/slithub/setting"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func prepareOrgTwoFactor(t *testing.T) {
	prepare(t)
	_, err := db.GetEngine(t.Context()).Where("1=1").Delete(new(slithub_setting_model.Setting))
	require.NoError(t, err)
	require.NoError(t, slithub_setting_model.Load(t.Context()))
}

func orgBool(key string, orgID int64) bool {
	return registry.Bool(key, registry.Scope{Kind: registry.ScopeOrg, ID: orgID, OrgID: orgID})
}

func TestSetOrgTwoFactor(t *testing.T) {
	prepareOrgTwoFactor(t)
	ctx := t.Context()
	owner, member, org := load(t, 2), load(t, 4), load(t, 3)

	assert.ErrorIs(t, SetOrgTwoFactor(ctx, member, org, true, false), util.ErrPermissionDenied)
	assert.Zero(t, events(t, slithub_setting.ActionSet))

	require.NoError(t, SetOrgTwoFactor(ctx, owner, org, false, true))
	assert.True(t, orgBool(registry.KeyAuthOrgTwofactorRequired, org.ID), "secure-only forces required")
	assert.True(t, orgBool(registry.KeyAuthOrgTwofactorSecureOnly, org.ID))
	assert.Equal(t, 2, events(t, slithub_setting.ActionSet), "one setting_set per changed row")

	req, err := OrgTwoFactorRequirement(ctx, owner, org)
	require.NoError(t, err)
	assert.True(t, req.Required)
	assert.True(t, req.SecureOnly)
	assert.Equal(t, []string{org.Name}, req.EnforcedBy)
}

func TestOrgTwoFactorRepoPermission(t *testing.T) {
	prepareOrgTwoFactor(t)
	ctx := t.Context()
	owner, member, org := load(t, 2), load(t, 4), load(t, 3)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	readCode := func() bool {
		p, err := access_model.GetIndividualUserRepoPermission(ctx, repo, member)
		require.NoError(t, err)
		return p.CanRead(unit.TypeCode)
	}

	assert.True(t, readCode(), "the team member reads before")
	require.NoError(t, SetOrgTwoFactor(ctx, owner, org, true, false))
	assert.False(t, readCode(), "no access to the private repository after the switch")
	require.NoError(t, db.Insert(ctx, &auth_model.TwoFactor{UID: member.ID}))
	assert.True(t, readCode(), "read again after enrolment")
}

// TestOrgTwoFactorIssueSearch: a blocked member's cross-repository issue search, which picks repositories by
// team SQL (routers/common SearchIssuesRepoIDs), returns nothing from the private org repository (S13 Reading j,
// security review r1).
func TestOrgTwoFactorIssueSearch(t *testing.T) {
	prepareOrgTwoFactor(t)
	ctx := t.Context()
	owner, member, org := load(t, 2), load(t, 4), load(t, 3)
	search := func() (repo3, issue3 bool) {
		cond := repo_model.SearchRepositoryCondition(repo_model.SearchRepoOptions{Private: true, Collaborate: optional.None[bool](), Actor: member})
		ids, err := repo_model.SearchRepositoryIDsByCondition(ctx, cond.And(repo_model.NotPublicRepoUnderPublicOwnerCond()))
		require.NoError(t, err)
		issues, err := issues_model.Issues(ctx, &issues_model.IssuesOptions{RepoIDs: ids})
		require.NoError(t, err)
		for _, id := range ids {
			repo3 = repo3 || id == 3
		}
		for _, is := range issues {
			issue3 = issue3 || is.RepoID == 3
		}
		return repo3, issue3
	}

	repo3, issue3 := search()
	assert.True(t, repo3, "the team member finds the private repository before")
	assert.True(t, issue3, "and its issues")
	require.NoError(t, SetOrgTwoFactor(ctx, owner, org, true, false))
	repo3, issue3 = search()
	assert.False(t, repo3, "blocked: the private repository is not picked")
	assert.False(t, issue3, "blocked: no issue of the private repository")
	require.NoError(t, db.Insert(ctx, &auth_model.TwoFactor{UID: member.ID}))
	repo3, issue3 = search()
	assert.True(t, repo3 && issue3, "found again after enrolment")
}

// TestOrgTwoFactorRequirementHidesInvisibleAncestor: BR-IAM-01-025 #10 the enforcing-ancestor list names only
// organisations the caller can see.
func TestOrgTwoFactorRequirementHidesInvisibleAncestor(t *testing.T) {
	prepareOrgTwoFactor(t)
	ctx := t.Context()
	user2, user4 := load(t, 2), load(t, 4)
	p := &organization.Organization{Name: "x10-tfa-parent", Visibility: structs.VisibleTypePrivate}
	require.NoError(t, organization.CreateOrganization(ctx, p, user2))
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
	require.NoError(t, SetOrgTwoFactor(ctx, user2, p.AsUser(), true, false))
	t.Cleanup(func() { _ = SetOrgTwoFactor(context.Background(), user2, p.AsUser(), false, false) })
	priv := structs.VisibleTypePrivate
	c, err := slithub_group.CreateSubgroup(ctx, user2, p, slithub_group.CreateOptions{Segment: "child", Visibility: &priv})
	require.NoError(t, err)
	owners, err := organization.GetOwnerTeam(ctx, c.ID)
	require.NoError(t, err)
	require.NoError(t, org_service.AddTeamMember(ctx, owners, user4))
	require.True(t, organization.HasOrgOrUserVisible(ctx, c.AsUser(), user4))
	require.False(t, organization.HasOrgOrUserVisible(ctx, p.AsUser(), user4))

	req, err := OrgTwoFactorRequirement(ctx, user4, c.AsUser())
	require.NoError(t, err)
	assert.True(t, req.Required)
	assert.Empty(t, req.EnforcedBy)
	req, err = OrgTwoFactorRequirement(ctx, user2, c.AsUser())
	require.NoError(t, err)
	assert.Equal(t, []string{p.Name}, req.EnforcedBy)
}
