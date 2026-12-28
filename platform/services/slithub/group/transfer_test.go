// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package group

import (
	"testing"

	"gitea.dev/models/organization"
	slithub_group_model "gitea.dev/models/slithub/group"
	grouptransfer_model "gitea.dev/models/slithub/grouptransfer"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/structs"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTopLevel(t *testing.T, owner *user_model.User, name string) *organization.Organization {
	org := &organization.Organization{Name: name}
	require.NoError(t, organization.CreateOrganization(t.Context(), org, owner))
	return org
}

// TestCheckTransferRules needs the unittest database (org3 owned by user2).
func TestCheckTransferRules(t *testing.T) {
	PrepareLoadedTree(t)
	ctx := t.Context()
	require.NoError(t, slithub_group_model.Load(ctx))
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	other := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	org3 := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})
	sg, err := CreateSubgroup(ctx, owner, org3, CreateOptions{Segment: "team-a"})
	require.NoError(t, err)
	priv := structs.VisibleTypePrivate
	sgp, err := CreateSubgroup(ctx, owner, org3, CreateOptions{Segment: "closed", Visibility: &priv})
	require.NoError(t, err)
	top := newTopLevel(t, owner, "s44top")

	_, err = CheckTransfer(ctx, owner, org3, nil, "")
	assert.Equal(t, "root", ruleOf(t, err))
	_, err = CheckTransfer(ctx, other, top, org3, "")
	assert.Equal(t, "move", ruleOf(t, err))
	_, err = CheckTransfer(ctx, owner, org3, sg, "")
	assert.Equal(t, "cycle", ruleOf(t, err))
	_, err = CheckTransfer(ctx, owner, top, sgp, "")
	assert.Equal(t, "visibility", ruleOf(t, err))
	_, err = CheckTransfer(ctx, owner, top, org3, "team-a")
	assert.Equal(t, "taken", ruleOf(t, err))
	_, err = CheckTransfer(ctx, owner, sg, nil, "org6")
	assert.Equal(t, "taken", ruleOf(t, err))
	noOrg := *owner
	noOrg.AllowCreateOrganization = false
	_, err = CheckTransfer(ctx, &noOrg, sg, nil, "fresh")
	assert.Equal(t, "create_org", ruleOf(t, err))

	plan, err := CheckTransfer(ctx, owner, top, org3, "")
	require.NoError(t, err)
	assert.Equal(t, &TransferPlan{NewParentID: 3, NewName: "s44top", OldPath: "s44top", NewPath: "org3/s44top"}, plan)
	plan, err = CheckTransfer(ctx, owner, sg, nil, "fresh")
	require.NoError(t, err)
	assert.Equal(t, &TransferPlan{OldParentID: 3, NewName: "fresh", OldPath: "org3/team-a", NewPath: "fresh"}, plan)
	plan, err = CheckTransfer(ctx, owner, sg, nil, "")
	require.NoError(t, err)
	assert.Equal(t, "team-a", plan.NewName) // the segment is the top-level name
}

// TestCheckResumeUsesStoredJob needs the unittest database.
func TestCheckResumeUsesStoredJob(t *testing.T) {
	PrepareLoadedTree(t)
	ctx := t.Context()
	require.NoError(t, slithub_group_model.Load(ctx))
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	org3 := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})
	_, err := CreateSubgroup(ctx, owner, org3, CreateOptions{Segment: "team-a"})
	require.NoError(t, err)
	top := newTopLevel(t, owner, "s44resume")

	// a step-2 job of a subgroup made top-level: no live parent, only the name counts
	assert.NoError(t, CheckResume(ctx, &grouptransfer_model.Job{OrgID: top.ID, Step: 2, OldParentID: 3, NewName: "brand-new"}))
	assert.Equal(t, "taken", ruleOf(t, CheckResume(ctx, &grouptransfer_model.Job{OrgID: top.ID, Step: 2, OldParentID: 3, NewName: "org6"})))
	// a step-1 job of a top-level group made a subgroup: the stored target is checked
	assert.NoError(t, CheckResume(ctx, &grouptransfer_model.Job{OrgID: top.ID, Step: 1, NewParentID: 3, NewName: "fresh"}))
	assert.Equal(t, "taken", ruleOf(t, CheckResume(ctx, &grouptransfer_model.Job{OrgID: top.ID, Step: 1, NewParentID: 3, NewName: "team-a"})))
	assert.Equal(t, "not_found", ruleOf(t, CheckResume(ctx, &grouptransfer_model.Job{OrgID: top.ID, Step: 1, NewParentID: 99999, NewName: "x"})))
}
