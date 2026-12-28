// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package group

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	slithub_group_model "gitea.dev/models/slithub/group"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCheckWritable needs the unittest database (org3 owned by user2, BR-ORG-01-028 #1).
func TestCheckWritable(t *testing.T) {
	PrepareLoadedTree(t)
	ctx := t.Context()
	defer grouptree.SetPending(nil)
	require.NoError(t, slithub_group_model.Load(ctx))
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	org3 := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})
	sg, err := CreateSubgroup(ctx, owner, org3, CreateOptions{Segment: "pend"})
	require.NoError(t, err)

	require.NoError(t, db.Insert(ctx, &slithub_group_model.GroupDeletion{OrgID: 3, DeletedBy: 2, DeletedUnix: timeutil.TimeStampNow(), DueUnix: timeutil.TimeStampNow()}))
	require.NoError(t, slithub_group_model.Load(ctx))

	for _, o := range []*organization.Organization{org3, sg} {
		err = ClaimRepoName(ctx, o.AsUser(), "new-repo")
		assert.Equal(t, RulePendingDeletion, ruleOf(t, err))
		assert.ErrorIs(t, err, util.ErrAlreadyExist)
		err = CanCreateSubgroup(ctx, owner, o)
		assert.Equal(t, RulePendingDeletion, ruleOf(t, err))
		assert.ErrorIs(t, err, util.ErrAlreadyExist)
	}
	_, err = db.GetEngine(ctx).Where("org_id = ?", 3).Delete(&slithub_group_model.GroupDeletion{})
	require.NoError(t, err)
	require.NoError(t, slithub_group_model.Load(ctx))
	assert.NoError(t, CheckWritable(sg.ID))
}
