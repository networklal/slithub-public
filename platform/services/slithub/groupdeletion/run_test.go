// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package groupdeletion

import (
	"errors"
	"io/fs"
	"strings"
	"testing"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_group_model "gitea.dev/models/slithub/group"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/storage"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/test"
	"gitea.dev/modules/timeutil"
	slithub_apps "gitea.dev/services/slithub/apps"
	slithub_group "gitea.dev/services/slithub/group"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestPurgeRefusesAppsBeforeDeletingRepositories (X15-18, D-158): a group pending deletion that owns an app (marked
// before the app check of SoftDelete existed) is refused whole at the purge: every repository stays, the deletion
// row stays, no group_purge event.
func TestPurgeRefusesAppsBeforeDeletingRepositories(t *testing.T) {
	_, owner := prepare(t)
	t.Cleanup(test.MockVariableValue(&setting.Service.NoReplyAddress, "noreply.example.org"))
	ctx := t.Context()
	org := newOrg(t, owner, "x16e-purge")
	r1 := newRepo(t, org.ID, "x16e-r1", false)
	r2 := newRepo(t, org.ID, "x16e-r2", false)
	_, err := slithub_apps.Create(ctx, owner, org.AsUser(), structs.CreateSlithubAppOption{
		Name: "x16e-purge-app", Visibility: "public",
		RedirectURIs: []string{"http://localhost:9/cb"}, DefaultPermissions: map[string]string{"contents": "read"},
	})
	require.NoError(t, err)
	past := timeutil.TimeStamp(time.Now().Add(-time.Hour).Unix())
	require.NoError(t, db.Insert(ctx, &slithub_group_model.GroupDeletion{OrgID: org.ID, DeletedBy: owner.ID, DeletedUnix: past, DueUnix: past}))
	slithub_group_model.Reload(ctx)

	err = RunDue(ctx, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "rule apps")
	assert.Contains(t, err.Error(), "x16e-purge-app")
	for _, r := range []*repo_model.Repository{r1, r2} {
		unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: r.ID})
	}
	unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: org.ID})
	_, has, err := slithub_group_model.GetDeletion(ctx, org.ID)
	require.NoError(t, err)
	assert.True(t, has)
	n, err := db.GetEngine(ctx).Where("action = ?", string(ActionGroupPurge)).Count(new(audit_model.Event))
	require.NoError(t, err)
	assert.Zero(t, n)
}

func failPurgeAfterFirstNestedDelete(t *testing.T, name string) (parentID, childID int64, avatarPath string) {
	t.Helper()
	_, owner := prepare(t)
	ctx := t.Context()
	parent := newOrg(t, owner, name)
	child, err := slithub_group.CreateSubgroup(ctx, owner, parent, slithub_group.CreateOptions{Segment: "child"})
	require.NoError(t, err)
	avatars, err := storage.NewLocalStorage(ctx, &setting.Storage{Path: t.TempDir()})
	require.NoError(t, err)
	t.Cleanup(test.MockVariableValue(&storage.Avatars, avatars))
	child.Avatar = "x17c-child-avatar.png"
	require.NoError(t, user_model.UpdateUserCols(ctx, child.AsUser(), "avatar"))
	avatarPath = child.CustomAvatarRelativePath()
	const avatar = "synthetic avatar"
	_, err = avatars.Save(avatarPath, strings.NewReader(avatar), int64(len(avatar)))
	require.NoError(t, err)
	_, err = avatars.Stat(avatarPath)
	require.NoError(t, err)
	require.NoError(t, SoftDelete(ctx, owner, parent))
	setDue(t, parent.ID, timeutil.TimeStampNow()-1)
	children := grouptree.Children(parent.ID)
	require.Len(t, children, 1)
	require.Equal(t, child.ID, children[0].OrgID)

	want := errors.New("synthetic purge failure after nested delete")
	var deleted []int64
	t.Cleanup(test.MockVariableValue(&afterNestedOrgDelete, func(orgID int64) error {
		deleted = append(deleted, orgID)
		return want
	}))
	require.ErrorIs(t, RunDue(ctx, nil), want)
	require.Equal(t, []int64{child.ID}, deleted, "the deepest group was deleted first")
	info, err := avatars.Stat(avatarPath)
	require.NoError(t, err, "the child avatar survives the rolled-back purge")
	assert.EqualValues(t, len(avatar), info.Size())
	return parent.ID, child.ID, avatarPath
}

func TestPurgeRollbackAfterFirstDeleteKeepsTree(t *testing.T) {
	parentID, childID, avatarPath := failPurgeAfterFirstNestedDelete(t, "x17c-purge-rollback")
	ctx := t.Context()
	unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: parentID})
	childUser := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: childID})
	assert.Equal(t, avatarPath, childUser.Avatar)
	child := unittest.AssertExistsAndLoadBean(t, &slithub_group_model.GroupTree{OrgID: childID}, unittest.OrderBy("org_id"))
	assert.Equal(t, parentID, child.ParentID)
	_, has, err := slithub_group_model.GetDeletion(ctx, parentID)
	require.NoError(t, err)
	assert.True(t, has)

	children := grouptree.Children(parentID)
	require.Len(t, children, 1, "rolling back the purge must keep the child in the cache")
	assert.Equal(t, childID, children[0].OrgID)
}

func TestPurgeRetryDeletesWholeSubtree(t *testing.T) {
	parentID, childID, avatarPath := failPurgeAfterFirstNestedDelete(t, "x17c-purge-retry")
	afterNestedOrgDelete = nil
	ctx := t.Context()
	require.NoError(t, RunDue(ctx, nil))
	unittest.AssertNotExistsBean(t, &user_model.User{ID: parentID})
	unittest.AssertNotExistsBean(t, &user_model.User{ID: childID})
	unittest.AssertNotExistsBean(t, &slithub_group_model.GroupTree{OrgID: parentID}, unittest.OrderBy("org_id"))
	unittest.AssertNotExistsBean(t, &slithub_group_model.GroupTree{OrgID: childID}, unittest.OrderBy("org_id"))
	n, err := db.GetEngine(ctx).Where("parent_id = ?", parentID).Count(new(slithub_group_model.GroupTree))
	require.NoError(t, err)
	assert.Zero(t, n, "the successful retry leaves no orphan subgroup rows")
	_, err = storage.Avatars.Stat(avatarPath)
	assert.ErrorIs(t, err, fs.ErrNotExist, "the successful retry removes the child avatar")
}
