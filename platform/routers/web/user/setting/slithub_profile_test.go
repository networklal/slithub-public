// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package setting // slithub: BR-ORG-02-027

import (
	"net/http"
	"testing"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_share "gitea.dev/models/slithub/share"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/web"
	"gitea.dev/services/contexttest"
	"gitea.dev/services/forms"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestProfileVisibilityShareRefused: BR-ORG-02-027 Rule 4, SEC-X16b1: a user who makes the own profile private while an
// own public project is shared with a public group gets a flash that names the share, not a server error.
func TestProfileVisibilityShareRefused(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, db.TruncateBeans(t.Context(), new(slithub_share.Share)))
	require.NoError(t, db.Insert(t.Context(), &slithub_share.Share{Kind: slithub_share.KindRepo, TargetID: 1, GroupID: 3, MaxRole: "read", CreatedBy: 2}))

	ctx, resp := contexttest.MockContext(t, "POST /user/settings")
	contexttest.LoadUser(t, ctx, 2)
	web.SetForm(ctx, &forms.UpdateProfileForm{Name: ctx.Doer.Name, Visibility: structs.VisibleTypePrivate})
	ProfilePost(ctx)

	assert.Equal(t, http.StatusSeeOther, resp.Code)
	assert.Contains(t, ctx.Flash.ErrorMsg, "rule share_visibility")
	assert.Contains(t, ctx.Flash.ErrorMsg, `href="/user2/repo1/settings/groups"`)
	after := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	assert.Equal(t, structs.VisibleTypePublic, after.Visibility)
}

// TestProfileRenameWithVisibilityShareRefused: BR-ORG-02-027 Rule 4, SEC-X16b1: the profile form carries the username and
// the visibility. When a share refuses the visibility, or its check fails, nothing of the form is applied, the rename
// included; without the share the same form is applied as a whole (contract X17 amendment, security review r3).
func TestProfileRenameWithVisibilityShareRefused(t *testing.T) {
	unittest.PrepareTestEnv(t)
	t.Cleanup(func() { unittest.PrepareTestEnv(t) }) // the last submission renames the repository directory
	require.NoError(t, db.TruncateBeans(t.Context(), new(slithub_share.Share)))
	share := &slithub_share.Share{Kind: slithub_share.KindRepo, TargetID: 1, GroupID: 3, MaxRole: "read", CreatedBy: 2}
	require.NoError(t, db.Insert(t.Context(), share))
	before := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})

	submit := func(name string) (int, string) {
		ctx, resp := contexttest.MockContext(t, "POST /user/settings")
		contexttest.LoadUser(t, ctx, 2)
		web.SetForm(ctx, &forms.UpdateProfileForm{
			Name: name, FullName: "New Full Name", Description: "new description", Website: "https://example.com/new", Location: "new location",
			KeepEmailPrivate: !before.KeepEmailPrivate, KeepActivityPrivate: !before.KeepActivityPrivate, Visibility: structs.VisibleTypePrivate,
		})
		ProfilePost(ctx)
		return resp.Code, ctx.Flash.ErrorMsg
	}
	assertNothingChanged := func() {
		assert.Equal(t, before, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}))
		assert.Equal(t, "user2", unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1}).OwnerName)
		unittest.AssertNotExistsBean(t, &user_model.Redirect{LowerName: "user2"})
	}

	for _, name := range []string{"x17-renamed", "USER2"} { // another name, and the same one in capitals
		code, flash := submit(name)
		assert.Equal(t, http.StatusSeeOther, code, name)
		assert.Contains(t, flash, "rule share_visibility", name)
		assert.Contains(t, flash, `href="/user2/repo1/settings/groups"`, name)
		assertNothingChanged()
	}

	_, err := db.GetEngine(t.Context()).ID(share.ID).Cols("group_id").Update(&slithub_share.Share{GroupID: 999999})
	require.NoError(t, err)
	code, flash := submit("x17-renamed")
	assert.Equal(t, http.StatusNotFound, code, "the check itself fails: ServerError answers 404 for a missing group")
	assert.Empty(t, flash)
	assertNothingChanged()

	require.NoError(t, db.TruncateBeans(t.Context(), new(slithub_share.Share)))
	code, flash = submit("x17-renamed")
	assert.Equal(t, http.StatusSeeOther, code)
	assert.Empty(t, flash)
	after := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	assert.Equal(t, "x17-renamed", after.Name)
	assert.Equal(t, "x17-renamed", after.LowerName)
	assert.Equal(t, "New Full Name", after.FullName)
	assert.Equal(t, "new description", after.Description)
	assert.Equal(t, structs.VisibleTypePrivate, after.Visibility)
	assert.Equal(t, "x17-renamed", unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1}).OwnerName)
	unittest.AssertExistsAndLoadBean(t, &user_model.Redirect{LowerName: "user2", RedirectUserID: 2})
}
