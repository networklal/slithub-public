// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package userclass_test

import (
	"encoding/json"
	"net/http"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/contexttest"
	"gitea.dev/services/slithub/userclass"
	user_service "gitea.dev/services/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func prepare(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor), new(slithub_userclass_model.UserClass)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
}

func events(t *testing.T) []*audit_model.Event {
	var evs []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", string(userclass.ActionUserClassChange)).OrderBy("id").Find(&evs))
	return evs
}

func reload(t *testing.T, id int64) *user_model.User {
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id})
}

func TestSetClass(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	admin, u := reload(t, 1), reload(t, 4)

	assert.ErrorIs(t, userclass.SetClass(ctx, u, reload(t, 5), "auditor"), util.ErrPermissionDenied)
	err := userclass.SetClass(ctx, admin, u, "boss")
	assert.ErrorIs(t, err, util.ErrInvalidArgument)
	assert.ErrorContains(t, err, "class must be one of internal, external, auditor")
	assert.ErrorContains(t, userclass.SetClass(ctx, admin, reload(t, 3), "auditor"), "only individual users have a user class")
	assert.ErrorContains(t, userclass.SetClass(ctx, admin, admin, "auditor"), "a site administrator cannot be an auditor")
	assert.Empty(t, events(t))

	require.NoError(t, userclass.SetClass(ctx, admin, u, "auditor"))
	c, err := slithub_userclass_model.GetClass(ctx, 4)
	require.NoError(t, err)
	assert.Equal(t, "auditor", c)
	assert.False(t, reload(t, 4).IsRestricted)

	require.NoError(t, userclass.SetClass(ctx, admin, u, "auditor"))
	assert.Len(t, events(t), 1, "same class writes no event")

	require.NoError(t, userclass.SetClass(ctx, admin, u, "external"))
	c, err = slithub_userclass_model.GetClass(ctx, 4)
	require.NoError(t, err)
	assert.Empty(t, c)
	assert.True(t, reload(t, 4).IsRestricted)

	require.NoError(t, userclass.SetClass(ctx, admin, u, "internal"))
	assert.False(t, reload(t, 4).IsRestricted)

	evs := events(t)
	require.Len(t, evs, 3)
	var meta struct{ Before, After map[string]any }
	require.NoError(t, json.Unmarshal([]byte(evs[1].Metadata), &meta))
	assert.Equal(t, map[string]any{"class": "auditor", "is_restricted": false}, meta.Before)
	assert.Equal(t, map[string]any{"class": "external", "is_restricted": true}, meta.After)
}

func TestSetClassNeverAdmin(t *testing.T) {
	prepare(t)
	admin, u := reload(t, 1), reload(t, 4)
	for _, c := range []string{"auditor", "external", "internal", "auditor", "internal"} {
		require.NoError(t, userclass.SetClass(t.Context(), admin, u, c))
		assert.False(t, reload(t, 4).IsAdmin, c)
	}
}

func TestDropAuditor(t *testing.T) {
	prepare(t)
	ctx, _ := contexttest.MockContext(t, "/-/admin/users/4/edit")
	ctx.Data[middleware.ContextDataKeySignedUser] = reload(t, 1)
	u := reload(t, 4)
	require.NoError(t, userclass.SetClass(ctx, reload(t, 1), u, "auditor"))
	require.NoError(t, user_service.UpdateUser(ctx, u, &user_service.UpdateOptions{IsRestricted: optional.Some(true)}))
	c, err := slithub_userclass_model.GetClass(ctx, 4)
	require.NoError(t, err)
	assert.Empty(t, c)
	assert.True(t, reload(t, 4).IsRestricted)
	assert.Len(t, events(t), 2)
}

func TestReadOnlyByClass(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	aud := reload(t, 4)
	require.NoError(t, userclass.SetClass(ctx, reload(t, 1), aud, "auditor"))
	private := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 2})
	public := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	collab := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 4})
	assert.True(t, userclass.ReadOnlyByClass(ctx, private, aud))
	assert.False(t, userclass.ReadOnlyByClass(ctx, public, aud))
	assert.False(t, userclass.ReadOnlyByClass(ctx, collab, aud))
	assert.False(t, userclass.RefuseClassWrite(ctx, private, aud, http.MethodGet))
	assert.True(t, userclass.RefuseClassWrite(ctx, private, aud, http.MethodPost))
	assert.False(t, userclass.ReadOnlyByClass(ctx, private, reload(t, 5)), "not an auditor")
}

// TestEffectiveCopyNotPersisted (SEC-S27d): saving the restricted copy of a listed-provider user leaves the stored
// account internal.
func TestEffectiveCopyNotPersisted(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	_, err := db.GetEngine(ctx).Table("login_source").Insert(map[string]any{
		"id": 911, "type": 6, "name": "dex", "is_active": true, "is_sync_enabled": false, "cfg": "{}", "created_unix": 0, "updated_unix": 0,
	})
	require.NoError(t, err)
	u := reload(t, 4)
	u.LoginSource = 911
	require.NoError(t, user_model.UpdateUserCols(ctx, u, "login_source"))
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyUserclassExternalSources, Value: "dex"}})
	t.Cleanup(func() { registry.Replace(nil) })

	cp := slithub_userclass_model.Effective(ctx, reload(t, 4))
	require.True(t, cp.IsRestricted)
	require.NoError(t, user_service.UpdateUser(ctx, cp, &user_service.UpdateOptions{FullName: optional.Some("copy")}))
	stored := reload(t, 4)
	assert.Equal(t, "copy", stored.FullName)
	assert.False(t, stored.IsRestricted)
}

func TestUserClassCleaner(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	// secret-scan:fixture
	u := &user_model.User{Name: "s27cleaner", Email: "s27cleaner@example.com", Passwd: "s27-Cleaner-pw1", MustChangePassword: false}
	require.NoError(t, user_model.CreateUser(ctx, u, &user_model.Meta{}))
	require.NoError(t, userclass.SetClass(ctx, reload(t, 1), u, "auditor"))
	require.NoError(t, user_service.DeleteUser(ctx, u, false))
	n, err := db.GetEngine(ctx).Where("user_id = ?", u.ID).Count(new(slithub_userclass_model.UserClass))
	require.NoError(t, err)
	assert.Zero(t, n)
}
