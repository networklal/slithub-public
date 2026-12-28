// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package adminflag_test

import (
	"errors"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_scim_model "gitea.dev/models/slithub/scim"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/test"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/contexttest"
	"gitea.dev/services/slithub/adminflag"
	slithub_userclass "gitea.dev/services/slithub/userclass"
	user_service "gitea.dev/services/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func resetAudit(t *testing.T) {
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
}

func countEvents(t *testing.T, action audit_model.Action) int64 {
	n, err := db.GetEngine(t.Context()).Where("action = ?", string(action)).Count(new(audit_model.Event))
	require.NoError(t, err)
	return n
}

// TestUpdateUserSavesSCIMBot (X11-25, D-84): the admin edit page saves the SCIM token Bot, an administrator; any
// other administrator Bot is still refused by upstream ValidateUser.
func TestUpdateUserSavesSCIMBot(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	resetAudit(t)
	ctx, _ := contexttest.MockContext(t, "/-/admin/users/edit")
	ctx.Data[middleware.ContextDataKeySignedUser] = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})

	bot := &user_model.User{Name: "x11-scim-bot", LowerName: "x11-scim-bot", Email: "x11-scim-bot@noreply.example.org", Type: user_model.UserTypeBot, IsActive: true, IsAdmin: true}
	require.NoError(t, db.Insert(ctx, bot))
	require.NoError(t, slithub_scim_model.Insert(ctx, &slithub_scim_model.Mapping{Kind: slithub_scim_model.KindToken, LocalID: bot.ID}))
	require.NoError(t, user_service.UpdateAuth(ctx, bot, &user_service.UpdateAuthOptions{ProhibitLogin: optional.Some(false)}))
	require.NoError(t, user_service.UpdateUser(ctx, bot, &user_service.UpdateOptions{FullName: optional.Some("SCIM Bot X11")}))
	got := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: bot.ID})
	assert.Equal(t, "SCIM Bot X11", got.FullName)
	assert.True(t, got.IsAdmin)

	other := &user_model.User{Name: "x11-other-bot", LowerName: "x11-other-bot", Email: "x11-other-bot@noreply.example.org", Type: user_model.UserTypeBot, IsActive: true, IsAdmin: true}
	require.NoError(t, db.Insert(ctx, other))
	err := user_service.UpdateAuth(ctx, other, &user_service.UpdateAuthOptions{ProhibitLogin: optional.Some(false)})
	assert.True(t, errors.Is(err, user_model.ErrBotCanNotBeAdmin), "%v", err)
	err = user_service.UpdateUser(ctx, other, &user_service.UpdateOptions{FullName: optional.Some("Other")})
	assert.True(t, errors.Is(err, user_model.ErrBotCanNotBeAdmin), "%v", err)
}

// TestPromoteAuditorDropsAuditorRow: BR-IAM-04-026 promoting an auditor to site administrator over REST removes the
// auditor row (X11-09, S27 D1).
func TestPromoteAuditorDropsAuditorRow(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	resetAudit(t)
	ctx, _ := contexttest.MockContext(t, "/api/v1/admin/users/user2")
	ctx.Data[middleware.ContextDataKeySignedUser] = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	require.NoError(t, slithub_userclass_model.SetAuditorRow(ctx, 2, true))

	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	require.NoError(t, user_service.UpdateUser(ctx, u, &user_service.UpdateOptions{IsAdmin: user_service.UpdateOptionFieldFromValue(true)}))
	class, err := slithub_userclass_model.GetClass(ctx, 2)
	require.NoError(t, err)
	assert.NotEqual(t, slithub_userclass_model.ClassAuditor, class)
	assert.EqualValues(t, 1, countEvents(t, adminflag.ActionUserPromote))
	assert.EqualValues(t, 1, countEvents(t, slithub_userclass.ActionUserClassChange))
}

// TestUpdateUserRollsBackAdminFlag (X7-10): an admin edit that fails a later check of UpdateUser rolls back the
// is_admin change and its user_promote event.
func TestUpdateUserRollsBackAdminFlag(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	defer test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase)()
	defer test.MockVariableValue(&setting.Service.AllowedUserVisibilityModesSlice, setting.AllowedVisibility{true, false, false})()
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	ctx, _ := contexttest.MockContext(t, "/-/admin/users/2/edit")
	ctx.Data[middleware.ContextDataKeySignedUser] = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})

	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	require.False(t, u.IsAdmin)
	err := user_service.UpdateUser(ctx, u, &user_service.UpdateOptions{
		IsAdmin:    user_service.UpdateOptionFieldFromValue(true),
		Visibility: optional.Some(structs.VisibleTypePrivate),
	})
	require.ErrorContains(t, err, "visibility mode not allowed")
	assert.False(t, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}).IsAdmin, "the flag is rolled back")
	n, err := db.GetEngine(t.Context()).Where("action = ?", string(adminflag.ActionUserPromote)).Count(new(audit_model.Event))
	require.NoError(t, err)
	assert.Zero(t, n, "no user_promote event")
}
