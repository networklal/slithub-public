// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package admin

import (
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// X27: the primary e-mail switches the account, so the event names the account state.
func TestActivateEmailRecordsAccountState(t *testing.T) {
	unittest.PrepareTestEnv(t)
	defer test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase)()
	ctx, _ := contexttest.MockContext(t, "/-/admin/emails/activate?uid=2&email=user2%40example.com&primary=1&activate=0")
	ctx.Doer = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	ActivateEmail(ctx)
	e := &audit_model.Event{}
	has, err := db.GetEngine(ctx).Where("action = ?", string(audit_model.UserEmailActivate)).Desc("id").Get(e)
	require.NoError(t, err)
	require.True(t, has)
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	assert.Equal(t, u.IsActive, audit_model.DecodeMetadata(e.Metadata)["account_active"])
}
