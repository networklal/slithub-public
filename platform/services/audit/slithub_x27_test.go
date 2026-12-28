// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package audit

import (
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRecordScopedImpersonator(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	defer test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase)()
	ctx := WithImpersonator(WithDoer(t.Context(), &user_model.User{ID: 2, Name: "user2"}), &user_model.User{ID: 1, Name: "user1"})
	RecordScoped(ctx, &user_model.User{ID: 2, Name: "user2"}, nil, WebhookAdd, "webhook", "http://h.example.com")
	e := &audit_model.Event{}
	has, err := db.GetEngine(t.Context()).Desc("id").Get(e)
	require.NoError(t, err)
	require.True(t, has)
	assert.EqualValues(t, 1, e.ImpersonatorID)
}
