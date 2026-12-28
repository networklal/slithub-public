// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package console

import (
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	system_model "gitea.dev/models/system"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"

	_ "gitea.dev/models"
	_ "gitea.dev/models/actions"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

func prepare(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
}

func events(t *testing.T, action audit_model.Action) []map[string]any {
	var es []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", string(action)).Find(&es))
	out := make([]map[string]any, 0, len(es))
	for _, e := range es {
		m := map[string]any{}
		if e.Metadata != "" {
			require.NoError(t, json.Unmarshal([]byte(e.Metadata), &m))
		}
		out = append(out, m)
	}
	return out
}

func TestSetSystemSettings(t *testing.T) {
	prepare(t)
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	user := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	ctx := t.Context()
	require.NoError(t, system_model.SetSettings(ctx, map[string]string{"slithub.test.a": "1", "slithub.test.b": "x"}))

	assert.ErrorIs(t, SetSystemSettings(ctx, user, map[string]string{"slithub.test.a": "2"}), util.ErrPermissionDenied)
	_, all, err := system_model.GetAllSettings(ctx)
	require.NoError(t, err)
	assert.Equal(t, "1", all["slithub.test.a"])

	require.NoError(t, SetSystemSettings(ctx, admin, map[string]string{"slithub.test.a": "2", "slithub.test.b": "x"}))
	_, all, err = system_model.GetAllSettings(ctx)
	require.NoError(t, err)
	assert.Equal(t, "2", all["slithub.test.a"])
	es := events(t, ActionSystemSettingSet)
	require.Len(t, es, 1)
	assert.Equal(t, map[string]any{"slithub.test.a": "1"}, es[0]["before"])
	assert.Equal(t, map[string]any{"slithub.test.a": "2"}, es[0]["after"])

	require.NoError(t, SetSystemSettings(ctx, admin, map[string]string{"slithub.test.a": "2"}))
	assert.Len(t, events(t, ActionSystemSettingSet), 1)
}
