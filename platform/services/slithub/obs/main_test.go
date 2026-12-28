// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package obs

import (
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	obs_model "gitea.dev/models/slithub/obs"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/json"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"

	_ "gitea.dev/models"
	_ "gitea.dev/models/actions"

	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

// prepare resets the fixtures, the audit chain and the alert tables.
func prepare(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor), new(obs_model.Alert), new(obs_model.Cursor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
}

// afters returns the metadata.after of every event of an action.
func afters(t *testing.T, action audit_model.Action) []*audit_model.Event {
	var es []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", string(action)).Asc("id").Find(&es))
	return es
}

func afterOf(t *testing.T, e *audit_model.Event) map[string]any {
	m := map[string]map[string]any{}
	require.NoError(t, json.Unmarshal([]byte(e.Metadata), &m))
	return m["after"]
}
