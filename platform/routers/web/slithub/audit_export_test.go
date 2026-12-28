// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	shared_audit "gitea.dev/routers/web/shared/audit"
	"gitea.dev/services/contexttest"
	slithub_auditview "gitea.dev/services/slithub/auditview"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRecordUpstreamExport (contract S16 6(b)): an instance export without format and one with schema=v1 each
// record one audit_events_export.
func TestRecordUpstreamExport(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))

	for _, path := range []string{"GET /-/admin/monitor/audit_logs/export", "GET /-/admin/monitor/audit_logs/export?schema=v1"} {
		ctx, _ := contexttest.MockContext(t, path)
		contexttest.LoadUser(t, ctx, 1)
		opts := shared_audit.SearchOptionsFromRequest(ctx, "", 0)
		require.False(t, ctx.Written())
		ctx.Resp.WriteHeader(http.StatusOK)
		RecordUpstreamExport(ctx, *opts)
	}
	var evs []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", slithub_auditview.ActionAuditEventsExport).Asc("id").Find(&evs))
	require.Len(t, evs, 2)
	for i, format := range []string{"upstream", "v1"} {
		after, _ := audit_model.DecodeMetadata(evs[i].Metadata)["after"].(map[string]any)
		assert.Equal(t, format, after["format"])
		assert.Equal(t, audit_model.ScopeSystem, evs[i].ScopeType)
	}
}
