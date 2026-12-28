// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ratelimit

import (
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func prepareAudit(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	require.NoError(t, db.TruncateBeans(t.Context(), new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)))
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
}

func events(t *testing.T, action audit_model.Action) []*audit_model.Event {
	var out []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", action).Find(&out))
	return out
}

func TestAddressBlockAudit(t *testing.T) {
	prepareAudit(t)
	fixed(t, map[string]any{registry.KeyRatelimitAuthFailureLimit: int64(2)})
	for range 3 {
		NoteBasicSignInFailure(t.Context(), "10.9.9.9:1", "x")
	}
	require.Error(t, CheckBasicSignIn(t.Context(), "10.9.9.9:1", "x"))
	NoteBasicSignInFailure(t.Context(), "10.9.9.9:1", "x") // a refused hit inside the block writes nothing
	ev := events(t, ActionAddressBlock)
	require.Len(t, ev, 1)
	assert.Equal(t, user_model.GhostUserID, ev[0].ActorID)
	assert.Equal(t, audit_model.ScopeSystem, ev[0].ScopeType)
	var meta struct {
		After map[string]string `json:"after"`
	}
	require.NoError(t, json.Unmarshal([]byte(ev[0].Metadata), &meta), ev[0].Metadata)
	assert.Equal(t, "ratelimit.auth_failure", meta.After["rule"])
	assert.Equal(t, "10.9.9.9", meta.After["address"])
	assert.NotEmpty(t, meta.After["until"])
}

func TestAddressThrottleAudit(t *testing.T) {
	prepareAudit(t)
	advance := fixed(t, map[string]any{registry.KeyRatelimitProtectedPostLimit: int64(1)})
	for range 3 {
		_ = hitProtected(t.Context(), "1.2.3.4:5", "/user/login")
	}
	assert.Len(t, events(t, ActionAddressThrottle), 1, "one event per key per window")
	advance(61e9)
	for range 3 {
		_ = hitProtected(t.Context(), "1.2.3.4:5", "/user/login")
	}
	assert.Len(t, events(t, ActionAddressThrottle), 2, "the next window writes one more")
}
