// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_signin_model "gitea.dev/models/slithub/signin"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/require"
)

// prepareAudited resets the fixtures, the audit chain and the lock rows and sets the registry values kv.
func prepareAudited(t *testing.T, kv ...any) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{
		new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor),
		new(slithub_signin_model.SigninLock),
	} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	var vs []registry.Value
	for i := 0; i < len(kv); i += 2 {
		vs = append(vs, registry.Value{ScopeKind: registry.ScopeInstance, Key: kv[i].(string), Value: kv[i+1]})
	}
	registry.Replace(vs)
	t.Cleanup(func() { registry.Replace(nil) })
}
