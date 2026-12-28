// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package signin

import (
	"regexp"
	"testing"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_signin_model "gitea.dev/models/slithub/signin"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func set(t *testing.T, kv ...any) {
	var vs []registry.Value
	for i := 0; i < len(kv); i += 2 {
		vs = append(vs, registry.Value{ScopeKind: registry.ScopeInstance, Key: kv[i].(string), Value: kv[i+1]})
	}
	registry.Replace(vs)
	t.Cleanup(func() { registry.Replace(nil) })
}

func prepare(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{
		new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor),
		new(slithub_signin_model.Session), new(slithub_signin_model.SigninLock), new(auth_model.AuthToken),
	} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	registry.Replace(nil)
	t.Cleanup(func() { registry.Replace(nil) })
}

func events(t *testing.T, action audit_model.Action) int {
	n, err := db.GetEngine(t.Context()).Where("action = ?", string(action)).Count(new(audit_model.Event))
	require.NoError(t, err)
	return int(n)
}

func load(t *testing.T, id int64) *user_model.User {
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id})
}

func TestGeneratedPassword(t *testing.T) {
	set(t, registry.KeyAuthGeneratedPasswordLength, int64(40))
	a, b := GeneratedPassword(), GeneratedPassword()
	assert.Len(t, a, 40)
	assert.Regexp(t, regexp.MustCompile(`^[a-zA-Z0-9]+$`), a)
	assert.NotEqual(t, a, b)
}
