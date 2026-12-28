// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"testing"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_recovery_model "gitea.dev/models/slithub/recovery"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	saml_source "gitea.dev/services/auth/source/saml"
	"gitea.dev/services/context"
	"gitea.dev/services/contexttest"
	slithub_recovery "gitea.dev/services/slithub/recovery"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Contract X17e-01: every successful recovery action tells the panel what happened; a refusal tells it nothing.
func TestRecoveryActionResults(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	t.Cleanup(test.MockVariableValue(&setting.AppName, "Acme"))
	t.Cleanup(test.MockVariableValue(&setting.Service.NoReplyAddress, "noreply.example.org"))
	for _, bean := range []any{
		new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor),
		new(slithub_recovery_model.Setup), new(slithub_recovery_model.Code),
	} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	require.NoError(t, slithub_recovery.InitSetup(t.Context()))
	_, err := db.GetEngine(t.Context()).Where("1=1").Delete(new(auth_model.Source))
	require.NoError(t, err)
	require.NoError(t, auth_model.CreateSource(t.Context(), &auth_model.Source{Type: auth_model.SAML, Name: "org-77", IsActive: true, Cfg: &saml_source.Source{}}))

	run := func(userID int64, handler func(*context.Context)) (any, int) {
		ctx, resp := contexttest.MockContext(t, "POST /-/admin/auths")
		ctx.Doer = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: userID})
		handler(ctx)
		return ctx.Data[dataRecoveryResult], resp.Code
	}
	for _, c := range []struct {
		handler func(*context.Context)
		want    recoveryResult
	}{
		{RecoveryGeneratePost, recoveryResult{Kind: "generate"}},
		{SSODisablePost, recoveryResult{Kind: "disable", Count: 1}},
		{SSODisablePost, recoveryResult{Kind: "disable"}},
		{SSOEnablePost, recoveryResult{Kind: "enable", Count: 1}},
		{SSOEnablePost, recoveryResult{Kind: "enable"}},
	} {
		got, _ := run(1, c.handler)
		assert.Equal(t, c.want, got)
	}
	for _, handler := range []func(*context.Context){RecoveryGeneratePost, SSODisablePost, SSOEnablePost} {
		got, code := run(2, handler)
		assert.Nil(t, got)
		assert.Equal(t, http.StatusForbidden, code)
	}
}
