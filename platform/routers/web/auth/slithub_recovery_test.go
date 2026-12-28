// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auth // slithub: BR-IAM-03-023

import (
	"net/http"
	"testing"

	"gitea.dev/models/db"
	slithub_recovery_model "gitea.dev/models/slithub/recovery"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/session"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/modules/web"
	"gitea.dev/services/contexttest"
	"gitea.dev/services/forms"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSignInPostAcceptsCodeOnlyForSetupAccount: the form signs the setup account in with a code, refuses the same
// code for another name and refuses it a second time (BR-IAM-03-023 #1, Rule 6).
func TestSignInPostAcceptsCodeOnlyForSetupAccount(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	defer test.MockVariableValue(&setting.Service.EnableCaptcha, false)()
	defer test.MockVariableValue(&setting.Service.EnablePasswordSignInForm, true)()
	defer test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase)()
	ctx := t.Context()
	_, err := db.GetEngine(ctx).Where("1=1").Delete(new(slithub_recovery_model.Setup))
	require.NoError(t, err)
	require.NoError(t, slithub_recovery_model.InsertSetup(ctx, &slithub_recovery_model.Setup{Shortcode: "acme", UserID: 2}))
	t.Cleanup(func() { _, _ = db.GetEngine(ctx).Where("1=1").Delete(new(slithub_recovery_model.Setup)) })
	const code = "s46codeForTheForm" // secret-scan:fixture test-only value
	require.NoError(t, slithub_recovery_model.ReplaceCodes(ctx, 2, []string{code}))

	post := func(name, pw string) int {
		sess := session.NewMockMemStore("s46-signin-" + name)
		c, resp := contexttest.MockContext(t, "POST /user/login", contexttest.MockContextOption{SessionStore: sess})
		web.SetForm(c, &forms.SignInForm{UserName: name, Password: pw})
		SignInPost(c)
		return resp.Code
	}
	assert.Equal(t, http.StatusOK, post("user1", code), "the code is no password of another account: the form again")
	n, err := slithub_recovery_model.CountUnused(ctx, 2)
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
	assert.Equal(t, http.StatusSeeOther, post("user2", code), "the setup account signs in with the code")
	assert.Equal(t, http.StatusOK, post("user2", code), "single use: the form again")
}
