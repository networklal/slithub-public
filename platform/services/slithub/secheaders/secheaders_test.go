// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package secheaders

import (
	"errors"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_setting_model "gitea.dev/models/slithub/setting"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"
	slithub_setting "gitea.dev/services/slithub/setting"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSaveSettings(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor), new(slithub_setting_model.Setting)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	require.NoError(t, slithub_setting_model.Load(t.Context()))
	t.Cleanup(func() { registry.Replace(nil) })

	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	user := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	in := Settings{ReferrerPolicy: "no-referrer", HstsMaxAgeSeconds: 600, HstsIncludeSubdomains: true, TLSRedirect: false}
	require.NoError(t, SaveSettings(t.Context(), admin, in))
	assert.Equal(t, in, CurrentSettings())
	n, err := db.GetEngine(t.Context()).Where("action = ?", string(slithub_setting.ActionSet)).Count(new(audit_model.Event))
	require.NoError(t, err)
	assert.EqualValues(t, 4, n)

	assert.ErrorIs(t, SaveSettings(t.Context(), user, Settings{ReferrerPolicy: "origin"}), util.ErrPermissionDenied)
	bad := in
	bad.ReferrerPolicy = "bogus"
	err = SaveSettings(t.Context(), admin, bad)
	assert.True(t, errors.Is(err, util.ErrUnprocessableContent), err)
	assert.ErrorContains(t, err, "rule enum")
	assert.Equal(t, in, CurrentSettings())
}
