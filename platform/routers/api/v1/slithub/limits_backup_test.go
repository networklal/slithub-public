// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"io"
	"net/http"
	"strings"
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
	"gitea.dev/services/context"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestInstanceLimitRefusesBackupKeys: entries of unit backup are written only through the backup service (D-166,
// contract X16f 4.8); storage.backup_encryption has no unit and stays writable (NFR-014).
func TestInstanceLimitRefusesBackupKeys(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx0 := t.Context()
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor), new(slithub_setting_model.Setting)} {
		_, err := db.GetEngine(ctx0).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(ctx0, &slithub_audit_model.ChainHead{ID: 1}))
	for key, v := range map[string]string{registry.KeyBackupVolumePath: `"/srv/backups"`, registry.KeyBackupKeepTime: `"3d"`} {
		require.NoError(t, slithub_setting_model.Upsert(ctx0, &slithub_setting_model.Setting{ScopeKind: string(registry.ScopeInstance), SettingKey: key, Value: v, UpdatedBy: 1, UpdatedUnix: 1}))
	}
	require.NoError(t, slithub_setting_model.Load(ctx0))
	t.Cleanup(func() { registry.Replace(nil) })
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})

	stored := func(key string) *slithub_setting_model.Setting {
		row, has, err := slithub_setting_model.Get(ctx0, registry.ScopeInstance, 0, key)
		require.NoError(t, err)
		if !has {
			return nil
		}
		return row
	}
	call := func(h func(*context.APIContext), method, path, key, body string) (int, string) {
		ctx, resp := contexttest.MockAPIContext(t, method+" "+path)
		if key != "" {
			ctx.SetPathParam("key", key)
		}
		ctx.Doer = admin
		ctx.Req.Body = io.NopCloser(strings.NewReader(body))
		h(ctx)
		return resp.Code, resp.Body.String()
	}
	vol := registry.KeyBackupVolumePath
	before := *stored(vol)
	for name, h := range map[string]struct {
		h      func(*context.APIContext)
		method string
		path   string
	}{
		"set":    {SetInstanceLimit, "PUT", "/api/v1/admin/limits/" + vol},
		"unset":  {UnsetInstanceLimit, "DELETE", "/api/v1/admin/limits/" + vol},
		"lock":   {LockInstanceLimit, "PUT", "/api/v1/admin/limits/" + vol + "/lock"},
		"unlock": {UnlockInstanceLimit, "DELETE", "/api/v1/admin/limits/" + vol + "/lock"},
	} {
		t.Run(name, func(t *testing.T) {
			code, body := call(h.h, h.method, h.path, vol, `{"value":"/data/gitea/x16f"}`)
			assert.Equal(t, http.StatusUnprocessableEntity, code)
			assert.Contains(t, message(t, body), "rule unit")
			after := stored(vol)
			require.NotNil(t, after)
			assert.Equal(t, before.Value, after.Value)
			assert.Equal(t, before.Locked, after.Locked)
		})
	}

	t.Run("apply", func(t *testing.T) {
		code, body := call(ApplyLimits, "POST", "/api/v1/admin/limits/apply", "",
			`{"version":1,"settings":[{"scope":"instance","key":"backup.schedule","value":"@daily","locked":false}]}`)
		assert.Equal(t, http.StatusUnprocessableEntity, code)
		assert.Contains(t, message(t, body), "rule unit")
		assert.Nil(t, stored(registry.KeyBackupSchedule))
		assert.NotNil(t, stored(registry.KeyBackupKeepTime))
	})

	t.Run("apply_equal", func(t *testing.T) {
		code, body := call(ApplyLimits, "POST", "/api/v1/admin/limits/apply", "",
			`{"version":1,"settings":[{"scope":"instance","key":"backup.keep_time","value":"3d","locked":false},{"scope":"instance","key":"backup.volume_path","value":"/srv/backups","locked":false}]}`)
		assert.Equal(t, http.StatusOK, code, body)
		assert.Equal(t, `"3d"`, stored(registry.KeyBackupKeepTime).Value)
	})

	t.Run("apply_without", func(t *testing.T) {
		code, body := call(ApplyLimits, "POST", "/api/v1/admin/limits/apply", "", `{"version":1,"settings":[]}`)
		assert.Equal(t, http.StatusOK, code, body)
		keep := stored(registry.KeyBackupKeepTime)
		require.NotNil(t, keep)
		assert.Equal(t, `"3d"`, keep.Value)
		assert.NotNil(t, stored(vol))
	})

	t.Run("backup_encryption", func(t *testing.T) {
		key := registry.KeyStorageBackupEncryption
		code, body := call(SetInstanceLimit, "PUT", "/api/v1/admin/limits/"+key, key, `{"value":"bitlocker"}`)
		assert.Equal(t, http.StatusOK, code, body)
		code, body = call(UnsetInstanceLimit, "DELETE", "/api/v1/admin/limits/"+key, key, "")
		assert.Equal(t, http.StatusNoContent, code, body)
	})
}
