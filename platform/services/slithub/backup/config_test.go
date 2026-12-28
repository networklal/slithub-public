// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package backup

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	backup_model "gitea.dev/models/slithub/backup"
	"gitea.dev/models/slithub/migrations"
	slithub_setting_model "gitea.dev/models/slithub/setting"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// prepare resets the tables of the slice and points the data, repository and configuration paths at a temporary
// instance: data/ssh/key, one empty bare repository u/r.git and an app.ini with an inline SECRET_KEY.
func prepare(t *testing.T) (volume string) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	require.NoError(t, unittest.GetXORMEngine().Sync(new(migrations.Version)))
	_, _ = unittest.GetXORMEngine().Where("1=1").Delete(new(migrations.Version))
	_, err := unittest.GetXORMEngine().Insert(&migrations.Version{ID: 1, Version: migrations.ExpectedVersion()})
	require.NoError(t, err)
	for _, bean := range []any{
		new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor),
		new(slithub_userclass_model.UserClass), new(backup_model.Run), new(slithub_setting_model.Setting),
	} {
		_, err := db.GetEngine(ctx).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(ctx, &slithub_audit_model.ChainHead{ID: 1}))
	require.NoError(t, slithub_setting_model.Load(ctx))

	root := t.TempDir()
	data := filepath.Join(root, "data")
	require.NoError(t, os.MkdirAll(filepath.Join(data, "ssh"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(data, "ssh", "key"), []byte("host key"), 0o600))
	repos := filepath.Join(root, "repos")
	require.NoError(t, git.InitRepositoryLocal(ctx, filepath.Join(repos, "u", "r.git"), true, "sha1"))
	conf := filepath.Join(root, "custom", "conf", "app.ini")
	require.NoError(t, os.MkdirAll(filepath.Dir(conf), 0o700))
	require.NoError(t, os.WriteFile(conf, []byte("[security]\nSECRET_KEY = s3cr3t-value\n"), 0o600))
	t.Cleanup(test.MockVariableValue(&setting.AppDataPath, data))
	t.Cleanup(test.MockVariableValue(&setting.RepoRootPath, repos))
	t.Cleanup(test.MockVariableValue(&setting.CustomConf, conf))
	t.Cleanup(test.MockVariableValue(&setting.CustomPath, filepath.Join(root, "custom")))
	return filepath.Join(root, "vol")
}

func reload(t *testing.T, id int64) *user_model.User {
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id})
}

func events(t *testing.T, a audit_model.Action) []*audit_model.Event {
	var evs []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", string(a)).OrderBy("id").Find(&evs))
	return evs
}

func status(t *testing.T, err error) int {
	e, ok := AsError(err)
	require.True(t, ok, "%v", err)
	return e.Status
}

func ptr(s string) *string { return &s }

func setVolume(t *testing.T, v string) {
	require.NoError(t, SetConfig(t.Context(), reload(t, 1), Input{VolumePath: ptr(v)}))
}

func TestSetConfigRefusesAuditorAndNonAdmin(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	err := SetConfig(ctx, reload(t, 2), Input{KeepTime: ptr("1d")})
	assert.Equal(t, http.StatusForbidden, status(t, err))
	assert.ErrorContains(t, err, "backup: rule administrators")
	require.NoError(t, slithub_userclass_model.SetAuditorRow(ctx, 1, true))
	err = SetConfig(ctx, reload(t, 1), Input{KeepTime: ptr("1d")})
	assert.Equal(t, http.StatusForbidden, status(t, err))
	assert.ErrorContains(t, err, "backup: rule auditor")
	_, err = Start(ctx, reload(t, 2), backup_model.TriggerConsole)
	assert.Equal(t, http.StatusForbidden, status(t, err))
}

func TestSetConfigAudited(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	admin := reload(t, 1)
	require.NoError(t, SetConfig(ctx, admin, Input{KeepTime: ptr("1d"), Schedule: ptr(""), VolumePath: ptr(defaultVolume())}))
	require.NoError(t, SetConfig(ctx, admin, Input{KeepTime: ptr("1d")})) // unchanged: no event
	evs := events(t, ActionConfigSet)
	require.Len(t, evs, 1)
	assert.Contains(t, evs[0].Metadata, `"keep_time":"1d"`)
	s := Get()
	assert.Equal(t, "1d", s.KeepTime)
	assert.Empty(t, s.VolumePath, "the prefilled default volume stores nothing (A-88)")
	assert.Equal(t, defaultVolume(), s.EffectiveVolumePath)

	err := SetConfig(ctx, admin, Input{KeepTime: ptr("30m")})
	assert.Equal(t, http.StatusUnprocessableEntity, status(t, err))
	assert.ErrorContains(t, err, "backup: rule keep_time")
	require.NoError(t, SetConfig(ctx, admin, Input{KeepTime: ptr("")}))
	assert.Empty(t, Get().KeepTime)
}
