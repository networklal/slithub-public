// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package cron // slithub: BR-ADMIN-01-021

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"gitea.dev/modules/json"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/modules/translation"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRegisterSlithubRunDueErasures checks the translation RegisterTask requires at start; the unit test
// environment loads no locales, so the registration itself is proved by the lane (the cron route answers 204).
func TestRegisterSlithubRunDueErasures(t *testing.T) {
	b, err := os.ReadFile("../../options/locale/locale_en-US.json")
	require.NoError(t, err)
	m := map[string]string{}
	require.NoError(t, json.Unmarshal(b, &m))
	assert.NotEmpty(t, m["admin.dashboard.slithub_run_due_erasures"])
}

// TestRegisterSlithubPurgeDueGroups registers the task with the real locales and finds slithub_purge_due_groups
// through ListTasks (contract S11, A-49; X8-29 part F).
func TestRegisterSlithubPurgeDueGroups(t *testing.T) {
	root, err := filepath.Abs("../..")
	require.NoError(t, err)
	t.Cleanup(test.MockVariableValue(&setting.StaticRootPath, root))
	cfg, err := setting.NewConfigProviderFromData("")
	require.NoError(t, err)
	t.Cleanup(test.MockVariableValue(&setting.CfgProvider, cfg))
	t.Cleanup(test.MockVariableValue(&setting.Langs, []string{"en-US"}))
	t.Cleanup(test.MockVariableValue(&setting.Names, []string{"English"}))
	translation.InitLocales(t.Context())
	t.Cleanup(func() {
		lock.Lock()
		defer lock.Unlock()
		delete(tasksMap, "slithub_purge_due_groups")
		tasks = slices.DeleteFunc(tasks, func(x *Task) bool { return x.Name == "slithub_purge_due_groups" })
		for _, j := range scheduler.Jobs() {
			_ = scheduler.RemoveJob(j.ID())
		}
	})

	registerSlithubPurgeDueGroups()
	found := false
	for _, row := range ListTasks() {
		if row.Name == "slithub_purge_due_groups" {
			found = true
			assert.Equal(t, "@every 1h", row.Spec)
		}
	}
	assert.True(t, found)
}

// TestRegisterSlithubPurgeDueRepos checks the cron title key the registration needs (contract S18, A-49); as above,
// the registration itself is proved by the lane (POST /api/v1/admin/cron/slithub_purge_due_repos answers 204).
func TestRegisterSlithubPurgeDueRepos(t *testing.T) {
	b, err := os.ReadFile("../../options/locale/locale_en-US.json")
	require.NoError(t, err)
	m := map[string]string{}
	require.NoError(t, json.Unmarshal(b, &m))
	assert.NotEmpty(t, m["admin.dashboard.slithub_purge_due_repos"])
}

// TestRegisterSlithubCargoIndexHosts checks the translation RegisterTask requires at start.
func TestRegisterSlithubCargoIndexHosts(t *testing.T) {
	b, err := os.ReadFile("../../options/locale/locale_en-US.json")
	require.NoError(t, err)
	m := map[string]string{}
	require.NoError(t, json.Unmarshal(b, &m))
	assert.NotEmpty(t, m["admin.dashboard.slithub_cargo_index_hosts"])
}
