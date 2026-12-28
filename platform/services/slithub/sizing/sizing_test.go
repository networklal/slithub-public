// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package sizing

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRequirementsTable: exactly the BRD reference values (D5), every size and component present.
func TestRequirementsTable(t *testing.T) {
	assert.Equal(t, []Size{
		{Name: "trial", Users: "trial", CPU: 4, MemoryGB: 32},
		{Name: "single_node", Users: "single-node baseline", CPU: 8},
		{Name: "large", Users: "8,000 to 10,000 and more", CPU: 64, MemoryGB: 512, RootGB: 400, DataGB: 5000, IOPS: 15000},
	}, Sizes)
	e, ok := registry.Lookup(registry.KeyInstanceSize)
	require.True(t, ok)
	names := []string{}
	for _, s := range Sizes {
		names = append(names, s.Name)
	}
	assert.Equal(t, e.Enum, names, "the sizes are the enum of instance.size")
	keys := []string{}
	for _, c := range Components {
		keys = append(keys, c.Key)
	}
	assert.Equal(t, []string{"database", "cache", "web_workers", "background_workers", "object_storage", "search", "analytics", "ai_gateway"}, keys)
	assert.Contains(t, Components[0].Where, "PostgreSQL 17 or later", "the database row names the minimum version")

	_, err := Requirements(t.Context(), &user_model.User{ID: 2})
	require.ErrorIs(t, err, ErrNotFound)
	doc, err := Requirements(t.Context(), &user_model.User{ID: 1, IsAdmin: true})
	require.NoError(t, err)
	assert.Len(t, doc.Sizes, 3)
	assert.Equal(t, HostRules, doc.HostRules)
	_, err = Check(t.Context(), nil)
	require.ErrorIs(t, err, ErrNotFound)
}

// TestCheckWarnsBelowMinimum: mocked measurements through evaluate; "no published minimum" never warns.
func TestCheckWarnsBelowMinimum(t *testing.T) {
	small := Measurements{CPU: 2, MemoryBytes: 8 * gb, DiskFree: 100 * gb, IOPS: 500}
	r := evaluate("trial", small)
	assert.Equal(t, "trial", r.Size)
	assert.True(t, r.Below)
	byRes := map[string]Row{}
	for _, x := range r.Rows {
		byRes[x.Resource] = x
	}
	assert.Equal(t, []string{"cpu", "memory", "disk", "iops", "root"}, []string{r.Rows[0].Resource, r.Rows[1].Resource, r.Rows[2].Resource, r.Rows[3].Resource, r.Rows[4].Resource})
	assert.True(t, byRes["cpu"].Below)
	assert.Equal(t, "4 vCPU", byRes["cpu"].Minimum)
	assert.True(t, byRes["memory"].Below)
	assert.True(t, byRes["disk"].NoMinimum)
	assert.False(t, byRes["disk"].Below, "no published minimum never warns")
	assert.False(t, byRes["iops"].Below)
	assert.True(t, byRes["root"].NotMeasured)

	big := Measurements{CPU: 64, MemoryBytes: 512 * gb, DiskFree: 6000 * gb, IOPS: 20000}
	r = evaluate("large", big)
	assert.False(t, r.Below)
	assert.False(t, r.Problem)
	assert.Equal(t, "64 vCPU", r.Rows[0].Minimum)
	assert.Equal(t, "400 GB", r.Rows[4].Minimum)

	r = evaluate("large", Measurements{CPU: 64, MemoryBytes: 512 * gb, DiskFree: notMeasured, IOPS: 20000})
	assert.False(t, r.Below)
	assert.True(t, r.Problem, "a missing measurement is a problem")
	assert.True(t, r.Rows[2].NotMeasured)

	assert.Equal(t, "trial", evaluate("unknown", big).Size)
}

// TestIOPSProbeBoundedAndCached: the probe ends within iopsProbeFor plus slack, its file is gone, a second call inside
// iopsCacheFor does not probe.
func TestIOPSProbeBoundedAndCached(t *testing.T) {
	dir := t.TempDir()
	start := time.Now()
	v, at := probeIOPS(dir)
	assert.Less(t, time.Since(start), iopsProbeFor+2*time.Second)
	assert.Positive(t, v)
	assert.False(t, at.IsZero())
	left, err := filepath.Glob(filepath.Join(dir, ".slithub-iops-*"))
	require.NoError(t, err)
	assert.Empty(t, left)
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, entries)

	start = time.Now()
	v2, at2 := probeIOPS(dir)
	assert.Less(t, time.Since(start), iopsProbeFor/2, "cached: no second probe")
	assert.Equal(t, v, v2)
	assert.Equal(t, at, at2)
}

func localeTexts(t *testing.T) map[string]string {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "options", "locale", "locale_en-US.json"))
	require.NoError(t, err)
	texts := map[string]string{}
	require.NoError(t, json.Unmarshal(raw, &texts))
	return texts
}

// TestScalingRules: every component has its texts and names the dependent that changes with it (BR-ADMIN-04-010).
func TestScalingRules(t *testing.T) {
	dependents := map[string]string{
		"database": "MAX_OPEN_CONNS", "pooler": "max_connections", "cache": "[session] PROVIDER", "web_workers": "max_connections",
		"background_workers": "MAX_OPEN_CONNS", "object_storage": "backup volume", "search": "Background workers", "coordination": "connection pooler",
	}
	doc, err := Requirements(t.Context(), &user_model.User{ID: 1, IsAdmin: true})
	require.NoError(t, err)
	require.Equal(t, []string{"database", "pooler", "cache", "web_workers", "background_workers", "object_storage", "search", "coordination"}, doc.Scaling)

	texts := localeTexts(t)
	for _, k := range doc.Scaling {
		for _, prefix := range []string{"c_", "scale_v_", "scale_h_", "scale_d_"} {
			assert.NotEmpty(t, texts["slithub.opsdocs."+prefix+k], prefix+k)
		}
		assert.Contains(t, texts["slithub.opsdocs.scale_d_"+k], dependents[k], k)
	}
}

// TestOpsDocsPage: the order of the blocks and the safety sentences of the installation and the move.
func TestOpsDocsPage(t *testing.T) {
	page, err := os.ReadFile(filepath.Join("..", "..", "..", "templates", "slithub", "admin", "ops_docs.tmpl"))
	require.NoError(t, err)
	last := -1
	for _, k := range []string{"layout", "install", "topology", "scaling", "upgrade"} {
		at := strings.Index(string(page), `<h2 class="ui top attached header">{{ctx.Locale.Tr "slithub.opsdocs.`+k+`"}}</h2>`)
		assert.Greater(t, at, last, k)
		last = at
	}
	texts := localeTexts(t)
	assert.Contains(t, texts["slithub.opsdocs.install_image_2"], "Port 3000 is without TLS")
	assert.Contains(t, texts["slithub.opsdocs.install_source_3"], "the host of your own database")
	assert.Contains(t, texts["slithub.opsdocs.move_platform_3"], "readable only by the user git")
	assert.Contains(t, texts["slithub.opsdocs.move_platform_5"], "Publish the new fingerprints (ssh-keygen -lf on each /data/ssh/*.pub)")
}
