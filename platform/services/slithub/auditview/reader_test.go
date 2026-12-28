// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auditview

import (
	"bytes"
	"encoding/csv"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestMayReadInstance covers the class predicate of the instance audit log (contract S30 D4, BR-PLANS-01-013).
func TestMayReadInstance(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	require.NoError(t, slithub_userclass_model.SetAuditorRow(ctx, 5, true))

	assert.True(t, MayReadInstance(ctx, user(t, 1)), "administrator")
	assert.True(t, MayReadInstance(ctx, user(t, 5)), "auditor")
	assert.False(t, MayReadInstance(ctx, user(t, 4)), "plain user")
	assert.False(t, MayReadInstance(ctx, nil), "nil")
	assert.False(t, MayReadInstance(ctx, user(t, 3)), "organisation")

	restricted := *user(t, 5)
	restricted.IsRestricted = true
	assert.False(t, MayReadInstance(ctx, &restricted), "restricted auditor")
	inactive := *user(t, 5)
	inactive.IsActive = false
	assert.False(t, MayReadInstance(ctx, &inactive), "inactive auditor")
	prohibited := *user(t, 5)
	prohibited.ProhibitLogin = true
	assert.False(t, MayReadInstance(ctx, &prohibited), "auditor prohibited from signing in")
}

// TestResolveInstanceAuditor: the auditor opens the instance view of Resolve, a plain user is refused (D5).
func TestResolveInstanceAuditor(t *testing.T) {
	prepare(t)
	require.NoError(t, slithub_userclass_model.SetAuditorRow(t.Context(), 5, true))
	_, err := Resolve(t.Context(), user(t, 5), &Filter{View: ViewInstance})
	require.NoError(t, err)
	_, err = Resolve(t.Context(), user(t, 4), &Filter{View: ViewInstance})
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
}

// TestAuditorExport: an auditor's CSV export writes the header and records audit_events_export (013 #3, R8).
func TestAuditorExport(t *testing.T) {
	prepare(t)
	require.NoError(t, slithub_userclass_model.SetAuditorRow(t.Context(), 5, true))
	record(t, user(t, 1), repoScope, 2)
	var buf bytes.Buffer
	id, err := Export(t.Context(), user(t, 5), &Filter{View: ViewInstance, Action: string(audit_model.RepositoryCreate)}, FormatCSV, &buf, func(int64) {})
	require.NoError(t, err)
	assert.Zero(t, id)
	rows, err := csv.NewReader(&buf).ReadAll()
	require.NoError(t, err)
	require.Len(t, rows, 3)
	assert.Equal(t, csvHeader, rows[0])
	n, err := db.GetEngine(t.Context()).Where("action = ? AND actor_id = ?", ActionAuditEventsExport, 5).Count(new(audit_model.Event))
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
}

// TestInstanceReaderCallers pins the callers of MayReadInstance (contract S30 section 6b).
func TestInstanceReaderCallers(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	var callers []string
	require.NoError(t, filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case "node_modules", ".git", "vendor", "public", "web_src", "tests":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if strings.Contains(string(b), "MayReadInstance(") {
			rel, _ := filepath.Rel(root, p)
			callers = append(callers, filepath.ToSlash(rel))
		}
		return nil
	}))
	slices.Sort(callers)
	assert.Equal(t, []string{
		"routers/api/v1/slithub/auditor_audit.go",
		"routers/web/slithub/auditor_audit.go",
		"services/slithub/auditview/auditview.go",
		"services/slithub/auditview/reader.go",
	}, callers)
}
