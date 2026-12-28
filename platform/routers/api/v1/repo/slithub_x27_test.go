// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo

import (
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/setting"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/test"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// X27: an archive set through REST is recorded only when the state changes.
func TestArchiveRecordedOnChange(t *testing.T) {
	unittest.PrepareTestEnv(t)
	defer test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase)()
	ctx, _ := contexttest.MockAPIContext(t, "user2/repo1")
	contexttest.LoadRepo(t, ctx, 1)
	contexttest.LoadUser(t, ctx, 2)
	ctx.Repo.Owner = ctx.Doer
	count := func(action audit_model.Action) int64 {
		n, err := db.GetEngine(ctx).Where("action = ?", string(action)).Count(new(audit_model.Event))
		require.NoError(t, err)
		return n
	}
	archive, unarchive := count(audit_model.RepositoryArchive), count(audit_model.RepositoryUnarchive)
	for _, c := range []struct {
		archived             bool
		archives, unarchives int64
	}{{false, 0, 0}, {true, 1, 0}, {true, 1, 0}, {false, 1, 1}} {
		require.NoError(t, updateRepoArchivedState(ctx, api.EditRepoOption{Archived: &c.archived}))
		assert.Equal(t, archive+c.archives, count(audit_model.RepositoryArchive))
		assert.Equal(t, unarchive+c.unarchives, count(audit_model.RepositoryUnarchive))
	}
}
