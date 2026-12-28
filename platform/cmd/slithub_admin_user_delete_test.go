// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package cmd // slithub: BR-ORG-02-001

import (
	"testing"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/services/slithub/adminflag"
	"gitea.dev/services/slithub/adminflag/adminflagtest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAdminUserDeletePurgeAudit (X17f 4.3, A-249): the purge of the shell command records its disabling write as the
// shell user, and it changes nothing without that event.
func TestAdminUserDeletePurgeAudit(t *testing.T) {
	ctx := t.Context()
	defer test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase)()
	empty := func() {
		for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
			_, err := db.GetEngine(ctx).Where("1=1").Delete(bean)
			require.NoError(t, err)
		}
		require.NoError(t, db.Insert(ctx, &slithub_audit_model.ChainHead{ID: 1}))
	}
	defer func() {
		empty()
		require.NoError(t, db.TruncateBeans(ctx, &user_model.User{}))
		require.NoError(t, db.TruncateBeans(ctx, &user_model.EmailAddress{}))
		require.NoError(t, db.TruncateBeans(ctx, &auth_model.AccessToken{}))
	}()
	purge := func() error {
		return newUserCommand().Run(ctx, []string{"user", "delete", "--username", "x17f-purged", "--purge"})
	}

	empty()
	require.NoError(t, microcmdUserCreate().Run(ctx, []string{"create", "--username", "x17f-purged", "--email", "x17f-purged@gitea.local", "--random-password"}))
	// create loads the settings again; a lost database type would fail the lock and hide the audit failure below
	require.Equal(t, string(unittest.GetXORMEngine().Dialect().URI().DBType), string(setting.Database.Type), "database type after create")
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{LowerName: "x17f-purged"})
	before := adminflagtest.Read(t, u.ID)
	repair := adminflagtest.BreakAudit(t)
	err := purge()
	repair()
	require.Error(t, err)
	adminflagtest.Unchanged(t, u.ID, before, "a purge without its event")
	assert.Empty(t, adminflagtest.EventsOf(t, adminflag.ActionPurgeStart))
	assert.Empty(t, adminflagtest.EventsOf(t, audit_model.UserDelete))

	require.NoError(t, purge())
	assert.True(t, adminflagtest.Gone(t, u.ID))
	assert.Zero(t, adminflagtest.Holds(t, u.ID))
	cli := user_model.NewCliUser()
	for _, action := range []audit_model.Action{adminflag.ActionPurgeStart, audit_model.UserDelete} {
		list := adminflagtest.EventsOf(t, action)
		require.Len(t, list, 1, "events %s", action)
		assert.Equal(t, user_model.CliUserID, list[0].ActorID, "actor of %s", action)
		assert.Equal(t, cli.Name, list[0].ActorName, "actor of %s", action)
		assert.Equal(t, audit_model.OriginCLI, list[0].Origin, "origin of %s", action)
		assert.Equal(t, u.ID, list[0].ScopeID, "scope of %s", action)
	}
}
