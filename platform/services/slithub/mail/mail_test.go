// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package mail

import (
	"os"
	"path/filepath"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/mailcred"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// prepareAudit empties the audit tables and inserts head row 1, so RecordTx writes chained events.
func prepareAudit(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
}

func TestSetCredentials(t *testing.T) {
	prepareAudit(t)
	conf := filepath.Join(t.TempDir(), "app.ini")
	defer test.MockVariableValue(&setting.CustomConf, conf)()
	defer test.MockVariableValue(&setting.SecretKey, "key-a")()
	path := mailcred.Path(conf)

	user := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	assert.ErrorIs(t, SetCredentials(t.Context(), user, "u", "relay-pw-x9"), util.ErrPermissionDenied) // secret-scan:fixture (dummy)
	_, err := os.Stat(path)
	assert.True(t, os.IsNotExist(err))

	require.NoError(t, SetCredentials(t.Context(), user_model.NewCliUser(), "u", "relay-pw-x9")) // secret-scan:fixture (dummy)
	u, p, err := mailcred.Read(path, "key-a")
	require.NoError(t, err)
	assert.Equal(t, "u", u)
	assert.Equal(t, "relay-pw-x9", p) // secret-scan:fixture (dummy)

	var es []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", string(ActionMailCredentialsSet)).Find(&es))
	require.Len(t, es, 1)
	assert.NotContains(t, es[0].Metadata, "relay-pw-x9") // secret-scan:fixture (dummy)
	assert.Contains(t, es[0].Metadata, "passwd_set")
}

func TestSetCredentialsRenamesAfterCommit(t *testing.T) {
	prepareAudit(t)
	conf := filepath.Join(t.TempDir(), "app.ini")
	defer test.MockVariableValue(&setting.CustomConf, conf)()
	defer test.MockVariableValue(&setting.SecretKey, "key-a")()
	path := mailcred.Path(conf)
	require.NoError(t, SetCredentials(t.Context(), user_model.NewCliUser(), "old-u", "relay-pw-x7")) // secret-scan:fixture (dummy)
	_, err := os.Stat(path + ".new")
	assert.True(t, os.IsNotExist(err), "no .new after a commit")

	_, err = db.GetEngine(t.Context()).Where("1=1").Delete(new(slithub_audit_model.ChainHead)) // RecordTx fails without head row 1
	require.NoError(t, err)
	require.Error(t, SetCredentials(t.Context(), user_model.NewCliUser(), "new-u", "relay-pw-x8")) // secret-scan:fixture (dummy)
	u, p, err := mailcred.Read(path, "key-a")
	require.NoError(t, err)
	assert.Equal(t, "old-u", u, "the old file stays")
	assert.Equal(t, "relay-pw-x7", p) // secret-scan:fixture (dummy)
	_, err = os.Stat(path + ".new")
	assert.True(t, os.IsNotExist(err), "the .new file is removed")
}
