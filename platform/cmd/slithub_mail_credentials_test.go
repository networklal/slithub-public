// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

//go:build !windows

package cmd // slithub: BR-ADMIN-02-040

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/mailcred"
	"gitea.dev/modules/test"
	slithub_mail "gitea.dev/services/slithub/mail"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestEditMailCredentials checks the call the command makes; the editor cases are services/slithub/mail TestEdit.
func TestEditMailCredentials(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	defer test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase)()
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	conf := filepath.Join(t.TempDir(), "app.ini")
	defer test.MockVariableValue(&setting.CustomConf, conf)()
	defer test.MockVariableValue(&setting.SecretKey, "key-a")()

	var out, errOut bytes.Buffer
	err := slithub_mail.Edit(cliAuditContext(t.Context()), `sed -i -e s/^USER=.*/USER=relay-u/ -e s/^PASSWD=.*/PASSWD=relay-pw-x5/`, nil, &out, &errOut) // secret-scan:fixture (dummy)
	require.NoError(t, err)
	assert.Contains(t, out.String(), "mail-credentials: saved")
	u, p, err := mailcred.Read(mailcred.Path(conf), "key-a")
	require.NoError(t, err)
	assert.Equal(t, "relay-u", u)
	assert.Equal(t, "relay-pw-x5", p) // secret-scan:fixture (dummy)
}

// TestMailCredentialsOtherSecretKey (X8-11, X8-29 part E): a file written under one SECRET_KEY cannot be opened by
// the command under another.
func TestMailCredentialsOtherSecretKey(t *testing.T) {
	t.Run("BR-ADMIN-08-017 #3 mail-credentials.enc cannot be opened by the command under a different SECRET_KEY", func(t *testing.T) {
		require.NoError(t, unittest.PrepareTestDatabase())
		defer test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase)()
		for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
			_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
			require.NoError(t, err)
		}
		require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
		dir := t.TempDir()
		conf := filepath.Join(dir, "app.ini")
		defer test.MockVariableValue(&setting.CustomConf, conf)()
		reset := test.MockVariableValue(&setting.SecretKey, "key-a")
		var out, errOut bytes.Buffer
		require.NoError(t, slithub_mail.Edit(cliAuditContext(t.Context()), `sed -i -e s/^USER=.*/USER=relay-u/ -e s/^PASSWD=.*/PASSWD=relay-pw-x8/`, nil, &out, &errOut)) // secret-scan:fixture (dummy)
		reset()

		defer test.MockVariableValue(&setting.SecretKey, "key-b")()
		// S8 starts the editor from empty values when the file cannot be decrypted (services/slithub/mail/edit.go);
		// the editor copies what it was given, which must hold neither value of key A.
		seen := filepath.Join(dir, "seen")
		out.Reset()
		errOut.Reset()
		require.NoError(t, slithub_mail.Edit(cliAuditContext(t.Context()), "sed -n -e w"+seen, nil, &out, &errOut))
		assert.Contains(t, errOut.String(), "cannot be decrypted with the current SECRET_KEY")
		given, err := os.ReadFile(seen)
		require.NoError(t, err)
		for _, s := range []string{string(given), out.String(), errOut.String()} {
			assert.NotContains(t, s, "relay-u")
			assert.NotContains(t, s, "relay-pw-x8") // secret-scan:fixture (dummy)
		}
		u, p, _ := mailcred.Read(mailcred.Path(conf), "key-b")
		assert.Empty(t, u, "no user of key A under key B")
		assert.Empty(t, p, "no password of key A under key B")
	})
}
