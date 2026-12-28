// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package hostkey

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	slithub_hostkey "gitea.dev/modules/slithub/hostkey"
	"gitea.dev/modules/ssh"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gossh "golang.org/x/crypto/ssh"
)

func prepare(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
}

func rotateEvents(t *testing.T) []*audit_model.Event {
	var evs []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", string(ActionSSHHostKeyRotate)).Find(&evs))
	return evs
}

func keyFPs(t *testing.T, files []string) []string {
	var out []string
	for _, f := range files {
		s, err := parseFile(f)
		require.NoError(t, err)
		out = append(out, gossh.FingerprintSHA256(s.PublicKey()))
	}
	return out
}

// TestRotateRefusals runs before TestListRotate stores a key set (source order).
func TestRotateRefusals(t *testing.T) {
	prepare(t)
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	user := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	_, err := Rotate(t.Context(), user)
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	_, err = List(t.Context(), user)
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	_, err = Rotate(t.Context(), admin)
	assert.ErrorIs(t, err, util.ErrAlreadyExist)
	v, err := List(t.Context(), admin)
	require.NoError(t, err)
	assert.False(t, v.BuiltinServer)
	assert.Empty(t, v.Keys)
	assert.Empty(t, rotateEvents(t))
}

func TestListRotate(t *testing.T) {
	prepare(t)
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	dir := t.TempDir()
	files, err := ssh.InitDefaultHostKeys(dir)
	require.NoError(t, err)
	var signers []gossh.Signer
	for _, f := range files {
		s, err := parseFile(f)
		require.NoError(t, err)
		signers = append(signers, s)
	}
	slithub_hostkey.Store(append(files, filepath.Join(dir, "gogs.rsa")), signers) // a missing file is skipped

	before, err := List(t.Context(), admin)
	require.NoError(t, err)
	assert.True(t, before.BuiltinServer)
	require.Len(t, before.Keys, 3)
	for _, k := range before.Keys {
		assert.True(t, strings.HasPrefix(k.Fingerprint, "SHA256:"), k.Fingerprint)
	}

	after, err := Rotate(t.Context(), admin)
	require.NoError(t, err)
	require.Len(t, after.Keys, 3)
	oldFPs := fingerprints(before)["fingerprints"].([]string)
	newFPs := fingerprints(after)["fingerprints"].([]string)
	for i, k := range after.Keys {
		assert.Equal(t, before.Keys[i].Type, k.Type)
		assert.NotContains(t, oldFPs, k.Fingerprint)
	}
	assert.Equal(t, newFPs, keyFPs(t, files))
	listed, err := List(t.Context(), admin)
	require.NoError(t, err)
	assert.Equal(t, after, listed)

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	for _, e := range entries {
		assert.NotContains(t, e.Name(), newSuffix)
	}
	evs := rotateEvents(t)
	require.Len(t, evs, 1)
	md := audit_model.DecodeMetadata(evs[0].Metadata)
	assert.Len(t, md["before"].(map[string]any)["fingerprints"], 3)
	assert.Len(t, md["after"].(map[string]any)["fingerprints"], 3)
	assert.Contains(t, evs[0].Metadata, newFPs[0])
	assert.Contains(t, evs[0].Metadata, oldFPs[0])
}

func TestRotateRenameFailureKeepsKeysSignersAudit(t *testing.T) {
	prepare(t)
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	dir := t.TempDir()
	files, err := ssh.InitDefaultHostKeys(dir)
	require.NoError(t, err)
	var signers []gossh.Signer
	for _, f := range files {
		s, err := parseFile(f)
		require.NoError(t, err)
		signers = append(signers, s)
	}
	slithub_hostkey.Store(files, signers)
	oldFPs := keyFPs(t, files)
	n := 0
	defer test.MockVariableValue(&rename, func(from, to string) error {
		if n++; n == 3 { // the second file
			return os.ErrPermission
		}
		return os.Rename(from, to)
	})()

	_, err = Rotate(t.Context(), admin)
	require.Error(t, err)
	assert.Equal(t, oldFPs, keyFPs(t, files), "files on disk are the old set")
	var loaded []string
	for _, s := range slithub_hostkey.Signers(nil) {
		loaded = append(loaded, gossh.FingerprintSHA256(s.PublicKey()))
	}
	assert.Equal(t, oldFPs, loaded, "signers are the old set")
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	for _, e := range entries {
		assert.NotContains(t, e.Name(), newSuffix)
		assert.False(t, strings.HasSuffix(e.Name(), oldSuffix), e.Name())
	}
	var evs []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).In("action", string(ActionSSHHostKeyRotate), string(ActionSSHHostKeyRotateFail)).Asc("id").Find(&evs))
	require.Len(t, evs, 2)
	assert.Equal(t, string(ActionSSHHostKeyRotate), string(evs[0].Action))
	assert.Equal(t, string(ActionSSHHostKeyRotateFail), string(evs[1].Action))
	md := audit_model.DecodeMetadata(evs[1].Metadata)
	after := md["after"].(map[string]any)
	assert.Equal(t, "rule rename: host key files were restored", after["error"])
	assert.Contains(t, evs[1].Metadata, oldFPs[0])
}

func TestRotateRestoreFailureNamed(t *testing.T) {
	prepare(t)
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	files, err := ssh.InitDefaultHostKeys(t.TempDir())
	require.NoError(t, err)
	var signers []gossh.Signer
	for _, f := range files {
		s, err := parseFile(f)
		require.NoError(t, err)
		signers = append(signers, s)
	}
	slithub_hostkey.Store(files, signers)
	defer test.MockVariableValue(&rename, func(string, string) error { return os.ErrPermission })()

	_, err = Rotate(t.Context(), admin)
	require.Error(t, err)
	var evs []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", string(ActionSSHHostKeyRotateFail)).Desc("id").Limit(1).Find(&evs))
	require.Len(t, evs, 1)
	after := audit_model.DecodeMetadata(evs[0].Metadata)["after"].(map[string]any)
	assert.Contains(t, after["error"], "not all restored")
}
