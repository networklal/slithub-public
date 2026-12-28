// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package sshkey

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	asymkey_model "gitea.dev/models/asymkey"
	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	deploykey_model "gitea.dev/models/deploykey"
	"gitea.dev/models/perm"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	"gitea.dev/models/slithub/keyusage"
	slithub_setting_model "gitea.dev/models/slithub/setting"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	slithub_sshkey_list "gitea.dev/modules/slithub/sshkey"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"
	asymkey_service "gitea.dev/services/asymkey"

	"github.com/42wim/sshsig"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

// vagrantKey is the public Vagrant insecure key of tests/acceptance/11-IAM/11-IAM-05.p4.spec.ts:5.
const vagrantKey = "ssh-rsa AAAAB3NzaC1yc2EAAAABIwAAAQEA6NF8iallvQVp22WDkTkyrtvp9eWW6A8YVr+kz4TjGYe7gHzIw+niNltGEFHzD8+v1I2YJ6oXevct1YeS0o9HZyN1Q9qgCgzUFtdOKLv6IedplqoPkcmF0aYet2PkEDo3MlTBckFXPITAMzF8dJSIFo9D8HfdOV0IAdx4O7PtixWKn5y2hMNG0zQPyUecp4pzC6kivAIhyfHilFR61RGL+GPXQ2MWZWFYbAGjyiYJnAmCP3NOTd0jMZEnDkbUvxhMmBYSdETk1rRgm+R4LOzFUGaHqHDLKLX+FIPKcF96hrucXzcWyLbIbEgE98OHlnVYCzRdK8jlqm8tehUc9c9WhQ== vagrant insecure public key"

func newKey(t *testing.T) (string, ed25519.PrivateKey) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	k, err := ssh.NewPublicKey(pub)
	require.NoError(t, err)
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))), priv
}

func prepare(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor),
		new(slithub_setting_model.Setting), new(keyusage.KeyUsage)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	require.NoError(t, slithub_setting_model.Load(t.Context()))
	t.Cleanup(func() { registry.Replace(nil) })
}

func in30() *time.Time {
	v := time.Now().Add(30 * 24 * time.Hour)
	return &v
}

func events(t *testing.T, action audit_model.Action) int {
	n, err := db.GetEngine(t.Context()).Where("action = ?", string(action)).Count(new(audit_model.Event))
	require.NoError(t, err)
	return int(n)
}

type fakePrivate struct {
	context.Context
	status int
	msg    string
}

func (f *fakePrivate) PrivateUserErrorf(status int, format string, args ...any) {
	f.status, f.msg = status, fmt.Sprintf(format, args...)
}

func (f *fakePrivate) PrivateInternalErrorf(format string, args ...any) {
	f.status, f.msg = http.StatusInternalServerError, fmt.Sprintf(format, args...)
}

var nameSeq int

func addKey(t *testing.T, usage string) *asymkey_model.PublicKey {
	content, _ := newKey(t)
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	nameSeq++
	k, err := AddUserKey(t.Context(), u, 2, fmt.Sprintf("k-%s-%d", usage, nameSeq), content, in30(), usage)
	require.NoError(t, err)
	return k
}

func TestAddUserKeyUsage(t *testing.T) {
	prepare(t)
	k := addKey(t, keyusage.UsageSigning)
	u, err := keyusage.Get(t.Context(), k.ID)
	require.NoError(t, err)
	assert.Equal(t, keyusage.UsageSigning, u)
	assert.Equal(t, 1, events(t, ActionKeyUsageSet))

	k = addKey(t, keyusage.UsageBoth)
	assert.False(t, hasUsage(t, k.ID))
	assert.Equal(t, 1, events(t, ActionKeyUsageSet))

	content, _ := newKey(t)
	_, err = AddUserKey(t.Context(), unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}), 2, "bogus", content, in30(), "bogus")
	assert.ErrorIs(t, err, util.ErrUnprocessableContent)
	unittest.AssertNotExistsBean(t, &asymkey_model.PublicKey{Name: "bogus"})
}

func TestRefuseAuthSigningOnly(t *testing.T) {
	prepare(t)
	f := &fakePrivate{Context: t.Context()}
	assert.True(t, RefuseAuth(f, addKey(t, keyusage.UsageSigning)))
	assert.Equal(t, http.StatusForbidden, f.status)
	assert.Contains(t, f.msg, "limited to signing")
	for _, usage := range []string{keyusage.UsageBoth, keyusage.UsageAuthentication} {
		f = &fakePrivate{Context: t.Context()}
		assert.False(t, RefuseAuth(f, addKey(t, usage)), usage)
		assert.Zero(t, f.status)
	}
}

func TestRefuseAuthBelowMinimum(t *testing.T) {
	prepare(t)
	k := addKey(t, keyusage.UsageBoth)
	defer test.MockVariableValue(&setting.SSH.MinimumKeySizeCheck, true)()
	defer test.MockVariableValue(&setting.SSH.MinimumKeySizes, map[string]int{"ed25519": 512})()
	f := &fakePrivate{Context: t.Context()}
	assert.True(t, RefuseAuth(f, k))
	assert.Equal(t, http.StatusForbidden, f.status)
	assert.Contains(t, f.msg, "below the minimum length for ed25519 keys (512 bits)")
	assert.True(t, Flags(t.Context(), []*asymkey_model.PublicKey{k})[k.ID].BelowMinimum)

	setting.SSH.MinimumKeySizeCheck = false
	assert.False(t, RefuseAuth(&fakePrivate{Context: t.Context()}, k))
}

func TestRefuseAuthCompromised(t *testing.T) {
	prepare(t)
	k := &asymkey_model.PublicKey{ID: 99, Type: asymkey_model.KeyTypeDeploy, Content: vagrantKey}
	f := &fakePrivate{Context: t.Context()}
	assert.True(t, RefuseAuth(f, k))
	assert.Equal(t, http.StatusForbidden, f.status)
	assert.Contains(t, f.msg, "known to be compromised")
	assert.True(t, Flags(t.Context(), []*asymkey_model.PublicKey{k})[k.ID].Compromised)
}

func TestCompromisedCheckIgnoresSizeSwitch(t *testing.T) {
	defer test.MockVariableValue(&setting.SSH.MinimumKeySizeCheck, false)()
	_, err := asymkey_model.CheckPublicKeyString(vagrantKey)
	assert.ErrorIs(t, err, slithub_sshkey_list.ErrCompromised)
	setting.SSH.MinimumKeySizeCheck = true
	_, err = asymkey_model.CheckPublicKeyString(vagrantKey)
	assert.ErrorIs(t, err, slithub_sshkey_list.ErrCompromised)
}

func TestSourceSyncSkipsCompromisedKey(t *testing.T) {
	prepare(t)
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	asymkey_model.AddPublicKeysBySource(t.Context(), u, &auth.Source{ID: 1, Name: "ldap"}, []string{vagrantKey}, true)
	n, err := db.GetEngine(t.Context()).Where("owner_id = ? AND login_source_id = ?", 2, 1).Count(new(asymkey_model.PublicKey))
	require.NoError(t, err)
	assert.Zero(t, n)
}

func TestDeployKeyOneRepository(t *testing.T) {
	prepare(t)
	content, _ := newKey(t)
	first, err := deploykey_model.AddDeployKeySSH(t.Context(), 1, "dk", content, perm.AccessModeRead)
	require.NoError(t, err)
	_, err = deploykey_model.AddDeployKeySSH(t.Context(), 2, "dk", content, perm.AccessModeRead)
	assert.ErrorIs(t, err, keyusage.ErrDeployKeyInUse)
	unittest.AssertExistsAndLoadBean(t, &deploykey_model.DeployKey{ID: first.ID})
	unittest.AssertNotExistsBean(t, &deploykey_model.DeployKey{RepoID: 2, KeyID: first.KeyID})
	_, err = deploykey_model.AddDeployKeySSH(t.Context(), 1, "dk2", content, perm.AccessModeRead)
	assert.True(t, deploykey_model.IsErrDeployKeyAlreadyExist(err), "%v", err)
}

func TestKeyUsageCommitSignature(t *testing.T) {
	prepare(t)
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	payload := "tree 0000\nauthor u <u@example.com> 0 +0000\n\nsigned\n"
	for usage, want := range map[string]bool{keyusage.UsageSigning: true, keyusage.UsageBoth: true, keyusage.UsageAuthentication: false} {
		content, priv := newKey(t)
		k, err := AddUserKey(t.Context(), u, 2, "sig-"+usage, content, in30(), usage)
		require.NoError(t, err)
		_, err = db.GetEngine(t.Context()).ID(k.ID).Cols("verified").Update(&asymkey_model.PublicKey{Verified: true})
		require.NoError(t, err)
		block, err := ssh.MarshalPrivateKey(priv, "")
		require.NoError(t, err)
		sig, err := sshsig.Sign(pem.EncodeToMemory(block), strings.NewReader(payload), "git")
		require.NoError(t, err)
		c := &git.Commit{
			Author:    &git.Signature{Name: u.Name, Email: u.Email},
			Committer: &git.Signature{Name: u.Name, Email: u.Email},
			Signature: &git.CommitSignature{Signature: string(sig), Payload: payload},
		}
		v := asymkey_service.ParseCommitWithSignatureCommitter(t.Context(), c, u)
		assert.Equal(t, want, v.Verified, usage)
	}
}

func hasUsage(t *testing.T, keyID int64) bool {
	has, err := db.GetEngine(t.Context()).Where("key_id = ?", keyID).Exist(new(keyusage.KeyUsage))
	require.NoError(t, err)
	return has
}
