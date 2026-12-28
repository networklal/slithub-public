// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package sshkey

import (
	"crypto/ed25519"
	"crypto/rand"
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

// VagrantKey is the public Vagrant insecure key of tests/acceptance/11-IAM/11-IAM-05.p4.spec.ts:5.
const VagrantKey = "ssh-rsa AAAAB3NzaC1yc2EAAAABIwAAAQEA6NF8iallvQVp22WDkTkyrtvp9eWW6A8YVr+kz4TjGYe7gHzIw+niNltGEFHzD8+v1I2YJ6oXevct1YeS0o9HZyN1Q9qgCgzUFtdOKLv6IedplqoPkcmF0aYet2PkEDo3MlTBckFXPITAMzF8dJSIFo9D8HfdOV0IAdx4O7PtixWKn5y2hMNG0zQPyUecp4pzC6kivAIhyfHilFR61RGL+GPXQ2MWZWFYbAGjyiYJnAmCP3NOTd0jMZEnDkbUvxhMmBYSdETk1rRgm+R4LOzFUGaHqHDLKLX+FIPKcF96hrucXzcWyLbIbEgE98OHlnVYCzRdK8jlqm8tehUc9c9WhQ== vagrant insecure public key"

func TestCompromisedVagrantKey(t *testing.T) {
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(VagrantKey))
	require.NoError(t, err)
	assert.Equal(t, "SHA256:1M4RzhMyWuFS/86uPY/ce2prh/dVTHW7iD2RhpquOZA", ssh.FingerprintSHA256(pk))
	assert.ErrorIs(t, CheckCompromised(VagrantKey), ErrCompromised)
	assert.True(t, Compromised(VagrantKey))
}

func TestCompromisedListParses(t *testing.T) {
	line := regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43} [a-z0-9-]+$`)
	n := 0
	for _, l := range regexp.MustCompile(`\r?\n`).Split(compromisedList, -1) {
		if l == "" || l[0] == '#' {
			continue
		}
		assert.Regexp(t, line, l)
		n++
	}
	assert.Equal(t, n, len(compromisedSet()))
	assert.Positive(t, n)
}

func TestOtherKeyPasses(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	sk, err := ssh.NewPublicKey(pub)
	require.NoError(t, err)
	content := string(ssh.MarshalAuthorizedKey(sk))
	assert.NoError(t, CheckCompromised(content))
	assert.NoError(t, CheckCompromised("not a key"))
}

func TestCompromisedKeyInCertificateRefused(t *testing.T) {
	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	ca, err := ssh.NewSignerFromKey(caPriv)
	require.NoError(t, err)
	certLine := func(key ssh.PublicKey) string {
		cert := &ssh.Certificate{Key: key, CertType: ssh.UserCert, KeyId: "x11b", ValidPrincipals: []string{"x11b"}, ValidBefore: ssh.CertTimeInfinity}
		require.NoError(t, cert.SignCert(rand.Reader, ca))
		return string(ssh.MarshalAuthorizedKey(cert))
	}
	vagrant, _, _, _, err := ssh.ParseAuthorizedKey([]byte(VagrantKey))
	require.NoError(t, err)
	assert.ErrorIs(t, CheckCompromised(certLine(vagrant)), ErrCompromised)

	freshPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	fresh, err := ssh.NewPublicKey(freshPub)
	require.NoError(t, err)
	assert.NoError(t, CheckCompromised(certLine(fresh)), "a fresh key signed by the same CA")
}
