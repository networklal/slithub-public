// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ldap // slithub: BR-IAM-02-005

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestEscapedUserQuery(t *testing.T) {
	src := &Source{Filter: "(uid=%s)", UserDN: "uid=%s,ou=users,dc=x"}
	q, ok := src.sanitizedUserQuery("o(neil")
	assert.True(t, ok)
	assert.Equal(t, `(uid=o\28neil)`, q)
	q, ok = src.sanitizedUserQuery("a*")
	assert.True(t, ok)
	assert.Equal(t, `(uid=a\2a)`, q)
	_, ok = src.sanitizedUserQuery("a\x00")
	assert.False(t, ok, "NUL stays refused")

	dn, ok := src.sanitizedUserDN("smith, john")
	assert.True(t, ok)
	assert.Equal(t, `uid=smith\, john,ou=users,dc=x`, dn)
}
