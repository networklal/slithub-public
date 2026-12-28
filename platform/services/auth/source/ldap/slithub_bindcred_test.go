// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ldap // slithub: BR-IAM-02-011

import (
	"testing"

	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestToDBSealsBindDN(t *testing.T) {
	defer test.MockVariableValue(&setting.SecretKey, "ldap-bindcred-test-key")()
	// secret-scan:fixture test-only value
	src := &Source{Name: "corp", BindDN: "cn=svc-search,dc=corp", BindPassword: "pw-value-1"}
	bs, err := src.ToDB()
	require.NoError(t, err)
	assert.NotContains(t, string(bs), "cn=svc-search")
	assert.NotContains(t, string(bs), "pw-value-1")
	assert.Equal(t, "cn=svc-search,dc=corp", src.BindDN, "the live struct keeps the DN")

	back := &Source{}
	require.NoError(t, back.FromDB(bs))
	assert.Equal(t, "cn=svc-search,dc=corp", back.BindDN)
	assert.Equal(t, "pw-value-1", back.BindPassword)
	assert.Empty(t, back.BindDNEncrypt)

	old := &Source{}
	require.NoError(t, old.FromDB([]byte(`{"BindDN":"cn=old,dc=corp"}`)))
	assert.Equal(t, "cn=old,dc=corp", old.BindDN, "an unsealed row still reads")
}
