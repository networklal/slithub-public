// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package bindcred

import (
	"testing"

	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSealOpen(t *testing.T) {
	defer test.MockVariableValue(&setting.SecretKey, "bindcred-test-key")()
	enc, err := Seal("cn=svc,dc=example")
	require.NoError(t, err)
	assert.NotEmpty(t, enc)
	assert.NotContains(t, enc, "cn=svc")
	assert.Equal(t, "cn=svc,dc=example", Open(enc, "ignored"))

	enc, err = Seal("")
	require.NoError(t, err)
	assert.Empty(t, enc)
	assert.Equal(t, "plain-old", Open("", "plain-old"))
	assert.Empty(t, Open("not-a-ciphertext", "plain-old"))
}
