// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pushrule

import (
	"strings"
	"testing"

	"gitea.dev/modules/slithub/credtype"

	"github.com/stretchr/testify/assert"
)

func TestFindSecretCatalogueLabels(t *testing.T) {
	v := strings.Repeat("a1b2c3d4e5", 4)
	assert.Equal(t, "deploy token", findSecret([]byte("key=gdt_"+v+"\n")))
	for _, e := range credtype.Issued() {
		assert.Equal(t, e.Label, findSecret([]byte("x "+e.Prefix+"_"+v)), e.Key)
	}
	assert.Equal(t, "github_token", findSecret([]byte("ghp_"+strings.Repeat("a", 36))))
	assert.Empty(t, findSecret([]byte("slpat_short and "+v)))
}
