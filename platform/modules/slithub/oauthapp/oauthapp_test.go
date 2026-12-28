// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package oauthapp // slithub: BR-MIG-01-007

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAddress(t *testing.T) {
	address, problem := Address("a", "b", "")
	assert.Equal(t, []string{"https://github.com", ""}, []string{address, problem})
	address, problem = Address("", "", "not used")
	assert.Equal(t, []string{"", ""}, []string{address, problem})
	for _, bad := range [][3]string{{"a", "", ""}, {"", "s3cret", ""}, {"a", "s3cret", "https://u:s3cret@x.example"}} {
		address, problem = Address(bad[0], bad[1], bad[2])
		assert.Empty(t, address)
		assert.NotEmpty(t, problem)
		assert.NotContains(t, problem, "s3cret")
	}
}
