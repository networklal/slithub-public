// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPlaceholderImportEntries(t *testing.T) { // slithub: BR-MIG-04-008
	for key, want := range map[string][3]int64{
		"placeholder.bulk_max_rows":          {1000, 1, 100000},
		"import.private_email_report_max":    {20, 1, 1000},
		"import.private_email_check_seconds": {60, 5, 3600},
	} {
		e, ok := Lookup(key)
		require.True(t, ok, key)
		assert.Equal(t, want, [3]int64{e.Default().(int64), e.Min, e.Max}, key)
		assert.True(t, e.AdminOnly, key)
		assert.Equal(t, []ScopeKind{ScopeInstance}, e.Scopes, key)
	}
}
