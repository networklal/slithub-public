// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auditview

import (
	"testing"

	_ "gitea.dev/services/slithub/snippet" // defines snippet_visibility_update

	_ "gitea.dev/services/slithub/audit" // defines the types of X27
	"github.com/stretchr/testify/assert"
)

// The user view offers the snippet visibility event (contract W18-COLLAB03b amendment 14).
func TestCatalogueSnippetVisibility(t *testing.T) {
	assert.True(t, inView(ViewUser, "snippet_visibility_update", false))
}

// X27: the maintainer and the owner can see and filter the four new types.
func TestCatalogueChangeValueTypes(t *testing.T) {
	assert.True(t, inView(ViewProject, "repo_unit_update", false))
	assert.True(t, inView(ViewProject, "branch_rule_order_set", false))
	for _, a := range []string{"actions_permission_update", "user_rights_update"} {
		assert.True(t, inView(ViewUser, a, false), a)
		assert.True(t, inView(ViewGroup, a, false), a)
		assert.False(t, inView(ViewProject, a, false), a)
	}
}
