// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package gitevent

import (
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRecordSnippetHTTP(t *testing.T) {
	prepare(t, false)
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	RecordSnippetHTTP(t.Context(), doer, owner, "abc", "upload-pack", "")
	assert.Empty(t, gitEvents(t), "off by default: no event")

	prepare(t, true)
	RecordSnippetHTTP(t.Context(), doer, owner, "abc", "upload-pack", "access-token:5")
	RecordSnippetHTTP(t.Context(), doer, owner, "abc", "receive-pack", "")
	RecordSnippetHTTP(t.Context(), nil, owner, "abc", "upload-pack", "")
	RecordSnippetHTTP(t.Context(), doer, owner, "abc", "upload-archive", "")
	evs := gitEvents(t)
	require.Len(t, evs, 2)
	assert.Equal(t, audit_model.Action("git_fetch"), evs[0].Action)
	assert.Equal(t, audit_model.Action("git_push"), evs[1].Action)
	for i, actorType := range []string{"token", "user"} {
		assert.Equal(t, audit_model.ScopeUser, evs[i].ScopeType)
		assert.Equal(t, owner.ID, evs[i].ScopeID)
		md := audit_model.DecodeMetadata(evs[i].Metadata)
		assert.Equal(t, "-/snippets/abc", md["repository"])
		assert.Equal(t, "http", md["protocol"])
		assert.Equal(t, actorType, md["actor_type"])
	}
}
