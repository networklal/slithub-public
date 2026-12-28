// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package audit // slithub: BR-GOV-02-008

import (
	"testing"

	audit_model "gitea.dev/models/audit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/slithub/auditmeta"
	"gitea.dev/modules/web/middleware"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestEventJSONOnBehalfOf: contract S40 6 (b), hooks 5 and 6: an event of a delegated request carries on_behalf_of
// and author_class at the top level of its JSON line; an event of another actor in the same request does not.
func TestEventJSONOnBehalfOf(t *testing.T) {
	member := &user_model.User{ID: 4, Name: "user4"}
	ctx := newRequestContext(t, member)
	middleware.GetContextData(ctx)[auditmeta.DataKeyDelegate] = auditmeta.Delegate{ID: 5, Name: "bot", MemberID: 4, MemberName: "user4", OrgID: 3}

	decode := func(e *audit_model.Event) map[string]any {
		raw, err := json.Marshal(e)
		require.NoError(t, err)
		var out map[string]any
		require.NoError(t, json.Unmarshal(raw, &out))
		return out
	}

	got := decode(buildEvent(ctx, RecordParams{Action: audit_model.UserCreate, Actor: actorRef(member), Scope: ScopeFromUser(member)}))
	require.Contains(t, got, "on_behalf_of")
	assert.Equal(t, map[string]any{"type": "user", "id": float64(5), "name": "bot"}, got["on_behalf_of"])
	assert.Equal(t, auditmeta.AuthorClassDelegated, got["author_class"])

	other := &user_model.User{ID: 2, Name: "user2"}
	got = decode(buildEvent(ctx, RecordParams{Action: audit_model.UserCreate, Actor: actorRef(other), Scope: ScopeFromUser(other)}))
	assert.NotContains(t, got, "on_behalf_of")
	assert.NotContains(t, got, "author_class")
}
