// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package erasure

import (
	"strings"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/modules/json"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// X15-20 (NFR-020): the S40 keys and the delegated attribution are pseudonymised; another user's name stays.
func TestScrubS40Keys(t *testing.T) {
	const S, P = int64(40), "ghost-x16d"
	N := &nameSet{}
	N.add("subj", kindLogin)
	change, err := newChange(S, P, N)
	require.NoError(t, err)
	cases := []struct{ action, md, keep string }{
		{"org_member_remove_twofactor", `{"member":"subj"}`, ""},
		{"git_fetch", `{"repository":"subj/repo","actor_type":"user"}`, ""},
		{"git_push", `{"repository":"subj/repo","actor_type":"token"}`, ""},
		{"repo_push", `{"on_behalf_of":{"type":"user","id":40,"name":"subj"},"attribution":"subj on behalf of @other"}`, "@other"},
		{"issue:create", `{"on_behalf_of":{"type":"user","id":7,"name":"sa7"},"attribution":"sa7 on behalf of @subj"}`, "sa7"},
		{"issue:create", `{"attribution":"free text naming subj"}`, ""},
	}
	for _, c := range cases {
		e := &audit_model.Event{Action: audit_model.Action(c.action), ActorID: 2, ActorName: "user2", Metadata: c.md}
		assert.True(t, change(e), c.action)
		assert.NotContains(t, strings.ToLower(e.Metadata), `"subj`, c.action)
		assert.NotContains(t, e.Metadata, "@subj", c.action)
		assert.NotContains(t, e.Metadata, "subj/", c.action)
		assert.NotContains(t, e.Metadata, "naming subj", c.action)
		assert.Contains(t, e.Metadata, P, c.action)
		if c.keep != "" {
			assert.Contains(t, e.Metadata, c.keep, c.action)
		}
	}
	// an attribution naming two other users is kept
	e := &audit_model.Event{Action: "repo_push", ActorID: 2, ActorName: "user2", Metadata: `{"attribution":"sa7 on behalf of @user2"}`}
	assert.False(t, change(e))
	assert.Contains(t, e.Metadata, "sa7 on behalf of @user2")
}

// X17-09: on_behalf_of naming the subject by ID or by login becomes the pseudonym and the pair rewrites the message.
func TestScrubOnBehalfOfSubject(t *testing.T) {
	const S, P = int64(40), "ghost-x17"
	N := &nameSet{}
	N.add("subj", kindLogin)
	change, err := newChange(S, P, N)
	require.NoError(t, err)
	for _, md := range []string{
		`{"on_behalf_of":{"type":"user","id":40,"name":"subj-renamed"}}`, // by ID
		`{"on_behalf_of":{"type":"user","id":0,"name":"subj"}}`,          // by login
	} {
		var obo struct {
			OnBehalfOf struct {
				Name string `json:"name"`
			} `json:"on_behalf_of"`
		}
		require.NoError(t, json.Unmarshal([]byte(md), &obo))
		e := &audit_model.Event{Action: "repo_push", ActorID: 2, ActorName: "sa7", Metadata: md, Message: "push by sa7 for " + obo.OnBehalfOf.Name}
		require.True(t, change(e), md)
		require.NoError(t, json.Unmarshal([]byte(e.Metadata), &obo))
		assert.Equal(t, P, obo.OnBehalfOf.Name, md)
		assert.Equal(t, "push by sa7 for "+P, e.Message, "the pair is recorded and applied: "+md)
	}
}

// X17-09: on_behalf_of naming another user is unchanged and records no pair.
func TestScrubOnBehalfOfOther(t *testing.T) {
	const S, P = int64(40), "ghost-x17"
	N := &nameSet{}
	N.add("subj", kindLogin)
	change, err := newChange(S, P, N)
	require.NoError(t, err)
	md := `{"on_behalf_of":{"type":"user","id":7,"name":"other"}}`
	e := &audit_model.Event{Action: "repo_push", ActorID: 2, ActorName: "sa7", Metadata: md, Message: "push by sa7 for other"}
	assert.False(t, change(e))
	assert.Equal(t, md, e.Metadata)
	assert.Equal(t, "push by sa7 for other", e.Message)
}

// X27: the before and after of the collaborator events hold no login of an erased person.
func TestScrubCollaboratorBeforeAfter(t *testing.T) {
	const S, P = int64(40), "ghost-x27"
	N := &nameSet{}
	N.add("subj", kindLogin)
	change, err := newChange(S, P, N)
	require.NoError(t, err)
	for _, c := range []struct{ action, key string }{{"repository:collaborator:access", "collaborator"}, {"organization:member:remove", "member"}} {
		e := &audit_model.Event{Action: audit_model.Action(c.action), ActorID: 2, ActorName: "user2", Metadata: `{"` + c.key + `":"subj","before":{"` + c.key + `":"subj","user_id":40},"after":{"` + c.key + `":"subj"}}`}
		require.True(t, change(e), c.action)
		assert.NotContains(t, e.Metadata, `"subj"`, c.action)
	}
}
