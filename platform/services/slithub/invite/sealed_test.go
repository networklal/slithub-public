// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package invite

import (
	"regexp"
	"testing"
	"time"

	"gitea.dev/models/organization"
	"gitea.dev/modules/test"
	"gitea.dev/services/mailer"
	sender_service "gitea.dev/services/mailer/sender"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestReminderLink: the link of a team reminder opens the invitation, the earlier one does not (only hashes are stored).
func TestReminderLink(t *testing.T) {
	prepare(t)
	mailOn(t)
	var tokens []string
	link := regexp.MustCompile(`org/invite/([A-Za-z0-9]+)`)
	t.Cleanup(test.MockVariableValue(&mailer.SendAsync, func(msgs ...*sender_service.Message) {
		for _, m := range msgs {
			if found := link.FindStringSubmatch(m.Body); found != nil {
				tokens = append(tokens, found[1])
			}
		}
	}))
	res, err := Invite(t.Context(), usr(t, 1), teamTarget(t), "x28-reminder@example.com", "", time.Time{})
	require.NoError(t, err)
	set(t, "UPDATE slithub_invitation SET created_unix = ? WHERE id = ?", time.Now().Unix()-10*24*3600-60, res.ID)
	require.NoError(t, RunDue(t.Context(), usr(t, 1)))
	require.Len(t, tokens, 2)
	assert.NotEqual(t, tokens[0], tokens[1])

	_, err = organization.GetInviteByToken(t.Context(), tokens[0])
	assert.True(t, organization.IsErrTeamInviteNotFound(err), "the earlier link ends")
	got, err := organization.GetInviteByToken(t.Context(), tokens[1])
	require.NoError(t, err)
	assert.NotEqual(t, tokens[1], got.Token, "the row holds the hash")
}
