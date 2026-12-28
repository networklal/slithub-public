// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package mail

import (
	"testing"

	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/modules/translation"
	"gitea.dev/services/mailer"
	sender_service "gitea.dev/services/mailer/sender"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func captureMail(t *testing.T) *[]*sender_service.Message {
	translation.InitLocales(t.Context())
	var sent []*sender_service.Message
	t.Cleanup(test.MockVariableValue(&mailer.SendAsync, func(msgs ...*sender_service.Message) { sent = append(sent, msgs...) }))
	return &sent
}

func TestSendUser(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	sent := captureMail(t)
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	data := func() map[string]any {
		return map[string]any{"DisplayName": u.DisplayName(), "Until": "2030-01-01T00:00:00Z"}
	}

	defer test.MockVariableValue(&setting.MailService, nil)()
	require.NoError(t, SendUser(ctx, u, "mail/slithub/account_locked", "slithub.mail.account_locked", data()))
	assert.Empty(t, *sent, "no mail service: nothing is sent")

	setting.MailService = &setting.Mailer{FromEmail: "noreply@example.com"}
	require.NoError(t, SendUser(ctx, u, "mail/slithub/account_locked", "slithub.mail.account_locked", data()))
	require.Len(t, *sent, 1)
	assert.Equal(t, u.EmailTo(), (*sent)[0].To)
	assert.Equal(t, "Your account was locked after failed sign-in attempts", (*sent)[0].Subject)

	org := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	require.NoError(t, SendUser(ctx, org, "mail/slithub/account_locked", "slithub.mail.account_locked", data()))
	assert.Len(t, *sent, 1, "a non-mailable user gets none")
}

func TestSendAddress(t *testing.T) {
	sent := captureMail(t)
	defer test.MockVariableValue(&setting.MailService, &setting.Mailer{FromEmail: "noreply@example.com"})()
	require.NoError(t, SendAddress(t.Context(), "someone@example.com", "en-US", "mail/slithub/account_restored", "slithub.mail.account_restored",
		map[string]any{"Kind": "restore", "DisplayName": "someone"}))
	require.Len(t, *sent, 1)
	assert.Equal(t, "someone@example.com", (*sent)[0].To)
	assert.Equal(t, "Access to your account was restored", (*sent)[0].Subject)
}
