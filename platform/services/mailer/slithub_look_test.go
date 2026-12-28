// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package mailer // slithub: NFR-030

import (
	"testing"

	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/modules/translation"
	sender_service "gitea.dev/services/mailer/sender"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// the link colours of a sent mail are those of the slithub look
func TestMailLinkColours(t *testing.T) {
	defer test.MockVariableValue(&setting.Langs, []string{"en-US"})()
	defer test.MockVariableValue(&setting.Names, []string{"English"})()
	translation.InitLocales(t.Context())
	doer, repo, _, _ := prepareMailerTest(t)
	var bodies []string
	defer test.MockVariableValue(&SendAsync, func(msgs ...*sender_service.Message) {
		for _, msg := range msgs {
			bodies = append(bodies, msg.Body)
		}
	})()

	SendCollaboratorMail(doer, doer, repo)

	require.Len(t, bodies, 1)
	assert.Contains(t, bodies[0], "#0b5d6b")
	assert.Contains(t, bodies[0], "#7cc7d4")
	assert.NotContains(t, bodies[0], "#0969da")
	assert.NotContains(t, bodies[0], "#58a6ff")
}
