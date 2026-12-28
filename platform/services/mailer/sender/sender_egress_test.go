// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package sender

import (
	"testing"
	"time"

	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	slithub_egress "gitea.dev/modules/slithub/egress"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
)

// TestSendSwitchOff: with the switch off, no mail is handed to the sender.
func TestSendSwitchOff(t *testing.T) {
	defer test.MockVariableValue(&setting.MailService, &setting.Mailer{SMTPAddr: "smtp.invalid", FromEmail: "gitea@example.com"})()
	registry.Replace(nil)
	lc, cleanup := test.NewLogChecker(log.DEFAULT)
	defer cleanup()
	lc.Filter("dest=mailer host=smtp.invalid outcome=switch_off").StopMark("dest=mailer host=smtp.invalid outcome=switch_off")
	err := Send(&DummySender{}, NewMessage("u@example.com", "subject", "body"))
	assert.ErrorIs(t, err, slithub_egress.ErrEgressOff)
	filtered, _ := lc.Check(100 * time.Millisecond)
	assert.Equal(t, []bool{true}, filtered)
}
