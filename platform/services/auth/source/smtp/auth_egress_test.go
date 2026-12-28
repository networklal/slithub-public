// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package smtp

import (
	"testing"
	"time"

	"gitea.dev/modules/log"
	slithub_egress "gitea.dev/modules/slithub/egress"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
)

// TestAuthenticateSwitchOff: with the switch off, SMTP sign-in is refused before any network use.
func TestAuthenticateSwitchOff(t *testing.T) {
	registry.Replace(nil)
	lc, cleanup := test.NewLogChecker(log.DEFAULT)
	defer cleanup()
	lc.Filter("dest=smtp host=smtp.invalid outcome=switch_off").StopMark("dest=smtp host=smtp.invalid outcome=switch_off")
	err := Authenticate(nil, &Source{Host: "smtp.invalid", Port: 25})
	assert.ErrorIs(t, err, slithub_egress.ErrEgressOff)
	filtered, _ := lc.Check(100 * time.Millisecond)
	assert.Equal(t, []bool{true}, filtered)
}
