// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ldap

import (
	"testing"
	"time"

	"gitea.dev/modules/log"
	slithub_egress "gitea.dev/modules/slithub/egress"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
)

// TestDialSwitchOff: with the switch off, dial is refused before any network use.
func TestDialSwitchOff(t *testing.T) {
	registry.Replace(nil)
	lc, cleanup := test.NewLogChecker(log.DEFAULT)
	defer cleanup()
	lc.Filter("dest=ldap host=ldap.invalid outcome=switch_off").StopMark("dest=ldap host=ldap.invalid outcome=switch_off")
	conn, err := dial(&Source{Host: "ldap.invalid", Port: 389})
	assert.Nil(t, conn)
	assert.ErrorIs(t, err, slithub_egress.ErrEgressOff)
	filtered, _ := lc.Check(100 * time.Millisecond)
	assert.Equal(t, []bool{true}, filtered)
}
