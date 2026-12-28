// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"testing"

	slithub_grouptransfer "gitea.dev/models/slithub/grouptransfer"

	"github.com/stretchr/testify/assert"
)

func TestTransferState(t *testing.T) {
	assert.Nil(t, transferState(nil))
	for _, status := range slithub_grouptransfer.Statuses {
		st := transferState(&slithub_grouptransfer.Job{ID: 7, Status: status, NewPath: "p/g", Rule: "taken", Message: "internal text"})
		if !assert.NotNil(t, st, status) {
			continue
		}
		assert.Equal(t, status, st.Status)
		assert.Equal(t, "p/g", st.NewPath)
		assert.Equal(t, status == slithub_grouptransfer.StatusDone, st.Link, "only done links to the new address: "+status)
		if status == slithub_grouptransfer.StatusFailed {
			assert.Equal(t, int64(7), st.JobID)
		} else {
			assert.Zero(t, st.JobID, status)
		}
		assert.NotContains(t, []any{st.Status, st.NewPath}, "taken")
		assert.NotContains(t, []any{st.Status, st.NewPath}, "internal text")
	}
}
