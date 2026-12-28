// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package grouptransfer

import (
	"fmt"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	grouptransfer_model "gitea.dev/models/slithub/grouptransfer"
	slithub_share "gitea.dev/models/slithub/share"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	slithub_group "gitea.dev/services/slithub/group"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestTransferBelowPreventingGroupRemovesShares (contract X20a finding 12): the shares of the moved groups and their
// projects go with the move when a new ancestor, not only the new parent, prevents sharing.
func TestTransferBelowPreventingGroupRemovesShares(t *testing.T) {
	owner, org3 := prepare(t)
	ctx := t.Context()
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	top := newTop(t, owner, "x20atop")
	mid, err := slithub_group.CreateSubgroup(ctx, owner, top, slithub_group.CreateOptions{Segment: "mid"})
	require.NoError(t, err)
	child, err := slithub_group.CreateSubgroup(ctx, owner, org3, slithub_group.CreateOptions{Segment: "x20achild"})
	require.NoError(t, err)
	inner, err := slithub_group.CreateSubgroup(ctx, owner, child, slithub_group.CreateOptions{Segment: "inner"})
	require.NoError(t, err)
	require.NoError(t, slithub_share.SetPolicy(ctx, top.ID, true, owner.ID))
	share := func(target int64) int64 {
		s := &slithub_share.Share{Kind: slithub_share.KindGroup, TargetID: target, GroupID: 6, MaxRole: "developer"}
		require.NoError(t, db.Insert(ctx, s))
		return s.ID
	}
	moved, below, kept := share(child.ID), share(inner.ID), share(org3.ID)

	j, err := RequestTransfer(ctx, owner, child, TransferOptions{NewParent: mid})
	require.NoError(t, err)
	require.NoError(t, RunDue(ctx))
	require.Equal(t, grouptransfer_model.StatusDone, job(t, j.ID).Status)

	unittest.AssertNotExistsBean(t, &slithub_share.Share{ID: moved})
	unittest.AssertNotExistsBean(t, &slithub_share.Share{ID: below})
	unittest.AssertExistsAndLoadBean(t, &slithub_share.Share{ID: kept})
	var events []*audit_model.Event
	require.NoError(t, db.GetEngine(ctx).Where("action = ?", string(ActionGroupTransfer)).Find(&events))
	require.Len(t, events, 1)
	after := audit_model.DecodeMetadata(events[0].Metadata)["after"].(map[string]any)
	assert.Equal(t, fmt.Sprint([]int64{moved, below}), fmt.Sprint(after["removed_share_ids"]))
}
