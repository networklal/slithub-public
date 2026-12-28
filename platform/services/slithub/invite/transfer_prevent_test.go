// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package invite

import (
	"net/http"
	"testing"

	repo_model "gitea.dev/models/repo"
	slithub_share "gitea.dev/models/slithub/share"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/structs"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestTransferIntoPreventingOrgRefused (contract X20a finding 12): a shared project does not move into an organisation
// that prevents sharing, itself or through an ancestor, at the request or at the accept of a pending transfer.
func TestTransferIntoPreventingOrgRefused(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	setVisibility(t, 6, structs.VisibleTypePublic)
	setVisibility(t, 17, structs.VisibleTypePublic)
	q := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 32})
	subgroup17(t) // 17 lies below org 3
	require.NoError(t, slithub_share.SetPolicy(ctx, 3, true, 1))
	require.NoError(t, CheckTransfer(ctx, usr(t, 2), q, usr(t, 17)), "no share")
	shareRow(t, q.ID, 6, 0)
	err := CheckTransfer(ctx, usr(t, 2), q, usr(t, 17))
	require.Equal(t, http.StatusConflict, status(err), "below a preventing organisation")
	assert.Contains(t, err.Error(), "rule prevent_sharing")
	assert.Contains(t, err.Error(), "remove the share first")
	assert.NoError(t, CheckTransfer(ctx, usr(t, 2), q, usr(t, 2)), "a user prevents nothing")

	r1 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	shareRow(t, r1.ID, 6, 0)
	require.NoError(t, repo_model.CreatePendingRepositoryTransfer(ctx, usr(t, 2), usr(t, 3), r1.ID, nil, false))
	assert.Equal(t, http.StatusConflict, status(CheckTransfer(ctx, usr(t, 2), r1, nil)), "at the accept")
}
