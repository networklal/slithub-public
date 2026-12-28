// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo_test // slithub: BR-GOV-02-008

import (
	"context"
	"testing"

	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/slithub/auditmeta"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// delegated is a request of member on whose behalf the service account sa acts.
func delegated(t *testing.T, member, sa int64) context.Context {
	ctx := reqctx.NewRequestContextForTest(t)
	auditmeta.SetDelegate(ctx, auditmeta.Delegate{ID: sa, MemberID: member})
	return ctx
}

func TestTransferAnswerDelegated(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	recipient := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	transfer := &repo_model.RepoTransfer{RepoID: 3, DoerID: 2, RecipientID: recipient.ID}
	assert.True(t, transfer.CanUserAcceptOrRejectTransfer(t.Context(), recipient))
	assert.False(t, transfer.CanUserAcceptOrRejectTransfer(delegated(t, 4, 5), recipient))
}
