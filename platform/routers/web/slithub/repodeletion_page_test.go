// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"fmt"
	"net/url"
	"testing"

	"gitea.dev/models/unittest"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRestoreRefusalFlash (M5): the flash of a refused restore is the fixed text of the recognized outcome, never the
// text of the error (also not a wrapped lookup diagnostic), and the generic text for any other error. It runs through
// the handler, so flashing the raw error there fails it.
func TestRestoreRefusalFlash(t *testing.T) {
	unittest.PrepareTestEnv(t)
	ctx, _ := contexttest.MockContext(t, "POST /user2/repo1/settings/restore")
	ctx.Flash = &middleware.Flash{DataStore: ctx, Values: url.Values{}}
	contexttest.LoadUser(t, ctx, 2)
	contexttest.LoadRepo(t, ctx, 1)
	ctx.Data["SlithubPendingDeletion"] = true // repository 1 has no row: the service answers rule not_pending with the ID

	RepoRestorePost(ctx)

	assert.Equal(t, "slithub.repo_deletion.restore_not_pending", ctx.Flash.ErrorMsg)
	assert.NotContains(t, ctx.Flash.ErrorMsg, "rule not_pending")

	for err, want := range map[error]string{
		fmt.Errorf("owner of repository 7: %w", util.NewNotExistErrorf("user does not exist [id: 99]")): "slithub.repo_deletion.restore_not_pending",
		util.NewAlreadyExistErrorf("repository: rule retention_passed: org3/repo3 ended at 2026"):       "slithub.repo_deletion.restore_expired",
		util.NewPermissionDeniedErrorf("repository: rule owner: no"):                                    "slithub.repo_deletion.restore_not_owner",
	} {
		assert.Equal(t, want, restoreRefusal(ctx, err))
	}
	msg := restoreRefusal(ctx, errors.New(`pq: duplicate key value violates constraint "UQE_repository_s" at /data/gitea/repositories/user2/repo1.git`))
	assert.Equal(t, "error.occurred", msg)
	require.NotNil(t, ctx.Flash)
}
