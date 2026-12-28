// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repopolicy

import (
	"context"
	"errors"
	"testing"

	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCheckAcceptTransferLapse (BR-REPO-01-020 #3, #4): the window is repos.transfer_confirm_hours from created_unix,
// the actor check comes first.
func TestCheckAcceptTransferLapse(t *testing.T) {
	_, _, other, repo, _ := prepare(t)
	recipient := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	ran := false
	check := func(context.Context, *user_model.User) error { ran = true; return nil }
	transfer := func(ageHours int64) *repo_model.RepoTransfer {
		return &repo_model.RepoTransfer{RecipientID: recipient.ID, Recipient: recipient, Repo: repo,
			CreatedUnix: timeutil.TimeStampNow() - timeutil.TimeStamp(ageHours*3600)}
	}

	require.NoError(t, CheckAcceptTransfer(t.Context(), transfer(23), recipient, check))
	assert.True(t, ran)

	ran = false
	err := CheckAcceptTransfer(t.Context(), transfer(25), recipient, check)
	var lapsed *TransferLapsedError
	require.ErrorAs(t, err, &lapsed)
	require.ErrorIs(t, err, util.ErrNotExist)
	assert.Contains(t, err.Error(), "rule repos.transfer_confirm_hours")
	assert.Contains(t, err.Error(), "has lapsed")
	assert.False(t, ran)

	// a caller who is not the recipient never reads the lapse text
	err = CheckAcceptTransfer(t.Context(), transfer(25), other, check)
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.False(t, errors.As(err, &lapsed))

	// the instance value decides: 2 hours
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyReposTransferConfirmHours, Value: int64(2)}})
	require.ErrorAs(t, CheckAcceptTransfer(t.Context(), transfer(3), recipient, check), &lapsed)
	assert.EqualValues(t, 2, lapsed.Hours)
	require.NoError(t, CheckAcceptTransfer(t.Context(), transfer(1), recipient, check))
}

// TestRetentionDays: the instance default is 30, an organisation value wins.
func TestRetentionDays(t *testing.T) {
	_, _, _, orgRepo, userRepo := prepare(t)
	require.NoError(t, orgRepo.LoadOwner(t.Context()))
	require.NoError(t, userRepo.LoadOwner(t.Context()))
	assert.EqualValues(t, 30, RetentionDays(t.Context(), orgRepo))
	setOrg(3, registry.KeyReposDeletionRetentionDays, int64(7))
	assert.EqualValues(t, 7, RetentionDays(t.Context(), orgRepo))
	assert.EqualValues(t, 30, RetentionDays(t.Context(), userRepo))
}
