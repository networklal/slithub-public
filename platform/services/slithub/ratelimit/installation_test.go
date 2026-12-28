// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ratelimit

import (
	"fmt"
	"strconv"
	"testing"
	"time"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	apps_model "gitea.dev/models/slithub/apps"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInstallationLimitScales(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	org := &user_model.User{Name: "limit-org", LowerName: "limit-org", Type: user_model.UserTypeOrganization}
	require.NoError(t, db.Insert(ctx, org))
	inst := &apps_model.Installation{AppID: 1, AccountID: org.ID, Target: apps_model.TargetOrganization}
	require.NoError(t, db.Insert(ctx, inst))

	clearSize := func() {
		installationSizeMu.Lock()
		delete(installationSizes, inst.ID)
		installationSizeMu.Unlock()
	}
	clearSize()
	t.Cleanup(clearSize)
	t.Cleanup(func() { registry.Replace(nil) })
	setLimits := func(minimum, raisedCap int64, raisedApps string) {
		registry.Replace([]registry.Value{
			{ScopeKind: registry.ScopeInstance, Key: registry.KeyRatelimitAPIInstallationMin, Value: minimum},
			{ScopeKind: registry.ScopeInstance, Key: registry.KeyRatelimitAPIInstallationRaisedCap, Value: raisedCap},
			{ScopeKind: registry.ScopeInstance, Key: registry.KeyRatelimitAPIInstallationRaisedApps, Value: raisedApps},
		})
	}
	addRepos := func(first, last int64) {
		t.Helper()
		rows := make([]apps_model.InstallationRepo, 0, last-first+1)
		for id := first; id <= last; id++ {
			rows = append(rows, apps_model.InstallationRepo{InstallationID: inst.ID, RepoID: id})
		}
		require.NoError(t, db.Insert(ctx, &rows))
	}
	addUsers := func(first, last int) {
		t.Helper()
		for i := first; i <= last; i++ {
			name := fmt.Sprintf("limit-member-%d", i)
			user := &user_model.User{Name: name, LowerName: name}
			require.NoError(t, db.Insert(ctx, user))
			require.NoError(t, db.Insert(ctx, &organization.OrgUser{OrgID: org.ID, UID: user.ID}))
		}
	}
	expectCached := func(want int64) {
		t.Helper()
		limit, err := installationLimit(ctx, inst.ID)
		require.NoError(t, err)
		assert.Equal(t, want, limit)
	}
	expectFresh := func(want int64) {
		t.Helper()
		limit, err := InstallationLimit(ctx, inst)
		require.NoError(t, err)
		assert.Equal(t, want, limit)
	}

	setLimits(5000, 15000, "")
	addRepos(1, 10)
	addUsers(1, 20)
	expectCached(5000)

	addRepos(11, 120)
	addUsers(21, 40)
	expectCached(5000)
	expectFresh(11000)
	expectCached(11000)

	addRepos(121, 220)
	expectFresh(12500)
	listed := strconv.FormatInt(inst.AppID, 10)
	setLimits(5000, 15000, listed)
	expectCached(15000)
	setLimits(5000, 10000, listed)
	expectCached(12500)
	setLimits(0, 15000, listed)
	expectFresh(0)
	expectCached(0)
}

func TestInstallationSizeCacheReclaimsExpiredEntries(t *testing.T) {
	start := time.Unix(0, 0)
	installationSizeMu.Lock()
	sizes, nextSweep := installationSizes, nextInstallationSizeSweep
	installationSizes = map[int64]sizeEntry{
		1: {expires: start},
		2: {expires: start.Add(installationSizeTTL / 2)},
	}
	nextInstallationSizeSweep = time.Time{}
	installationSizeMu.Unlock()
	t.Cleanup(func() {
		installationSizeMu.Lock()
		installationSizes, nextInstallationSizeSweep = sizes, nextSweep
		installationSizeMu.Unlock()
	})

	storeInstallationSize(3, sizeEntry{expires: start.Add(installationSizeTTL)}, start)
	assert.NotContains(t, installationSizes, int64(1))
	assert.Contains(t, installationSizes, int64(2))

	midpoint := start.Add(installationSizeTTL / 2)
	storeInstallationSize(4, sizeEntry{expires: midpoint.Add(installationSizeTTL)}, midpoint)
	assert.Contains(t, installationSizes, int64(2), "sweeps are at least one TTL apart")

	next := start.Add(installationSizeTTL)
	storeInstallationSize(5, sizeEntry{expires: next.Add(installationSizeTTL)}, next)
	assert.NotContains(t, installationSizes, int64(2))
	assert.NotContains(t, installationSizes, int64(3))
	assert.Contains(t, installationSizes, int64(4))
	assert.Contains(t, installationSizes, int64(5))
}
