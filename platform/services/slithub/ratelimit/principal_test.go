// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ratelimit

import (
	"strconv"
	"testing"

	"gitea.dev/models/db"
	apps_model "gitea.dev/models/slithub/apps"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/web/middleware"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testAddr = "10.0.0.1:1"

// credential is the request data the authentication fills for an access token (services/auth/credential.go).
func credential(tokenID int64) map[string]any {
	return map[string]any{middleware.ContextDataKeyAuthCredential: "access-token:" + strconv.FormatInt(tokenID, 10)}
}

// install adds a user installation of appID with one repository and the app-token row of tokenID. The app tables have
// no fixtures, so rows stay between tests: each caller passes its own app and token IDs.
func install(t *testing.T, appID, tokenID int64) *apps_model.Installation {
	t.Helper()
	inst := &apps_model.Installation{AppID: appID, AccountID: 2, Target: apps_model.TargetUser}
	require.NoError(t, db.Insert(t.Context(), inst))
	require.NoError(t, db.Insert(t.Context(), &apps_model.InstallationRepo{InstallationID: inst.ID, RepoID: 1}))
	require.NoError(t, db.Insert(t.Context(), &apps_model.Token{TokenID: tokenID, InstallationID: inst.ID}))
	return inst
}

var userSurfaces = []Surface{SurfaceAPIUser, SurfaceAPIUserHourly}

func TestJobTokenKeyPerRepository(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	fixed(t, map[string]any{registry.KeyRatelimitAPIJobPerHour: int64(1)})
	a := principalOf(t.Context(), user_model.NewActionsUserWithTaskID(47), nil, testAddr) // task fixture of repository 4
	b := principalOf(t.Context(), user_model.NewActionsUserWithTaskID(53), nil, testAddr) // task fixture of repository 2
	assert.Equal(t, []Surface{SurfaceAPIJob}, a.surfaces)
	assert.Equal(t, "r:4", a.key)
	assert.Equal(t, "r:2", b.key)
	_, err := takeP(a, SurfaceAPIJob)
	require.NoError(t, err)

	registry.Replace(nil) // Disable the job limit after classification and before enforcement.
	_, err = takeP(a, SurfaceAPIJob)
	var re *RefusedError
	require.ErrorAs(t, err, &re, "the jobs of repository 4 share one bucket")
	assert.Equal(t, SurfaceAPIJob, re.Surface)
	usage, err := takeP(b, SurfaceAPIJob)
	require.NoError(t, err, "repository 2 has its own bucket")
	assert.EqualValues(t, 1, usage.Limit, "the selected job limit still applies")
	assert.Zero(t, usage.Remaining, "the in-flight request spends its job token")
	assert.Empty(t, buckets[SurfaceAPIUser], "a job token takes nothing of the Actions user")
	assert.Empty(t, buckets[SurfaceAPIUserHourly], "a job token takes nothing of the Actions user")

	next := principalOf(t.Context(), user_model.NewActionsUserWithTaskID(47), nil, testAddr)
	assert.Equal(t, userSurfaces, next.surfaces, "a new request observes the disabled job limit")
}

func TestInstallationKeyPerInstallation(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	fixed(t, map[string]any{registry.KeyRatelimitAPIInstallationMin: int64(5000)})
	one, two := install(t, 47101, 4710101), install(t, 47102, 4710201)
	bot := &user_model.User{ID: 4710001, Type: user_model.UserTypeBot}
	p := principalOf(t.Context(), bot, credential(4710101), testAddr)
	assert.Equal(t, []Surface{SurfaceAPIInstallation}, p.surfaces)
	assert.Equal(t, "i:"+strconv.FormatInt(one.ID, 10), p.key)
	assert.NotEqual(t, ClientKey(bot, testAddr), p.key, "never the key of the bot")
	assert.Positive(t, p.limit)
	q := principalOf(t.Context(), bot, credential(4710201), testAddr)
	assert.Equal(t, "i:"+strconv.FormatInt(two.ID, 10), q.key, "one bot, two installations, two buckets")

	u, err := takeP(p, SurfaceAPIInstallation)
	require.NoError(t, err)
	assert.Equal(t, p.limit, u.Limit, "the bucket holds the limit of the installation")
	assert.Equal(t, "ratelimit.api_installation", u.Rule)
}

func TestServiceAccountCountsAsUser(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	fixed(t, map[string]any{registry.KeyRatelimitAPIInstallationMin: int64(5000)})
	account := &user_model.User{ID: 4720001, Type: user_model.UserTypeBot}
	p := principalOf(t.Context(), account, credential(4720101), testAddr) // an access token without an app-token row
	assert.Equal(t, userSurfaces, p.surfaces)
	assert.Equal(t, "u:4720001", p.key)
	p = principalOf(t.Context(), account, nil, testAddr) // no access token at all
	assert.Equal(t, userSurfaces, p.surfaces)
	assert.Equal(t, "u:4720001", p.key)
}

func TestNewSurfacesOffKeepUserSurface(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	fixed(t, nil) // every new entry at its default 0
	job := user_model.NewActionsUserWithTaskID(47)
	p := principalOf(t.Context(), job, nil, testAddr)
	assert.Equal(t, userSurfaces, p.surfaces)
	assert.Equal(t, ClientKey(job, testAddr), p.key)
	assert.Equal(t, "u:-2", p.key)

	install(t, 47301, 4730101)
	bot := &user_model.User{ID: 4730001, Type: user_model.UserTypeBot}
	p = principalOf(t.Context(), bot, credential(4730101), testAddr)
	assert.Equal(t, userSurfaces, p.surfaces)
	assert.Equal(t, ClientKey(bot, testAddr), p.key)

	p = principalOf(t.Context(), nil, nil, testAddr)
	assert.Equal(t, []Surface{SurfaceAPIAnon, SurfaceAPIAnonHourly}, p.surfaces)
	assert.Equal(t, ClientKey(nil, testAddr), p.key)
	p = principalOf(t.Context(), &user_model.User{ID: 4730002}, nil, testAddr)
	assert.Equal(t, userSurfaces, p.surfaces)
	assert.Equal(t, "u:4730002", p.key)
	for _, s := range []Surface{SurfaceAPIAnonHourly, SurfaceAPIUserHourly, SurfaceAPIJob} {
		u, err := take(s, "u:4730002")
		require.NoError(t, err)
		assert.Empty(t, u.Rule, "%s is off at 0", s)
	}
}

func TestPrincipalLookupErrorKeepsUserLimit(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	fixed(t, map[string]any{registry.KeyRatelimitAPIJobPerHour: int64(10), registry.KeyRatelimitAPIInstallationMin: int64(5000)})
	job := user_model.NewActionsUserWithTaskID(999999) // no such task
	p := principalOf(t.Context(), job, nil, testAddr)
	assert.Equal(t, userSurfaces, p.surfaces)
	assert.Equal(t, "u:-2", p.key)

	// an app-token row whose installation is gone
	require.NoError(t, db.Insert(t.Context(), &apps_model.Token{TokenID: 4740101, InstallationID: 999999}))
	bot := &user_model.User{ID: 4740001, Type: user_model.UserTypeBot}
	p = principalOf(t.Context(), bot, credential(4740101), testAddr)
	assert.Equal(t, userSurfaces, p.surfaces)
	assert.Equal(t, "u:4740001", p.key)
}
