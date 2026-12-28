// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ratelimit

import (
	stdctx "context"
	"strconv"

	actions_model "gitea.dev/models/actions"
	apps_model "gitea.dev/models/slithub/apps"
	"gitea.dev/models/slithub/tokenscope"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/registry"
)

// principal is whom an API request is counted for (contract S47b 4.1): the surfaces in the order they are taken, the
// bucket key, and the selected hourly limit for jobs and installations.
type principal struct {
	surfaces []Surface
	key      string
	limit    int64
}

// principalOf picks the surfaces and the key of an API request (S47b Readings (a), (b), (l)): (1) no doer, the
// anonymous client; (2) the Actions user with a task, the repository of the task; (3) a bot whose access token was
// minted for an installation, that installation; (4) every other doer, the user with its ClientKey. data is the
// request data the authentication filled (the request credential, never a client-supplied value). A job or an
// installation token whose entry is 0, and any lookup failure, is counted as (4): a failure never lifts a limit.
// shortcut: one indexed read per job or bot request; cache it when it shows in a profile.
func principalOf(ctx stdctx.Context, doer *user_model.User, data map[string]any, remoteAddr string) principal {
	if doer == nil {
		return principal{surfaces: []Surface{SurfaceAPIAnon, SurfaceAPIAnonHourly}, key: ClientKey(nil, remoteAddr)}
	}
	user := principal{surfaces: []Surface{SurfaceAPIUser, SurfaceAPIUserHourly}, key: ClientKey(doer, remoteAddr)}
	inst := registry.Scope{Kind: registry.ScopeInstance}
	if taskID, ok := user_model.GetActionsUserTaskID(doer); ok {
		limit := registry.Int(registry.KeyRatelimitAPIJobPerHour, inst)
		if limit <= 0 {
			return user
		}
		task, err := actions_model.GetTaskByID(ctx, taskID)
		if err != nil {
			log.Error("ratelimit: task %d of a job token: %v", taskID, err)
			return user
		}
		return principal{surfaces: []Surface{SurfaceAPIJob}, key: "r:" + strconv.FormatInt(task.RepoID, 10), limit: limit}
	}
	if doer.Type != user_model.UserTypeBot || registry.Int(registry.KeyRatelimitAPIInstallationMin, inst) <= 0 {
		return user
	}
	tokenID := tokenscope.CredentialTokenID(data)
	if tokenID == 0 {
		return user
	}
	installationID, err := apps_model.TokenInstallationID(ctx, tokenID)
	if err != nil {
		log.Error("ratelimit: installation of access token %d: %v", tokenID, err)
		return user
	}
	if installationID == 0 { // a service account or another bot token: a user (claim "service account")
		return user
	}
	limit, err := installationLimit(ctx, installationID)
	if err != nil {
		log.Error("ratelimit: limit of installation %d: %v", installationID, err)
		return user
	}
	if limit <= 0 { // the minimum was set to 0 meanwhile, or the installation is gone
		return user
	}
	return principal{surfaces: []Surface{SurfaceAPIInstallation}, key: "i:" + strconv.FormatInt(installationID, 10), limit: limit}
}

// useP checks (and with take, takes) one token of the principal on s using any limit selected at classification.
func useP(p principal, s Surface, take bool) (Usage, error) {
	if s == SurfaceAPIJob || s == SurfaceAPIInstallation {
		return useAt(s, p.key, take, float64(p.limit)/60, float64(p.limit))
	}
	return use(s, p.key, take)
}

// takeP takes one token of the principal on s (S47b 4.2).
func takeP(p principal, s Surface) (Usage, error) { return useP(p, s, true) }
