// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ratelimit

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	apps_model "gitea.dev/models/slithub/apps"
	"gitea.dev/modules/slithub/registry"
)

const installationSizeTTL = 5 * time.Minute

type sizeEntry struct {
	repos, users, appID int64
	expires             time.Time
}

// shortcut: per-node cache, lost on restart.
var (
	installationSizeMu        sync.Mutex
	installationSizes         = make(map[int64]sizeEntry)
	nextInstallationSizeSweep time.Time
)

func storeInstallationSize(installationID int64, entry sizeEntry, now time.Time) {
	installationSizeMu.Lock()
	defer installationSizeMu.Unlock()

	if !now.Before(nextInstallationSizeSweep) {
		for id, cached := range installationSizes {
			if !now.Before(cached.expires) {
				delete(installationSizes, id)
			}
		}
		nextInstallationSizeSweep = now.Add(installationSizeTTL)
	}
	if now.Before(entry.expires) && entry.expires.After(installationSizes[installationID].expires) {
		installationSizes[installationID] = entry
	}
}

// InstallationLimit reads the current installation size and refreshes the enforcement cache.
func InstallationLimit(ctx context.Context, inst *apps_model.Installation) (int64, error) {
	if registry.Int(registry.KeyRatelimitAPIInstallationMin, registry.Scope{Kind: registry.ScopeInstance}) == 0 {
		return 0, nil
	}
	expires := time.Now().Add(installationSizeTTL)
	repos, users, err := apps_model.InstallationSize(ctx, inst)
	if err != nil {
		return 0, err
	}
	storeInstallationSize(inst.ID, sizeEntry{repos: repos, users: users, appID: inst.AppID, expires: expires}, time.Now())
	return scaled(repos, users, inst.AppID), nil
}

func installationLimit(ctx context.Context, installationID int64) (int64, error) {
	if registry.Int(registry.KeyRatelimitAPIInstallationMin, registry.Scope{Kind: registry.ScopeInstance}) == 0 {
		return 0, nil
	}
	installationSizeMu.Lock()
	entry := installationSizes[installationID]
	installationSizeMu.Unlock()
	if time.Now().Before(entry.expires) {
		return scaled(entry.repos, entry.users, entry.appID), nil
	}
	inst, err := apps_model.GetInstallation(ctx, installationID)
	if err != nil {
		return 0, err
	}
	if inst == nil {
		return 0, fmt.Errorf("app installation %d not found", installationID)
	}
	return InstallationLimit(ctx, inst)
}

func scaled(repos, users, appID int64) int64 {
	scope := registry.Scope{Kind: registry.ScopeInstance}
	minimum := registry.Int(registry.KeyRatelimitAPIInstallationMin, scope)
	if minimum == 0 {
		return 0
	}
	step := registry.Int(registry.KeyRatelimitAPIInstallationStep, scope)
	free := registry.Int(registry.KeyRatelimitAPIInstallationFree, scope)
	capacity := registry.Int(registry.KeyRatelimitAPIInstallationCap, scope)
	for item := range strings.SplitSeq(registry.String(registry.KeyRatelimitAPIInstallationRaisedApps, scope), ",") {
		id, err := strconv.ParseInt(strings.TrimSpace(item), 10, 64)
		if err == nil && id == appID {
			capacity = max(capacity, registry.Int(registry.KeyRatelimitAPIInstallationRaisedCap, scope))
			break
		}
	}
	return min(minimum+step*(max(0, repos-free)+max(0, users-free)), capacity)
}
