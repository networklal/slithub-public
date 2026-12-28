// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"fmt"
	"strconv"
	"strings"
)

// API principal limits of contract S47b section 3.2, kept out of the hot entries.go.
const (
	KeyRatelimitAPIAnonPerHour            = "ratelimit.api_anon_per_hour"
	KeyRatelimitAPIUserPerHour            = "ratelimit.api_user_per_hour"
	KeyRatelimitAPIJobPerHour             = "ratelimit.api_job_per_hour"
	KeyRatelimitAPIInstallationMin        = "ratelimit.api_installation_min"
	KeyRatelimitAPIInstallationStep       = "ratelimit.api_installation_step"
	KeyRatelimitAPIInstallationFree       = "ratelimit.api_installation_free"
	KeyRatelimitAPIInstallationCap        = "ratelimit.api_installation_cap"
	KeyRatelimitAPIInstallationRaisedCap  = "ratelimit.api_installation_raised_cap"
	KeyRatelimitAPIInstallationRaisedApps = "ratelimit.api_installation_raised_apps"
)

// checkAppIDs refuses an item of a comma-separated app ID list that is not a positive integer (S47b D9).
func checkAppIDs(v any) error {
	p := v.(string)
	if p == "" {
		return nil
	}
	for item := range strings.SplitSeq(p, ",") {
		if id, err := strconv.ParseInt(strings.TrimSpace(item), 10, 64); err != nil || id < 1 {
			return fmt.Errorf("rule app_ids: %s is not an app ID", item)
		}
	}
	return nil
}

func init() {
	hourly := func(key, desc string, def int64) *Entry {
		return &Entry{
			Key: key, Unit: "requests per hour", Kind: KindLimit, Type: TypeInt,
			Description: desc,
			Default:     func() any { return def }, Min: 0, Max: 1000000,
			Scopes: []ScopeKind{ScopeInstance}, AdminOnly: true,
		}
	}
	register(
		hourly(KeyRatelimitAPIAnonPerHour, "unauthenticated API clients per address; reference 60; 0 is off", 0),
		hourly(KeyRatelimitAPIUserPerHour, "authenticated API clients per user; reference 5000; 0 is off", 0),
		hourly(KeyRatelimitAPIJobPerHour, "job tokens per repository; reference 1000; 0 is off", 0),
		hourly(KeyRatelimitAPIInstallationMin, "minimum hourly limit of an installation; reference 5000; 0 is off", 0),
		&Entry{
			Key: KeyRatelimitAPIInstallationStep, Unit: "requests per hour", Kind: KindLimit, Type: TypeInt,
			Description: "added per repository and per user above the free count",
			Default:     func() any { return int64(50) }, Min: 0, Max: 100000,
			Scopes: []ScopeKind{ScopeInstance}, AdminOnly: true,
		},
		&Entry{
			Key: KeyRatelimitAPIInstallationFree, Unit: "count", Kind: KindLimit, Type: TypeInt,
			Description: "repositories and users counted before the step applies",
			Default:     func() any { return int64(20) }, Min: 0, Max: 100000,
			Scopes: []ScopeKind{ScopeInstance}, AdminOnly: true,
		},
		&Entry{
			Key: KeyRatelimitAPIInstallationCap, Unit: "requests per hour", Kind: KindLimit, Type: TypeInt,
			Description: "cap of an installation limit",
			Default:     func() any { return int64(12500) }, Min: 1, Max: 1000000,
			Scopes: []ScopeKind{ScopeInstance}, AdminOnly: true,
		},
		&Entry{
			Key: KeyRatelimitAPIInstallationRaisedCap, Unit: "requests per hour", Kind: KindLimit, Type: TypeInt,
			Description: "cap for the apps named in the app ID list",
			Default:     func() any { return int64(15000) }, Min: 1, Max: 1000000,
			Scopes: []ScopeKind{ScopeInstance}, AdminOnly: true,
		},
		&Entry{
			Key: KeyRatelimitAPIInstallationRaisedApps, Unit: "app ID list", Kind: KindValue, Type: TypeString,
			Description: "comma-separated app IDs with the raised cap",
			Default:     func() any { return "" }, Check: checkAppIDs,
			Scopes: []ScopeKind{ScopeInstance}, AdminOnly: true,
		},
	)
}
