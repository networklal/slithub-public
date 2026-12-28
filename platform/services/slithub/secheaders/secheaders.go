// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package secheaders reads and saves the instance security header settings (BR-ADMIN-08-003, contract S6).
package secheaders

import (
	"context"

	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
	slithub_setting "gitea.dev/services/slithub/setting"
)

var instance = registry.Scope{Kind: registry.ScopeInstance}

// Settings are the security header section of /-/admin/config/settings.
type Settings struct {
	ReferrerPolicy        string
	HstsMaxAgeSeconds     int64
	HstsIncludeSubdomains bool
	TLSRedirect           bool
}

// CurrentSettings returns the effective values.
func CurrentSettings() Settings {
	return Settings{
		ReferrerPolicy:        registry.String(registry.KeySecurityReferrerPolicy, instance),
		HstsMaxAgeSeconds:     registry.Int(registry.KeyHstsMaxAgeSeconds, instance),
		HstsIncludeSubdomains: registry.Bool(registry.KeyHstsIncludeSubdomains, instance),
		TLSRedirect:           registry.Bool(registry.KeySecurityTLSRedirect, instance),
	}
}

// SaveSettings stores the changed values through F3 (validated and audited as setting_set in SetMany).
func SaveSettings(ctx context.Context, doer *user_model.User, in Settings) error {
	if doer == nil || !doer.IsAdmin {
		return util.ErrPermissionDenied
	}
	cur := CurrentSettings()
	values := map[string]any{}
	if in.ReferrerPolicy != cur.ReferrerPolicy {
		values[registry.KeySecurityReferrerPolicy] = in.ReferrerPolicy
	}
	if in.HstsMaxAgeSeconds != cur.HstsMaxAgeSeconds {
		values[registry.KeyHstsMaxAgeSeconds] = in.HstsMaxAgeSeconds
	}
	if in.HstsIncludeSubdomains != cur.HstsIncludeSubdomains {
		values[registry.KeyHstsIncludeSubdomains] = in.HstsIncludeSubdomains
	}
	if in.TLSRedirect != cur.TLSRedirect {
		values[registry.KeySecurityTLSRedirect] = in.TLSRedirect
	}
	return slithub_setting.SetManyAs(ctx, doer, slithub_setting.ScopeInstance(), values, nil) // X4-17
}
