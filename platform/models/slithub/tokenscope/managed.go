// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package tokenscope

import (
	"context"
	"slices"

	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_scim_model "gitea.dev/models/slithub/scim"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/registry"
)

// managingLevels lists the levels that manage u, in order (S19 D12, D3; S24 D19, A-131 D-86): the SAML source's
// organisation (0 the instance) and the instance for a SCIM-provisioned user. None for nil, an unsaved user or a bot.
func managingLevels(ctx context.Context, u *user_model.User) ([]int64, error) {
	if u == nil || u.ID <= 0 || u.IsTypeBot() {
		return nil, nil
	}
	var levels []int64
	if u.LoginType == auth.SAML && u.LoginSource != 0 {
		var cfg string
		has, err := db.GetEngine(ctx).Table("login_source").Where("id = ? AND type = ?", u.LoginSource, auth.SAML).Cols("cfg").Get(&cfg)
		if err != nil {
			return nil, err
		}
		if has {
			var c struct{ OrgID int64 }
			if cfg != "" {
				if err := json.UnmarshalHandleDoubleEncode([]byte(cfg), &c); err != nil {
					return nil, err
				}
			}
			levels = append(levels, c.OrgID)
		}
	}
	scim, err := slithub_scim_model.IsSCIMUserErr(ctx, u.ID) // fail closed on a lookup error (contract X13 4.5)
	if err != nil {
		return nil, err
	}
	if scim && !slices.Contains(levels, 0) {
		levels = append(levels, 0)
	}
	return levels, nil
}

// ManagedDisabled reports whether a managing level of u turned off the tokens of the users it manages; only that
// level's own row counts, no cascade (contract S26 section 2). by names the first level whose row is true.
func ManagedDisabled(ctx context.Context, u *user_model.User) (disabled bool, by string, err error) {
	return ManagedSwitch(ctx, u, registry.KeyTokenPolicyManagedUsers)
}

// ManagedSwitch reports whether a managing level of u set the bool entry key on its own row (contract S33 section 4,
// BR-IAM-03-020): no cascade. by names the first level whose row is true.
func ManagedSwitch(ctx context.Context, u *user_model.User, key string) (on bool, by string, err error) {
	levels, err := managingLevels(ctx, u)
	if err != nil {
		return false, "", err
	}
	for _, orgID := range levels {
		s, name := registry.Scope{Kind: registry.ScopeInstance}, "the instance"
		if orgID != 0 {
			s = orgScope(orgID)
		}
		if v, _ := ownValue(key, s).(bool); !v {
			continue
		}
		if orgID != 0 {
			if _, err := db.GetEngine(ctx).Table("user").Where("id = ?", orgID).Cols("name").Get(&name); err != nil {
				return false, "", err
			}
		}
		return true, name, nil
	}
	return false, "", nil
}

// ManagedError is the refusal of the managed-user rule, or nil; lookup errors fail closed.
func ManagedError(ctx context.Context, u *user_model.User) error {
	off, by, err := ManagedDisabled(ctx, u)
	if err != nil {
		log.Error("tokenscope managed %d: %v", u.ID, err)
		return errLookup
	}
	if off {
		return blocked("token: rule managed_users: access tokens of users managed by %s are disabled", by)
	}
	return nil
}
