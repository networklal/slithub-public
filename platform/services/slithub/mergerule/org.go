// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package mergerule

import (
	"context"
	"net/url"

	"gitea.dev/models/slithub/grouprole"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	slithub_setting "gitea.dev/services/slithub/setting"
)

// OrgRow is one box of the group's enforced settings (D11).
type OrgRow struct {
	Key, Label        string // Label is a locale key
	Checked, Disabled bool
	LockedBy          string // "instance" when the instance holds the key
}

// OrgView is the block on the settings page of a top-level group.
type OrgView struct {
	Rows     []OrgRow
	Editable bool // at least one box is enabled
}

var orgKeys = []struct {
	key, label string
	enforce    bool
}{
	{registry.KeyApprovalsPreventAuthor, "slithub.org_approvals.prevent_author", true},
	{registry.KeyApprovalsKeepOnPush, "slithub.org_approvals.keep_on_push", false},
	{registry.KeyMergeThreadsResolved, "slithub.org_approvals.threads_resolved", true},
}

// OrgSettingsView returns nil for a subgroup and for a doer who may not lock at the group's scope.
func OrgSettingsView(ctx context.Context, doer, org *user_model.User) (*OrgView, error) {
	s := slithub_setting.ScopeOfOrg(org)
	if len(s.Groups) != 0 {
		return nil, nil
	}
	if ok, err := grouprole.IsOwner(ctx, doer, org.ID); err != nil || !ok {
		return nil, err
	}
	v := &OrgView{}
	for _, k := range orgKeys {
		eff := registry.Resolve(k.key, s)
		row := OrgRow{Key: k.key, Label: k.label}
		row.Checked = eff.LockedAt == registry.ScopeOrg && eff.Value == k.enforce
		if eff.LockedAt == registry.ScopeInstance {
			row.Disabled, row.LockedBy = true, string(registry.ScopeInstance)
		}
		v.Editable = v.Editable || !row.Disabled
		v.Rows = append(v.Rows, row)
	}
	return v, nil
}

// SaveOrgSettings sets and locks the enforcing value of each ticked box and unlocks and unsets each unticked one;
// an instance-locked key is skipped whatever the form says. Permission, locks and audit are the setting service's.
func SaveOrgSettings(ctx context.Context, doer, org *user_model.User, form url.Values) (changed bool, err error) {
	if !form.Has("slithub_org_approvals") {
		return false, nil
	}
	v, err := OrgSettingsView(ctx, doer, org)
	if err != nil || v == nil {
		return false, err
	}
	s := slithub_setting.ScopeOfOrg(org)
	for i, row := range v.Rows {
		want := form.Get(row.Key) != ""
		if row.Disabled || want == row.Checked {
			continue
		}
		key := row.Key
		if want {
			if _, err := slithub_setting.Set(ctx, doer, s, key, orgKeys[i].enforce); err != nil {
				return changed, err
			}
			if _, err := slithub_setting.Lock(ctx, doer, s, key); err != nil {
				return changed, err
			}
		} else {
			if _, err := slithub_setting.Unlock(ctx, doer, s, key); err != nil {
				return changed, err
			}
			if err := slithub_setting.Unset(ctx, doer, s, key); err != nil {
				return changed, err
			}
		}
		changed = true
	}
	return changed, nil
}
