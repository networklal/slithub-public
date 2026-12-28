// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package dirgroup keeps the directory-group memberships of users in step with what their LDAP or SAML source
// reports at each sign-in (contract S32 section 4.4, BR-IAM-04-016 #3).
package dirgroup

import (
	"context"
	"strings"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_role_model "gitea.dev/models/slithub/role"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
)

// ActionDirmapSet records a change of a user's mapped directory groups at sign-in.
var ActionDirmapSet = audit_model.Define("role_dirmap_set", "Directory group memberships changed at sign-in.")

// Sync replaces the user's memberships of the source's mapped groups with the reported groups that are mapped; it
// does nothing when no group of the source is mapped. A change is audited as role_dirmap_set.
func Sync(ctx context.Context, user *user_model.User, sourceID int64, groups []string) error {
	if user == nil || user.ID <= 0 || sourceID <= 0 || !slithub_role_model.SourceHasMap(ctx, sourceID) {
		return nil
	}
	src, err := auth.GetSourceByID(ctx, sourceID)
	if err != nil {
		return err
	}
	if !src.IsLDAP() && !src.IsDLDAP() && !src.IsSAML() {
		log.Warn("dirgroup: source %d is not an LDAP or SAML source, groups ignored", sourceID)
		return nil // only the source's own directory reports its groups (X12a 4.8)
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		mapped, err := slithub_role_model.MappedGroups(ctx, sourceID)
		if err != nil {
			return err
		}
		reported := make(map[string]bool, len(groups))
		for _, g := range groups {
			reported[strings.ToLower(strings.TrimSpace(g))] = true
		}
		names := make([]string, 0)
		for _, g := range mapped {
			if reported[g.LowerName] {
				names = append(names, g.LowerName)
			}
		}
		before, after, err := slithub_role_model.SetDirMembers(ctx, user.ID, sourceID, names)
		if err != nil || strings.Join(before, "\n") == strings.Join(after, "\n") {
			return err
		}
		return slithub_audit.RecordTx(ctx, user_model.NewAuthSourceUser(), ActionDirmapSet, audit.ScopeSystem(),
			map[string]any{"user_id": user.ID, "source_id": sourceID, "groups": before},
			map[string]any{"user_id": user.ID, "source_id": sourceID, "groups": after})
	})
}

// SplitGroups splits a SAML attribute value whose values are joined with "\n", trimmed, empties dropped.
func SplitGroups(value string) []string {
	out := make([]string, 0)
	for _, v := range strings.Split(value, "\n") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// SyncSAML syncs the groups of the validated SAML assertion's attribute groups (contract S32 section 2).
func SyncSAML(ctx context.Context, src *auth.Source, u *user_model.User, value string) error {
	if src == nil || u == nil {
		return nil
	}
	return Sync(ctx, u, src.ID, SplitGroups(value))
}
