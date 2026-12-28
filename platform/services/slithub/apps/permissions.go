// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package apps

import (
	"net/http"
	"slices"
	"sort"
	"strings"

	"gitea.dev/models/perm"
	apps_model "gitea.dev/models/slithub/apps"
	webhook_module "gitea.dev/modules/webhook"
)

// Permission levels and resource levels (contract S34 section 2, BR-API-04-002).
const (
	LevelRead  = "read"
	LevelWrite = "write"

	levelRepo    = "repository"
	levelOrg     = "organization"
	levelAccount = "account"

	resMetadata = "metadata"
)

type resource struct {
	level     string   // repository, organization or account
	readOnly  bool     // only "read" is allowed
	category  string   // token scope category
	events    []string // webhook events the resource offers
	repoEvent bool     // its events go to the repository webhooks (false: the owner webhook)
}

func evs(es ...webhook_module.HookEventType) []string {
	out := make([]string, len(es))
	for i, e := range es {
		out[i] = string(e)
	}
	return out
}

var resources = map[string]resource{
	"contents": {level: levelRepo, category: "repository", repoEvent: true, events: evs(webhook_module.HookEventPush, webhook_module.HookEventCreate,
		webhook_module.HookEventDelete, webhook_module.HookEventRelease, webhook_module.HookEventWiki)},
	"issues": {level: levelRepo, category: "issue", repoEvent: true, events: evs(webhook_module.HookEventIssues, webhook_module.HookEventIssueAssign,
		webhook_module.HookEventIssueLabel, webhook_module.HookEventIssueMilestone, webhook_module.HookEventIssueComment)},
	"pull_requests": {level: levelRepo, category: "repository", repoEvent: true, events: evs(webhook_module.HookEventPullRequest,
		webhook_module.HookEventPullRequestAssign, webhook_module.HookEventPullRequestLabel, webhook_module.HookEventPullRequestMilestone,
		webhook_module.HookEventPullRequestComment, webhook_module.HookEventPullRequestReviewApproved, webhook_module.HookEventPullRequestReviewRejected,
		webhook_module.HookEventPullRequestReviewComment, webhook_module.HookEventPullRequestSync, webhook_module.HookEventPullRequestReviewRequest)},
	resMetadata:                   {level: levelRepo, readOnly: true}, // no token scope: code reads need contents (X12c item 4, D-98)
	"members":                     {level: levelOrg, category: "organization"},
	"organization_administration": {level: levelOrg, category: "organization", events: evs(webhook_module.HookEventRepository)},
	"packages":                    {level: levelAccount, category: "package", events: evs(webhook_module.HookEventPackage)},
	"email_addresses":             {level: levelAccount, readOnly: true, category: "user"},
}

func rank(level string) int {
	switch level {
	case LevelRead:
		return 1
	case LevelWrite:
		return 2
	}
	return 0
}

// ValidatePermissions checks a requested permission set and adds metadata read (BR-API-04-002).
func ValidatePermissions(in map[string]string) (apps_model.Permissions, error) {
	out := apps_model.Permissions{resMetadata: LevelRead}
	for _, r := range sortedKeys(in) {
		lvl := in[r]
		res, ok := resources[r]
		if !ok {
			return nil, refuse(http.StatusUnprocessableEntity, "default_permissions", "resource", "unknown resource %s", r)
		}
		if lvl != LevelRead && (lvl != LevelWrite || res.readOnly) {
			allowed := "read or write"
			if res.readOnly {
				allowed = "read"
			}
			return nil, refuse(http.StatusUnprocessableEntity, "default_permissions", "level", "%s takes %s", r, allowed)
		}
		out[r] = lvl
	}
	if rank(out["pull_requests"]) > rank(out["contents"]) {
		return nil, refuse(http.StatusUnprocessableEntity, "default_permissions", "pull_requests", "pull_requests cannot exceed contents")
	}
	return out, nil
}

// Events returns the webhook events a permission set offers, sorted.
func Events(p apps_model.Permissions) []string {
	out := []string{}
	for r := range p {
		out = append(out, resources[r].events...)
	}
	sort.Strings(out)
	return out
}

// ValidateEvents refuses an event the permission set does not offer (BR-API-04-002 #2).
func ValidateEvents(p apps_model.Permissions, events []string) ([]string, error) {
	offered := Events(p)
	out := []string{}
	for _, e := range events {
		if slices.Contains(out, e) {
			continue
		}
		if !slices.Contains(offered, e) {
			var need []string
			for _, r := range sortedKeys(resources) {
				if slices.Contains(resources[r].events, e) {
					need = append(need, r)
				}
			}
			if len(need) == 0 {
				return nil, refuse(http.StatusUnprocessableEntity, "default_events", "permissions", "event %s needs one of the permissions (none offers it)", e)
			}
			return nil, refuse(http.StatusUnprocessableEntity, "default_events", "permissions", "event %s needs one of the permissions %s", e, strings.Join(need, ", "))
		}
		out = append(out, e)
	}
	return out, nil
}

// WithinTarget keeps the resources whose level applies to the target: a personal account has no organisation
// level, an instance installation only the repository level (BR-API-04-005 Rule 3).
func WithinTarget(p apps_model.Permissions, target string) apps_model.Permissions {
	out := apps_model.Permissions{}
	for r, lvl := range p {
		switch l := resources[r].level; {
		case l == levelRepo,
			l == levelOrg && target == apps_model.TargetOrganization,
			l == levelAccount && target != apps_model.TargetInstance:
			out[r] = lvl
		}
	}
	return out
}

// EventsWithin keeps the events of the app that p offers.
func EventsWithin(events []string, p apps_model.Permissions) []string {
	offered := Events(p)
	out := []string{}
	for _, e := range events {
		if slices.Contains(offered, e) {
			out = append(out, e)
		}
	}
	return out
}

// Lower is the lower of a and b per resource (a resource missing in either is dropped).
func Lower(a, b apps_model.Permissions) apps_model.Permissions {
	out := apps_model.Permissions{}
	for r, la := range a {
		if lb, ok := b[r]; ok {
			if rank(lb) < rank(la) {
				la = lb
			}
			out[r] = la
		}
	}
	return out
}

// Exceeds reports whether a holds a resource b lacks or a higher level than b.
func Exceeds(a, b apps_model.Permissions) bool {
	for r, la := range a {
		if rank(la) > rank(b[r]) {
			return true
		}
	}
	return false
}

// HasOrgLevel reports whether p holds an organisation-level resource.
func HasOrgLevel(p apps_model.Permissions) bool {
	for r := range p {
		if resources[r].level == levelOrg {
			return true
		}
	}
	return false
}

// Mode is the collaboration mode of the bot: write when a repository-level resource is write.
func Mode(p apps_model.Permissions) perm.AccessMode {
	for r, lvl := range p {
		if resources[r].level == levelRepo && lvl == LevelWrite {
			return perm.AccessModeWrite
		}
	}
	return perm.AccessModeRead
}

// Scope is the access token scope of p: per category the highest level of its resources.
func Scope(p apps_model.Permissions) string {
	best := map[string]string{}
	for r, lvl := range p {
		c := resources[r].category
		if c == "" {
			continue
		}
		if rank(lvl) > rank(best[c]) {
			best[c] = lvl
		}
	}
	parts := make([]string, 0, len(best))
	for _, c := range sortedKeys(best) {
		parts = append(parts, best[c]+":"+c)
	}
	return strings.Join(parts, ",")
}

// repoEvents and ownerEvents split events between the repository webhooks and the owner webhook.
func splitEvents(events []string) (repo, owner []string) {
	for _, e := range events {
		isRepo := true
		for _, res := range resources {
			if slices.Contains(res.events, e) {
				isRepo = res.repoEvent
			}
		}
		if isRepo {
			repo = append(repo, e)
		} else {
			owner = append(owner, e)
		}
	}
	return repo, owner
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
