// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"fmt"
	"net/url"
	"slices"
	"strings"

	"gitea.dev/modules/webhook"
)

// Instance policy keys (contract S2 section 3, group 13-ADMIN-03). They live in their own file so that
// entries.go, shared with other slices, only gains the "packages" egress switch.
const (
	KeyRepoMaxSizeMB              = "repo.max_size_mb"
	KeyHooksPreReceiveTimeoutSecs = "hooks.pre_receive_timeout_seconds"
	KeyHooksKillWaitSeconds       = "hooks.kill_wait_seconds"
	KeyHooksOutputMaxBytes        = "hooks.output_max_bytes"
	KeyHooksNameMaxLength         = "hooks.name_max_length"
	KeyHooksContentMaxBytes       = "hooks.content_max_bytes"
	KeyActionsProtectNewVariables = "actions.protect_new_variables"
	KeyActionsEnforceTokenPolicy  = "actions.enforce_token_policy"
	KeyPackagesNpmForwarding      = "packages.npm_forwarding"
	KeyPackagesPypiForwarding     = "packages.pypi_forwarding"
	KeyPackagesMavenForwarding    = "packages.maven_forwarding"
	KeyPackagesNpmUpstream        = "packages.npm_upstream"
	KeyPackagesPypiUpstream       = "packages.pypi_upstream"
	KeyPackagesMavenUpstream      = "packages.maven_upstream"
	KeyPackagesForwardTimeoutSecs = "packages.forward_timeout_seconds"
	KeyPackagesForwardMaxBytes    = "packages.forward_max_bytes"
	KeyWebhookAllowedTypes        = "webhook.allowed_types"
)

// WebhookTypes are the integration types of modules/webhook/type.go.
var WebhookTypes = []string{
	webhook.GITEA, webhook.GOGS, webhook.SLACK, webhook.DISCORD, webhook.DINGTALK, webhook.TELEGRAM,
	webhook.MSTEAMS, webhook.FEISHU, webhook.MATRIX, webhook.WECHATWORK, webhook.PACKAGIST,
}

// checkUpstreamURL accepts an absolute http or https URL without user info, query or fragment (rule url).
func checkUpstreamURL(v any) error {
	u, err := url.Parse(v.(string))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("rule url: must be an absolute http or https URL")
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return fmt.Errorf("rule url: must not carry user info, a query or a fragment")
	}
	return nil
}

// checkHookTypes accepts "*" alone, "" or comma-separated webhook type names without repeats (rule hook_type).
func checkHookTypes(v any) error {
	s := v.(string)
	if s == "" || s == "*" {
		return nil
	}
	seen := map[string]bool{}
	for t := range strings.SplitSeq(s, ",") {
		if !slices.Contains(WebhookTypes, t) {
			return fmt.Errorf("rule hook_type: %q is not an integration type (%s, or * alone)", t, strings.Join(WebhookTypes, ", "))
		}
		if seen[t] {
			return fmt.Errorf("rule hook_type: %q is listed twice", t)
		}
		seen[t] = true
	}
	return nil
}

func instanceLimit(key, unit, desc string, def, minV, maxV int64) *Entry {
	return &Entry{
		Key: key, Unit: unit, Kind: KindLimit, Type: TypeInt, Description: desc,
		Default: func() any { return def }, Min: minV, Max: maxV, Scopes: []ScopeKind{ScopeInstance},
	}
}

func switchEntry(key, desc string, scopes []ScopeKind, lockable, adminOnly bool) *Entry {
	return &Entry{
		Key: key, Kind: KindSwitch, Type: TypeBool, Description: desc,
		Default: func() any { return false }, Scopes: scopes, Lockable: lockable, AdminOnly: adminOnly,
	}
}

func upstreamEntry(key, format, def string) *Entry {
	return &Entry{
		Key: key, Unit: "URL", Kind: KindValue, Type: TypeString,
		Description: "Upstream registry that " + format + " requests for a missing package are forwarded to.",
		Default:     func() any { return def }, Scopes: []ScopeKind{ScopeInstance}, AdminOnly: true, Check: checkUpstreamURL,
	}
}

func init() {
	instOrg := []ScopeKind{ScopeInstance, ScopeOrg}
	register(
		&Entry{
			Key: KeyRepoMaxSizeMB, Unit: "MiB", Kind: KindLimit, Type: TypeInt,
			Description: "Largest size a repository (Git objects plus LFS) may reach through a push; 0 means no limit.",
			Default:     func() any { return int64(0) },
			Min:         0, Max: 10485760,
			Scopes: allScopes, Lockable: true, AdminOnly: true,
		},
		instanceLimit(KeyHooksPreReceiveTimeoutSecs, "seconds", "Deadline shared by the global pre-receive and update hooks of one push.", 5, 1, 300),
		instanceLimit(KeyHooksKillWaitSeconds, "seconds", "How long a killed global hook may hold its output pipes.", 1, 1, 10),
		instanceLimit(KeyHooksOutputMaxBytes, "bytes", "Hook output shown to the pusher and recorded is cut at this size.", 4096, 0, 65536),
		instanceLimit(KeyHooksNameMaxLength, "characters", "Longest global hook name; the column holds 64.", 64, 1, 64),
		instanceLimit(KeyHooksContentMaxBytes, "bytes", "Largest global hook script accepted.", 65536, 1, 1048576),
		switchEntry(KeyActionsProtectNewVariables, "New CI/CD variables are protected: only runs of protected branches see them.", instOrg, true, true),
		switchEntry(KeyActionsEnforceTokenPolicy, "Repositories cannot override their owner's job token policy.", instOrg, true, true),
		switchEntry(KeyPackagesNpmForwarding, "Forward npm requests for a missing package to the npm upstream.", instOrg, true, false),
		switchEntry(KeyPackagesPypiForwarding, "Forward PyPI requests for a missing package to the PyPI upstream.", instOrg, true, false),
		switchEntry(KeyPackagesMavenForwarding, "Forward Maven requests for a missing package to the Maven upstream.", []ScopeKind{ScopeInstance}, false, false),
		upstreamEntry(KeyPackagesNpmUpstream, "npm", "https://registry.npmjs.org"),
		upstreamEntry(KeyPackagesPypiUpstream, "PyPI", "https://pypi.org/simple"),
		upstreamEntry(KeyPackagesMavenUpstream, "Maven", "https://repo.maven.apache.org/maven2"),
		instanceLimit(KeyPackagesForwardTimeoutSecs, "seconds", "Deadline of one forwarded package request.", 30, 1, 300),
		instanceLimit(KeyPackagesForwardMaxBytes, "bytes", "Largest forwarded package response; larger ones answer not found.", 104857600, 1, 1073741824),
		&Entry{
			Key: KeyWebhookAllowedTypes, Unit: "types", Kind: KindValue, Type: TypeString,
			Description: "Comma-separated integration types that may run; * allows all, empty allows none.",
			Default:     func() any { return "*" }, Scopes: []ScopeKind{ScopeInstance}, AdminOnly: true, Check: checkHookTypes,
		},
	)
}
