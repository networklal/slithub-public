// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// Git events, their retention and the organisation two-factor removal option (contract S40 section 3,
// BR-GOV-02-004, BR-GOV-02-009).
const (
	KeyAuditGitEvents                = "audit.git_events"
	KeyAuditGitRetentionDays         = "audit.git_retention_days"
	KeyAuthOrgTwofactorNoncompliance = "auth.org_twofactor_noncompliance"
	KeyAuthOrgTwofactorSweepSeconds  = "auth.org_twofactor_sweep_seconds"
	NoncomplianceBlock               = "block"
	NoncomplianceRemove              = "remove"
	auditGitRetentionDaysDefault     = 7
	auditGitRetentionDaysMax         = 3650
	orgTwofactorSweepSecondsDefault  = 10
	orgTwofactorSweepSecondsMin      = 5
	orgTwofactorSweepSecondsMax      = 86400
)

func init() {
	gitRetention := instanceLimit(KeyAuditGitRetentionDays, "days", "Days Git events (git_fetch, git_push) are kept; 0 = they follow audit.retention_days (BR-GOV-02-009, reference 7).", auditGitRetentionDaysDefault, 0, auditGitRetentionDaysMax)
	gitRetention.AdminOnly = true
	sweep := instanceLimit(KeyAuthOrgTwofactorSweepSeconds, "seconds", "Seconds between sweeps that remove members without a second factor from organisations that chose removal (BR-GOV-02-004).", orgTwofactorSweepSecondsDefault, orgTwofactorSweepSecondsMin, orgTwofactorSweepSecondsMax)
	sweep.AdminOnly = true
	register(
		switchEntry(KeyAuditGitEvents, "Record clones, fetches and pushes over SSH and HTTP as audit events (BR-GOV-02-009; off by default).", []ScopeKind{ScopeInstance, ScopeOrg, ScopeRepo}, true, true),
		gitRetention,
		&Entry{
			Key: KeyAuthOrgTwofactorNoncompliance, Kind: KindValue, Type: TypeString,
			Description: "What happens to members without a second factor when the organisation requires one: block (default) or remove (BR-GOV-02-004, BR-IAM-01-025 Rule 1).",
			Default:     func() any { return NoncomplianceBlock },
			Enum:        []string{NoncomplianceBlock, NoncomplianceRemove},
			Scopes:      []ScopeKind{ScopeOrg},
		},
		sweep,
	)
}

// ScopeIDsWithValue lists the IDs of the rows of kind whose value of key equals value (S40: the organisations
// that chose removal for two-factor non-compliance).
func ScopeIDsWithValue(key string, kind ScopeKind, value any) []int64 {
	mu.RLock()
	defer mu.RUnlock()
	var ids []int64
	for k, v := range cache {
		if k.key == key && k.kind == kind && v.Value == value {
			ids = append(ids, k.id)
		}
	}
	return ids
}
