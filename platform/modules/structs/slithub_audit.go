// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: 0012

import "time"

// AuditEntity is an actor, target or scope of an audit event
type AuditEntity struct {
	// enum: system,user,organization,repository
	Type string `json:"type"`
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// AuditChain is the hash chain link of an audit event
type AuditChain struct {
	Seq      int64  `json:"seq"`
	PrevHash string `json:"prev_hash"`
	Hash     string `json:"hash"`
}

// AuditEventV1 is an audit event in schema version 1 (urn:slithub:audit-event:v1)
type AuditEventV1 struct {
	SchemaVersion   int          `json:"schema_version"`
	ID              int64        `json:"id"`
	StableID        *string      `json:"stable_id"`
	Action          string       `json:"action"`
	Actor           AuditEntity  `json:"actor"`
	ActorCredential string       `json:"actor_credential"`
	Impersonator    *AuditEntity `json:"impersonator"`
	Target          AuditEntity  `json:"target"`
	Scope           AuditEntity  `json:"scope"`
	// enum: ui,api,cli,system
	Origin  string `json:"origin"`
	Message string `json:"message"`
	// swagger:strfmt date-time
	Time     time.Time      `json:"time"`
	Before   any            `json:"before"`
	After    any            `json:"after"`
	Metadata map[string]any `json:"metadata"`
	Chain    *AuditChain    `json:"chain"`
}

// AuditAnchor is the record of the newest audit prune
type AuditAnchor struct {
	Seq         int64     `json:"seq"`
	EventID     int64     `json:"event_id"`
	Hash        string    `json:"hash"`
	PrunedCount int64     `json:"pruned_count"`
	Cutoff      time.Time `json:"cutoff"`
	Created     time.Time `json:"created"`
}

// AuditBreak is the first broken link of the audit chain
type AuditBreak struct {
	Seq     int64 `json:"seq"`
	EventID int64 `json:"event_id"`
	// enum: seq_gap,event_missing,prev_hash_mismatch,hash_mismatch,head_mismatch,redaction_mismatch
	Reason string `json:"reason"`
}

// AuditVerifyReport is the result of an audit chain verification
type AuditVerifyReport struct {
	OK              bool         `json:"ok"`
	Checked         int64        `json:"checked"`
	FirstSeq        int64        `json:"first_seq"`
	LastSeq         int64        `json:"last_seq"`
	UnchainedEvents int64        `json:"unchained_events"`
	RedactedEvents  int64        `json:"redacted_events"`
	CheckedAt       time.Time    `json:"checked_at"`
	Anchor          *AuditAnchor `json:"anchor"`
	FirstBroken     *AuditBreak  `json:"first_broken"`
}
