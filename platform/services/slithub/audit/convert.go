// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package audit

import (
	audit_model "gitea.dev/models/audit"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	"gitea.dev/modules/structs"
)

func entity(r audit_model.EntityRef) structs.AuditEntity {
	return structs.AuditEntity{Type: string(r.Type), ID: r.ID, Name: r.Name}
}

// ToV1 maps a stored event and its chain row (nil when unchained) to audit event v1 (contract F2 section 5).
func ToV1(e *audit_model.Event, c *slithub_audit_model.ChainRow) *structs.AuditEventV1 {
	actor := entity(e.Actor())
	if e.ActorID < 0 {
		actor.Type = string(audit_model.ScopeSystem)
	}
	v := &structs.AuditEventV1{
		SchemaVersion:   slithub_audit_model.SchemaVersion,
		ID:              e.ID,
		Action:          string(e.Action),
		Actor:           actor,
		ActorCredential: e.ActorCredential,
		Target:          entity(e.Scope()),
		Scope:           entity(e.Scope()),
		Origin:          string(e.Origin),
		Message:         e.Message,
		Time:            e.TimestampUnix.AsTime().UTC(),
	}
	if imp := e.Impersonator(); imp != nil {
		ent := entity(*imp)
		v.Impersonator = &ent
	}
	if md := audit_model.DecodeMetadata(e.Metadata); md != nil {
		v.Before, v.After = md["before"], md["after"]
		delete(md, "before")
		delete(md, "after")
		if len(md) > 0 {
			v.Metadata = md
		}
	}
	if c != nil {
		v.SchemaVersion = c.SchemaVersion
		v.StableID = &c.StableID
		v.Chain = &structs.AuditChain{Seq: c.Seq, PrevHash: c.PrevHash, Hash: c.Hash}
	}
	return v
}
