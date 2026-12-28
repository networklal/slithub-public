// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auditview

import (
	"context"

	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
)

// InstanceReaderRule is the refusal text of the instance audit log guards (contract S30 section 4, BR-PLANS-01-013).
const InstanceReaderRule = "audit: rule audit_reader: the instance audit log needs a site administrator or the auditor class"

// MayReadInstance reports whether doer may read the instance audit log: a site administrator, or an active,
// unrestricted individual allowed to sign in whose stored class is auditor (contract S30 D2, D4). A read error
// answers false (fail closed). It does not use AuditorMayRead, the repository read floor of S27 D2.
func MayReadInstance(ctx context.Context, doer *user_model.User) bool {
	if doer == nil {
		return false
	}
	if doer.IsAdmin {
		return true
	}
	if !doer.IsIndividual() || !doer.IsActive || doer.ProhibitLogin || doer.IsRestricted {
		return false
	}
	class, err := slithub_userclass_model.GetClass(ctx, doer.ID)
	if err != nil {
		log.Error("auditview: class of user %d: %v", doer.ID, err)
		return false
	}
	return class == slithub_userclass_model.ClassAuditor
}
