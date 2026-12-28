// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package userclass sets user classes and keeps auditor reads read-only (contract S27, BR-IAM-04-025, BR-IAM-04-026).
package userclass

import (
	"context"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
	"gitea.dev/services/slithub/userclass/readonly"
)

var ActionUserClassChange = audit_model.Define("user_class_change", "Changed the user class.")

func storedClass(ctx context.Context, u *user_model.User) (string, error) {
	c, err := slithub_userclass_model.GetClass(ctx, u.ID)
	if err != nil {
		return "", err
	}
	if c == slithub_userclass_model.ClassAuditor {
		return c, nil
	}
	if u.IsRestricted {
		return slithub_userclass_model.ClassExternal, nil
	}
	return slithub_userclass_model.ClassInternal, nil
}

// SetClass sets the class of u (R-A): only site administrators, only individuals, never auditor on an
// administrator. It writes slithub_user_class and is_restricted only and records user_class_change.
func SetClass(ctx context.Context, doer, u *user_model.User, class string) error {
	if doer == nil || !doer.IsAdmin {
		return util.NewPermissionDeniedErrorf("only site administrators set user classes")
	}
	if !u.IsIndividual() {
		return util.NewInvalidArgumentErrorf("only individual users have a user class")
	}
	switch class {
	case slithub_userclass_model.ClassInternal, slithub_userclass_model.ClassExternal, slithub_userclass_model.ClassAuditor:
	default:
		return util.NewInvalidArgumentErrorf("class must be one of internal, external, auditor")
	}
	if class == slithub_userclass_model.ClassAuditor && u.IsAdmin {
		return util.NewInvalidArgumentErrorf("a site administrator cannot be an auditor")
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		old, err := storedClass(ctx, u)
		if err != nil || old == class {
			return err
		}
		oldR := u.IsRestricted
		if err := slithub_userclass_model.SetAuditorRow(ctx, u.ID, class == slithub_userclass_model.ClassAuditor); err != nil {
			return err
		}
		u.IsRestricted = class == slithub_userclass_model.ClassExternal
		if err := user_model.UpdateUserCols(ctx, u, "is_restricted"); err != nil {
			u.IsRestricted = oldR
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionUserClassChange, audit.ScopeFromUser(u),
			map[string]any{"class": old, "is_restricted": oldR}, map[string]any{"class": class, "is_restricted": u.IsRestricted})
	})
}

// DropAuditor removes the auditor row of u when u becomes restricted (D1, hook in services/user/update.go);
// without a row it writes nothing.
func DropAuditor(ctx context.Context, doer, u *user_model.User) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		n, err := slithub_userclass_model.DeleteRow(ctx, u.ID)
		if err != nil || n == 0 {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionUserClassChange, audit.ScopeFromUser(u),
			map[string]any{"class": slithub_userclass_model.ClassAuditor, "is_restricted": false},
			map[string]any{"class": slithub_userclass_model.ClassExternal, "is_restricted": true})
	})
}

// ReadOnlyByClass and RefuseClassWrite live in the readonly sub-package, which services/context imports: this
// package records audit events, and services/slithub/audit reaches services/context (import cycle).
var (
	ReadOnlyByClass  = readonly.ReadOnlyByClass
	RefuseClassWrite = readonly.RefuseClassWrite
)
