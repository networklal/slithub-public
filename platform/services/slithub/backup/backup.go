// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package backup is the built-in backup service (contract S38, 13-ADMIN-06): settings, runs on demand and on a
// schedule, retention, the archive routine of gitea backup and the restore of gitea restore.
package backup

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	audit_model "gitea.dev/models/audit"
	backup_model "gitea.dev/models/slithub/backup"
	slithub_role_model "gitea.dev/models/slithub/role"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
)

// Audit actions (contract S38 section 4).
var (
	ActionConfigSet = audit_model.Define("backup_config_set", "Changed the backup settings.")
	ActionRun       = audit_model.Define("backup_run", "Started a backup.")
	ActionDelete    = audit_model.Define("backup_delete", "Removed a backup snapshot.")
	ActionRestore   = audit_model.Define("backup_restore", "Restored the instance from a backup archive.")
)

// Internal constants no operator sets (A-50, contract S38 section 3).
const (
	scheduleTick   = 5 * time.Second // how often the schedule loop reads backup.schedule
	fileMode       = 0o600           // snapshot and archive files (009 rule 3)
	dirMode        = 0o700           // snapshot directories
	manifestFormat = 1               // version of manifest.json
	nameLayout     = "20060102-150405"
)

var instance = registry.Scope{Kind: registry.ScopeInstance}

// Error is a refusal of the service; REST renders it as {"message": Error()} with Status.
type Error struct {
	Status        int
	Rule, Message string
}

func (e *Error) Error() string { return "backup: rule " + e.Rule + ": " + e.Message }

// AsError returns the refusal inside err, if any.
func AsError(err error) (*Error, bool) {
	var e *Error
	ok := errors.As(err, &e)
	return e, ok
}

// authorize reloads the doer: a site administrator who is not an auditor (contract S38 section 4).
func authorize(ctx context.Context, doer *user_model.User) error {
	notAdmin := &Error{http.StatusForbidden, "administrators", "only site administrators manage backups"}
	if doer == nil || doer.ID <= 0 {
		return notAdmin
	}
	u, err := user_model.GetUserByID(ctx, doer.ID)
	if err != nil {
		if user_model.IsErrUserNotExist(err) {
			return notAdmin
		}
		return err
	}
	if !u.IsAdmin {
		return notAdmin
	}
	if slithub_role_model.IsAuditor(ctx, u) {
		return &Error{http.StatusForbidden, "auditor", "auditor accounts make no changes"}
	}
	return nil
}

// refusal turns a validation error of F3 ("value: rule <rule>: <text>") into a 422 Error.
func refusal(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := AsError(err); ok {
		return err
	}
	if errors.Is(err, util.ErrUnprocessableContent) {
		msg := strings.TrimPrefix(err.Error(), "value: ")
		if rest, ok := strings.CutPrefix(msg, "rule "); ok {
			if rule, text, ok := strings.Cut(rest, ": "); ok {
				return &Error{http.StatusUnprocessableEntity, rule, text}
			}
		}
		return &Error{http.StatusUnprocessableEntity, "value", msg}
	}
	if errors.Is(err, util.ErrPermissionDenied) {
		return &Error{http.StatusForbidden, "administrators", "only site administrators manage backups"}
	}
	return err
}

// ToAPI converts a run for REST.
func ToAPI(r *backup_model.Run) *api.SlithubBackupRun {
	out := &api.SlithubBackupRun{
		ID: r.ID, Trigger: r.Trigger, Status: r.Status, StartedAt: time.Unix(r.StartedUnix, 0).UTC(),
		Size: r.Size, Snapshot: r.Snapshot, Error: r.Error, Removed: r.RemovedUnix != 0,
	}
	if r.FinishedUnix != 0 {
		t := time.Unix(r.FinishedUnix, 0).UTC()
		out.FinishedAt = &t
	}
	return out
}
