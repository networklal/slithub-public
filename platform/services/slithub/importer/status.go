// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package importer

import (
	"context"
	"time"

	admin_model "gitea.dev/models/admin"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/translation"
	"gitea.dev/modules/util"
)

// maxMessageRunes bounds an import message, whose size the remote chooses (git stderr), in the mail and the status (R9, A-50).
const maxMessageRunes = 2000

// messageText sanitises before it cuts: a cut before the "@" would leave a password unmasked.
func messageText(s string) string {
	return util.TruncateRunes(util.SanitizeCredentialURLs(s), maxMessageRunes)
}

var statusNames = map[structs.TaskStatus]string{
	structs.TaskStatusQueued:   "queued",
	structs.TaskStatusRunning:  "running",
	structs.TaskStatusFinished: "finished",
	structs.TaskStatusFailed:   "failed",
	structs.TaskStatusStopped:  "cancelled",
}

// Status is the state of the import of a repository; an error satisfies IsErrTaskDoesNotExist when it has none.
func Status(ctx context.Context, doer *user_model.User, repoID int64, isRepoAdmin bool, locale translation.Locale) (*structs.SlithubImportStatus, error) {
	t, err := admin_model.GetMigratingTask(ctx, repoID)
	if err != nil {
		return nil, err
	}
	return taskStatus(t, doer, isRepoAdmin, locale), nil
}

// Finished is the status of a pull mirror, which is complete when its call answers and has no task.
func Finished() *structs.SlithubImportStatus {
	return &structs.SlithubImportStatus{Status: statusNames[structs.TaskStatusFinished]}
}

func taskStatus(t *admin_model.Task, doer *user_model.User, isRepoAdmin bool, locale translation.Locale) *structs.SlithubImportStatus {
	s := &structs.SlithubImportStatus{Status: statusNames[t.Status], Message: t.Message}
	if t.Status != structs.TaskStatusQueued {
		s.StartedAt = utcTime(t.StartTime)
		if t.Status != structs.TaskStatusRunning {
			s.FinishedAt = utcTime(t.EndTime)
		}
	}
	// a failure message can echo bytes the remote chose: only the requester or a repository administrator reads it
	if t.Status == structs.TaskStatusFailed && !isRepoAdmin && (doer == nil || doer.ID != t.DoerID) {
		s.Message = locale.TrString("repo.migrate.migrating_failed_no_addr")
		return s
	}
	if s.Message != "" && s.Message[0] == '{' {
		var m admin_model.TranslatableMessage
		if err := json.Unmarshal([]byte(s.Message), &m); err != nil {
			m = admin_model.TranslatableMessage{Format: "migrate.migrating_failed.error", Args: []any{t.Message}}
		}
		s.Message = locale.TrString(m.Format, m.Args...)
	}
	s.Message = messageText(s.Message)
	if t.Status == structs.TaskStatusFinished { // the task still holds its last progress text
		s.Message = ""
	}
	return s
}

func utcTime(ts timeutil.TimeStamp) *time.Time {
	if ts.IsZero() {
		return nil
	}
	t := ts.AsLocalTime().UTC()
	return &t
}
