// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package importer

import (
	"context"
	"errors"

	admin_model "gitea.dev/models/admin"
	"gitea.dev/modules/log"
	"gitea.dev/modules/structs"
	slithub_mail "gitea.dev/services/slithub/mail"
)

// Notify mails the requester when an import task has finished or failed (BR-MIG-01-002). A failure to mail is logged.
func Notify(ctx context.Context, t *admin_model.Task) {
	if err := errors.Join(t.LoadDoer(ctx), t.LoadOwner(ctx), t.LoadRepo(ctx)); err != nil {
		log.Error("Import mail of task %d: %v", t.ID, err)
		return
	}
	subjectKey, data, ok := mailData(t)
	if !ok {
		return
	}
	data["DisplayName"] = t.Doer.DisplayName()
	data["Link"] = t.Repo.HTMLURL(ctx)
	if err := slithub_mail.SendUser(ctx, t.Doer, "mail/slithub/import_done", subjectKey, data); err != nil {
		log.Error("Import mail of task %d: %v", t.ID, err)
	}
}

// mailData is the subject and the body data of the mail of a task; nothing of the task payload is used.
func mailData(t *admin_model.Task) (string, map[string]any, bool) {
	name := t.Owner.Name + "/" + t.Repo.Name
	data := map[string]any{"Name": name, "SubjectArg": name}
	switch t.Status {
	case structs.TaskStatusFinished:
		return "slithub.mail.import_finished", data, true
	case structs.TaskStatusFailed, structs.TaskStatusStopped:
		data["Failed"], data["Message"] = true, messageText(t.Message)
		return "slithub.mail.import_failed", data, true
	}
	return "", nil, false
}
