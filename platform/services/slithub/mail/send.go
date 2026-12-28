// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package mail

import (
	"bytes"
	"context"

	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/translation"
	"gitea.dev/services/mailer"
	sender_service "gitea.dev/services/mailer/sender"
)

// SendUser mails u at its primary address in its language (C1 4.3); nothing without a mail service or for a
// user that is not mailable.
func SendUser(ctx context.Context, u *user_model.User, tpl templates.TplName, subjectKey string, data map[string]any) error {
	if setting.MailService == nil || u == nil || !u.IsMailable() {
		return nil
	}
	return SendAddress(ctx, u.EmailTo(), u.Language, tpl, subjectKey, data)
}

// SendAddress renders tpl and queues one message to address through upstream SendAsync, whose sender runs the F4
// mailer check (C1 4.3). The subject is the locale text of subjectKey, formatted with data["SubjectArg"] when set.
// No address, subject or body is logged here.
func SendAddress(_ context.Context, address, lang string, tpl templates.TplName, subjectKey string, data map[string]any) error {
	if setting.MailService == nil {
		return nil
	}
	locale := translation.NewLocale(lang)
	if data == nil {
		data = map[string]any{}
	}
	data["locale"] = locale
	data["Language"] = locale.Language()
	var body bytes.Buffer
	if err := mailer.LoadedTemplates().BodyTemplates.ExecuteTemplate(&body, string(tpl), data); err != nil {
		return err
	}
	subject := locale.TrString(subjectKey)
	if arg, ok := data["SubjectArg"]; ok {
		subject = locale.TrString(subjectKey, arg)
	}
	msg := sender_service.NewMessage(address, subject, body.String())
	msg.Info = "slithub " + string(tpl)
	mailer.SendAsync(msg)
	return nil
}
