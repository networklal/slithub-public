// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package apps

import (
	"context"
	"net/http"

	"gitea.dev/models/db"
	apps_model "gitea.dev/models/slithub/apps"
	user_model "gitea.dev/models/user"
	webhook_model "gitea.dev/models/webhook"
	"gitea.dev/modules/secret"
	"gitea.dev/modules/setting"
	api "gitea.dev/modules/structs"
	webhook_module "gitea.dev/modules/webhook"
)

// fillHook sets URL, secret, active flag and events of an installation webhook (repoID 0: the owner webhook, which
// carries the repository and package events). Upstream delivery and its egress switch send it (R10).
func fillHook(app *apps_model.App, inst *apps_model.Installation, w *webhook_model.Webhook) error {
	repoEvents, ownerEvents := splitEvents(apps_model.DecodeList[string](inst.Events))
	events := repoEvents
	if w.RepoID == 0 {
		events = ownerEvents
	}
	he := webhook_module.HookEvents{}
	for _, e := range events {
		he[webhook_module.HookEventType(e)] = true
	}
	w.HookEvent = &webhook_module.HookEvent{ChooseEvents: true, HookEvents: he}
	w.URL, w.Secret = app.WebhookURL, ""
	if app.WebhookSecret != "" {
		s, err := secret.DecryptSecret(setting.SecretKey, app.WebhookSecret)
		if err != nil {
			return err
		}
		w.Secret = s
	}
	w.IsActive = app.WebhookActive && app.WebhookURL != ""
	return w.UpdateEvent()
}

func createHook(ctx context.Context, app *apps_model.App, inst *apps_model.Installation, repoID, ownerID int64) (int64, error) {
	w := &webhook_model.Webhook{RepoID: repoID, OwnerID: ownerID, Name: "app " + app.Name, HTTPMethod: http.MethodPost,
		ContentType: webhook_model.ContentTypeJSON, Type: webhook_module.GITEA}
	if err := fillHook(app, inst, w); err != nil {
		return 0, err
	}
	if err := webhook_model.CreateWebhook(ctx, w); err != nil {
		return 0, err
	}
	return w.ID, nil
}

func deleteHook(ctx context.Context, id int64) error {
	if id == 0 {
		return nil
	}
	if err := webhook_model.DeleteWebhookByID(ctx, id); err != nil && !webhook_model.IsErrWebhookNotExist(err) {
		return err
	}
	return nil
}

// syncHooks rewrites every webhook of an installation from the app and the active events.
func syncHooks(ctx context.Context, app *apps_model.App, inst *apps_model.Installation) error {
	rows, err := apps_model.InstallationRepos(ctx, inst.ID)
	if err != nil {
		return err
	}
	ids := []int64{inst.OwnerHookID}
	for _, r := range rows {
		ids = append(ids, r.WebhookID)
	}
	for _, id := range ids {
		if id == 0 {
			continue
		}
		w, err := webhook_model.GetWebhookByID(ctx, id)
		if webhook_model.IsErrWebhookNotExist(err) {
			continue
		} else if err != nil {
			return err
		}
		if err := fillHook(app, inst, w); err != nil {
			return err
		}
		if err := webhook_model.UpdateWebhook(ctx, w); err != nil {
			return err
		}
	}
	return nil
}

// Deliveries lists the deliveries of the app's installation webhooks, newest first (BR-API-04-001 #4).
func Deliveries(ctx context.Context, doer *user_model.User, appID int64, opts db.ListOptions) ([]*api.SlithubAppDelivery, int64, error) {
	app, err := managedApp(ctx, doer, appID)
	if err != nil {
		return nil, 0, err
	}
	insts, err := apps_model.ListInstallations(ctx, "app_id = ?", app.ID)
	if err != nil {
		return nil, 0, err
	}
	repoOf := map[int64]int64{}
	for _, inst := range insts {
		if inst.OwnerHookID != 0 {
			repoOf[inst.OwnerHookID] = 0
		}
		rows, err := apps_model.InstallationRepos(ctx, inst.ID)
		if err != nil {
			return nil, 0, err
		}
		for _, r := range rows {
			repoOf[r.WebhookID] = r.RepoID
		}
	}
	out := []*api.SlithubAppDelivery{}
	if len(repoOf) == 0 {
		return out, 0, nil
	}
	ids := make([]int64, 0, len(repoOf))
	for id := range repoOf {
		ids = append(ids, id)
	}
	var tasks []*webhook_model.HookTask
	sess := db.GetEngine(ctx).In("hook_id", ids).Desc("id")
	if opts.PageSize > 0 {
		db.SetSessionPagination(sess, &opts)
	}
	total, err := sess.FindAndCount(&tasks)
	if err != nil {
		return nil, 0, err
	}
	for _, t := range tasks {
		d := &api.SlithubAppDelivery{ID: t.ID, UUID: t.UUID, Event: string(t.EventType), RepositoryID: repoOf[t.HookID], IsDelivered: t.IsDelivered, IsSucceed: t.IsSucceed}
		if t.ResponseInfo != nil {
			d.StatusCode = t.ResponseInfo.Status
		}
		if t.IsDelivered {
			at := t.Delivered.AsTime().UTC()
			d.DeliveredAt = &at
		}
		out = append(out, d)
	}
	return out, total, nil
}
