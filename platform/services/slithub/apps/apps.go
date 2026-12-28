// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package apps holds the business rules of installable apps: registration, permissions and events, installations,
// install requests, private keys and installation tokens (contract S34 section 4). Web and REST call the same
// functions; each takes the doer and checks permission itself (R5).
package apps

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	apps_model "gitea.dev/models/slithub/apps"
	"gitea.dev/models/slithub/grouprole"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/secret"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
	user_service "gitea.dev/services/user"
)

// nameWidth mirrors the VARCHAR(100) of slithub_app.name (A-50: a column width, not a registry limit).
const nameWidth = 100

var instance = registry.Scope{Kind: registry.ScopeInstance}

// Error is a refusal "<field>: rule <rule>: <text>" with its HTTP status.
type Error struct {
	Status int
	Msg    string
}

func (e *Error) Error() string { return e.Msg }

// Unwrap maps the status to the util kind, so generic handlers answer the same code.
func (e *Error) Unwrap() error {
	switch e.Status {
	case http.StatusNotFound:
		return util.ErrNotExist
	case http.StatusForbidden:
		return util.ErrPermissionDenied
	case http.StatusConflict:
		return util.ErrAlreadyExist
	case http.StatusUnprocessableEntity:
		return util.ErrUnprocessableContent
	}
	return util.ErrInvalidArgument
}

func refuse(status int, field, rule, format string, args ...any) error {
	return &Error{Status: status, Msg: field + ": rule " + rule + ": " + fmt.Sprintf(format, args...)}
}

// AsError returns the refusal inside err.
func AsError(err error) (*Error, bool) {
	var e *Error
	ok := errors.As(err, &e)
	return e, ok
}

var errAppNotFound = refuse(http.StatusNotFound, "app_id", "exists", "app not found")

// checkWriter refuses an anonymous doer and the auditor class (contract S34 section 2).
func checkWriter(ctx context.Context, doer *user_model.User) error {
	if doer == nil || doer.ID <= 0 {
		return refuse(http.StatusUnauthorized, "user", "signin", "sign in first")
	}
	class, err := slithub_userclass_model.GetClass(ctx, doer.ID)
	if err != nil {
		return err
	}
	if class == slithub_userclass_model.ClassAuditor {
		return refuse(http.StatusForbidden, "user", "auditor", "auditor accounts make no changes")
	}
	return nil
}

// IsManager: the owner user, an owner of the owner organisation or a site administrator.
func IsManager(ctx context.Context, doer *user_model.User, app *apps_model.App) (bool, error) {
	if doer == nil {
		return false, nil
	}
	if doer.IsAdmin || doer.ID == app.OwnerID {
		return true, nil
	}
	owner, err := user_model.GetUserByID(ctx, app.OwnerID)
	if err != nil {
		if user_model.IsErrUserNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if !owner.IsOrganization() {
		return false, nil
	}
	return grouprole.IsOwner(ctx, doer, owner.ID)
}

// managedApp returns app id when the doer manages it, else 404.
func managedApp(ctx context.Context, doer *user_model.User, id int64) (*apps_model.App, error) {
	app, err := apps_model.GetApp(ctx, id)
	if err != nil {
		return nil, err
	}
	if app == nil {
		return nil, errAppNotFound
	}
	if ok, err := IsManager(ctx, doer, app); err != nil {
		return nil, err
	} else if !ok {
		return nil, errAppNotFound
	}
	return app, nil
}

// visibleApp returns app id when the doer may install it: a public app, or a private app the doer manages.
func visibleApp(ctx context.Context, doer *user_model.User, id int64) (*apps_model.App, bool, error) {
	app, err := apps_model.GetApp(ctx, id)
	if err != nil {
		return nil, false, err
	}
	if app == nil {
		return nil, false, errAppNotFound
	}
	manager, err := IsManager(ctx, doer, app)
	if err != nil {
		return nil, false, err
	}
	if app.Visibility != apps_model.VisibilityPublic && !manager {
		return nil, false, errAppNotFound
	}
	return app, manager, nil
}

func validURL(field, s string) error {
	if s == "" {
		return nil
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return refuse(http.StatusUnprocessableEntity, field, "url", "%s is not an absolute http or https URL", s)
	}
	return nil
}

// fields is the validated content of a registration or an update.
type fields struct {
	name, description, setupURL, webhookURL, visibility string
	callbacks                                           []string
	perms                                               apps_model.Permissions
	events                                              []string
}

func validate(f *fields) error {
	f.name = strings.TrimSpace(f.name)
	if f.name == "" || len([]rune(f.name)) > nameWidth {
		return refuse(http.StatusUnprocessableEntity, "name", "length", "the name takes 1 to %d characters", nameWidth)
	}
	if f.visibility == "" {
		f.visibility = apps_model.VisibilityPublic
	}
	if f.visibility != apps_model.VisibilityPublic && f.visibility != apps_model.VisibilityPrivate {
		return refuse(http.StatusUnprocessableEntity, "visibility", "enum", "visibility is public or private")
	}
	if n := registry.Int(registry.KeyAppsMaxCallbackURLs, instance); int64(len(f.callbacks)) > n {
		return refuse(http.StatusUnprocessableEntity, "redirect_uris", "max_callback_urls", "at most %d callback URLs (%s)", n, registry.KeyAppsMaxCallbackURLs)
	}
	for _, u := range f.callbacks {
		if err := validURL("redirect_uris", u); err != nil {
			return err
		}
	}
	if err := validURL("setup_url", f.setupURL); err != nil {
		return err
	}
	if err := validURL("webhook_url", f.webhookURL); err != nil {
		return err
	}
	return nil
}

func validatePermsEvents(f *fields, perms map[string]string, events []string) error {
	p, err := ValidatePermissions(perms)
	if err != nil {
		return err
	}
	ev, err := ValidateEvents(p, events)
	if err != nil {
		return err
	}
	f.perms, f.events = p, ev
	return nil
}

func scopeOfApp(ctx context.Context, app *apps_model.App) audit_model.EntityRef {
	return audit.ScopeFromUserID(ctx, app.OwnerID)
}

func appFields(app *apps_model.App) map[string]any {
	callbacks := []string{}
	for _, c := range apps_model.DecodeList[string](app.CallbackURLs) {
		callbacks = append(callbacks, auditURL(c))
	}
	secretState := "unset"
	if app.WebhookSecret != "" {
		secretState = "set"
	}
	return map[string]any{
		"app_id": app.ID, "name": app.Name, "visibility": app.Visibility, "permissions": apps_model.DecodePermissions(app.Permissions),
		"events": apps_model.DecodeList[string](app.Events), "webhook_active": app.WebhookActive, "bot_id": app.BotID,
		"webhook_url": auditURL(app.WebhookURL), "setup_url": auditURL(app.SetupURL), "callback_urls": callbacks, "webhook_secret": secretState,
	}
}

// auditURL keeps scheme and host of an app URL, whose path or query may carry a secret (A-82; pattern of
// services/slithub/stream auditURL).
func auditURL(s string) string {
	u, err := url.Parse(s)
	if s == "" || err != nil {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// urlMarkers adds <field>_path, <field>_query, <field>_userinfo and <field>_fragment "changed" to before and after when that part of the URL changed.
func urlMarkers(before, after map[string]any, field, oldURL, newURL string) {
	o, errO := url.Parse(oldURL)
	n, errN := url.Parse(newURL)
	if errO != nil || errN != nil {
		if oldURL != newURL {
			before[field+"_path"], after[field+"_path"] = "changed", "changed"
		}
		return
	}
	if o.Path != n.Path {
		before[field+"_path"], after[field+"_path"] = "changed", "changed"
	}
	if o.RawQuery != n.RawQuery {
		before[field+"_query"], after[field+"_query"] = "changed", "changed"
	}
	if o.User.String() != n.User.String() { // X13-42: neither value is recorded (A-82)
		before[field+"_userinfo"], after[field+"_userinfo"] = "changed", "changed"
	}
	if o.Fragment != n.Fragment {
		before[field+"_fragment"], after[field+"_fragment"] = "changed", "changed"
	}
}

// Create registers an app of owner (the doer or an organisation the doer owns) with its bot (BR-API-04-001 #1).
func Create(ctx context.Context, doer, owner *user_model.User, opts api.CreateSlithubAppOption) (*apps_model.App, error) {
	if err := checkWriter(ctx, doer); err != nil {
		return nil, err
	}
	if owner.IsOrganization() {
		if ok, err := grouprole.IsOwner(ctx, doer, owner.ID); err != nil {
			return nil, err
		} else if !ok {
			return nil, refuse(http.StatusForbidden, "owner", "owner", "only an owner of %s registers its apps", owner.Name)
		}
	} else if owner.ID != doer.ID && !doer.IsAdmin {
		return nil, refuse(http.StatusForbidden, "owner", "owner", "you register apps for your own account only")
	}
	f := &fields{
		name: opts.Name, description: opts.Description, setupURL: opts.SetupURL, webhookURL: opts.WebhookURL,
		visibility: opts.Visibility, callbacks: opts.RedirectURIs,
	}
	if err := validate(f); err != nil {
		return nil, err
	}
	if err := validatePermsEvents(f, opts.DefaultPermissions, opts.DefaultEvents); err != nil {
		return nil, err
	}
	if n, err := apps_model.CountApps(ctx, owner.ID); err != nil {
		return nil, err
	} else if max := registry.Int(registry.KeyAppsMaxPerOwner, instance); n >= max {
		return nil, refuse(http.StatusUnprocessableEntity, "name", "max_per_owner", "at most %d apps per owner (%s)", max, registry.KeyAppsMaxPerOwner)
	}
	if taken, err := apps_model.NameTaken(ctx, owner.ID, strings.ToLower(f.name), 0); err != nil {
		return nil, err
	} else if taken {
		return nil, refuse(http.StatusConflict, "name", "unique", "an app named %s exists", f.name)
	}
	encSecret := ""
	if opts.WebhookSecret != "" {
		var err error
		if encSecret, err = secret.EncryptSecret(setting.SecretKey, opts.WebhookSecret); err != nil {
			return nil, err
		}
	}
	now := timeutil.TimeStampNow()
	app := &apps_model.App{
		OwnerID: owner.ID, LowerName: strings.ToLower(f.name), Name: f.name, Description: f.description,
		CallbackURLs: apps_model.Encode(nonNil(f.callbacks)), SetupURL: f.setupURL, WebhookURL: f.webhookURL, WebhookActive: opts.WebhookActive,
		WebhookSecret: encSecret, Visibility: f.visibility, Permissions: apps_model.Encode(f.perms), Events: apps_model.Encode(f.events),
		// shortcut: a unique negative placeholder until the bot exists in the same transaction.
		BotID:     -time.Now().UnixNano(),
		CreatedBy: doer.ID, CreatedUnix: now, UpdatedUnix: now,
	}
	err := db.WithTx(ctx, func(ctx context.Context) error {
		if err := db.Insert(ctx, app); err != nil {
			return err
		}
		login := fmt.Sprintf("app-%d-bot", app.ID)
		if err := user_model.IsUsableUsername(login); err != nil {
			return refuse(http.StatusUnprocessableEntity, "name", "pattern", "%v", err)
		}
		if exists, err := user_model.IsUserExist(ctx, 0, login); err != nil {
			return err
		} else if exists {
			return refuse(http.StatusConflict, "name", "unique", "the bot name %s is taken", login)
		}
		bot := &user_model.User{Name: login, FullName: app.Name, Email: login + "@" + setting.Service.NoReplyAddress, Type: user_model.UserTypeBot, IsActive: true}
		if err := user_model.AdminCreateUser(ctx, bot, &user_model.Meta{}, &user_model.CreateUserOverwriteOptions{IsActive: optional.Some(true)}); err != nil {
			return err
		}
		app.BotID = bot.ID
		if _, err := db.GetEngine(ctx).ID(app.ID).Cols("bot_id").Update(app); err != nil {
			return err
		}
		return slithub_audit.RecordTxWith(ctx, doer, ActionAppCreate, audit.ScopeFromUser(owner), nil, appFields(app), map[string]any{"app": app.Name})
	})
	if err != nil {
		return nil, err
	}
	return app, nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// Update changes an app; raised permissions wait for each account owner, reductions apply at once
// (BR-API-04-001 #2, BR-API-04-005 #5).
func Update(ctx context.Context, doer *user_model.User, id int64, opts api.EditSlithubAppOption) (*apps_model.App, error) {
	if err := checkWriter(ctx, doer); err != nil {
		return nil, err
	}
	app, err := managedApp(ctx, doer, id)
	if err != nil {
		return nil, err
	}
	before := appFields(app)
	oldWebhook, oldSetup, oldCallbacks := app.WebhookURL, app.SetupURL, app.CallbackURLs
	// The stored secret is read only to tell whether a new one differs; one that no longer decrypts (another
	// SECRET_KEY) is replaced and audited as changed, its value never logged (X13-42).
	oldSecret, oldUnreadable := "", false
	if opts.WebhookSecret != nil && app.WebhookSecret != "" {
		if oldSecret, err = secret.DecryptSecret(setting.SecretKey, app.WebhookSecret); err != nil {
			log.Warn("slithub app %d: stored webhook secret does not decrypt", app.ID)
			oldSecret, oldUnreadable = "", true
		}
	}
	f := &fields{
		name: app.Name, description: app.Description, setupURL: app.SetupURL, webhookURL: app.WebhookURL,
		visibility: app.Visibility, callbacks: apps_model.DecodeList[string](app.CallbackURLs),
	}
	set := func(dst, src *string) {
		if src != nil {
			*dst = *src
		}
	}
	set(&f.name, opts.Name)
	set(&f.description, opts.Description)
	set(&f.setupURL, opts.SetupURL)
	set(&f.webhookURL, opts.WebhookURL)
	set(&f.visibility, opts.Visibility)
	if opts.RedirectURIs != nil {
		f.callbacks = *opts.RedirectURIs
	}
	if err := validate(f); err != nil {
		return nil, err
	}
	perms := map[string]string(apps_model.DecodePermissions(app.Permissions))
	if opts.DefaultPermissions != nil {
		perms = *opts.DefaultPermissions
	}
	events := apps_model.DecodeList[string](app.Events)
	if opts.DefaultEvents != nil {
		events = *opts.DefaultEvents
	}
	if err := validatePermsEvents(f, perms, events); err != nil {
		return nil, err
	}
	if taken, err := apps_model.NameTaken(ctx, app.OwnerID, strings.ToLower(f.name), app.ID); err != nil {
		return nil, err
	} else if taken {
		return nil, refuse(http.StatusConflict, "name", "unique", "an app named %s exists", f.name)
	}
	if opts.WebhookSecret != nil {
		app.WebhookSecret = ""
		if *opts.WebhookSecret != "" {
			if app.WebhookSecret, err = secret.EncryptSecret(setting.SecretKey, *opts.WebhookSecret); err != nil {
				return nil, err
			}
		}
	}
	if opts.WebhookActive != nil {
		app.WebhookActive = *opts.WebhookActive
	}
	app.Name, app.LowerName, app.Description, app.SetupURL, app.WebhookURL, app.Visibility = f.name, strings.ToLower(f.name), f.description, f.setupURL, f.webhookURL, f.visibility
	app.CallbackURLs, app.Permissions, app.Events = apps_model.Encode(nonNil(f.callbacks)), apps_model.Encode(f.perms), apps_model.Encode(f.events)
	app.UpdatedUnix = timeutil.TimeStampNow()
	err = db.WithTx(ctx, func(ctx context.Context) error {
		if _, err := db.GetEngine(ctx).ID(app.ID).AllCols().Update(app); err != nil {
			return err
		}
		insts, err := apps_model.ListInstallations(ctx, "app_id = ?", app.ID)
		if err != nil {
			return err
		}
		for _, inst := range insts {
			target := WithinTarget(f.perms, inst.Target)
			active := Lower(apps_model.DecodePermissions(inst.Permissions), target)
			inst.Permissions = apps_model.Encode(active)
			inst.PendingPermissions = ""
			if Exceeds(target, active) {
				inst.PendingPermissions = apps_model.Encode(target)
			}
			if err := applyActive(ctx, app, inst, active); err != nil {
				return err
			}
		}
		after := appFields(app)
		urlMarkers(before, after, "webhook_url", oldWebhook, app.WebhookURL)
		urlMarkers(before, after, "setup_url", oldSetup, app.SetupURL)
		if oldCallbacks != app.CallbackURLs {
			before["callback_urls_detail"], after["callback_urls_detail"] = "changed", "changed"
		}
		secretChange := "unchanged"
		if opts.WebhookSecret != nil && (oldUnreadable || *opts.WebhookSecret != oldSecret) {
			secretChange = "changed"
		}
		before["webhook_secret"], after["webhook_secret"] = secretChange, secretChange
		return slithub_audit.RecordTxWith(ctx, doer, ActionAppUpdate, scopeOfApp(ctx, app), before, after, map[string]any{"app": app.Name})
	})
	if err != nil {
		return nil, err
	}
	return app, nil
}

// Get returns an app for the doer: managers see every field, other users a public app; else 404.
func Get(ctx context.Context, doer *user_model.User, id int64) (*api.SlithubApp, error) {
	app, manager, err := visibleApp(ctx, doer, id)
	if err != nil {
		return nil, err
	}
	return ToAPI(ctx, app, manager), nil
}

// List returns a page of the apps of owner; the doer must be owner, an organisation owner of it or a site admin.
func List(ctx context.Context, doer, owner *user_model.User, opts db.ListOptions) ([]*api.SlithubApp, int64, error) {
	if ok, err := IsManager(ctx, doer, &apps_model.App{OwnerID: owner.ID}); err != nil {
		return nil, 0, err
	} else if !ok {
		return nil, 0, refuse(http.StatusForbidden, "owner", "owner", "only an owner of %s lists its apps", owner.Name)
	}
	rows, total, err := apps_model.ListApps(ctx, owner.ID, opts)
	if err != nil {
		return nil, 0, err
	}
	out := make([]*api.SlithubApp, 0, len(rows))
	for _, a := range rows {
		out = append(out, ToAPI(ctx, a, true))
	}
	return out, total, nil
}

// Delete uninstalls every installation, deletes keys, requests and the app, then the bot (BR-API-04-001).
func Delete(ctx context.Context, doer *user_model.User, id int64) error {
	if err := checkWriter(ctx, doer); err != nil {
		return err
	}
	app, err := managedApp(ctx, doer, id)
	if err != nil {
		return err
	}
	bot, err := user_model.GetUserByID(ctx, app.BotID)
	if err != nil && !user_model.IsErrUserNotExist(err) {
		return err
	}
	err = db.WithTx(ctx, func(ctx context.Context) error {
		insts, err := apps_model.ListInstallations(ctx, "app_id = ?", app.ID)
		if err != nil {
			return err
		}
		for _, inst := range insts {
			if err := uninstallTx(ctx, doer, app, inst); err != nil {
				return err
			}
		}
		e := db.GetEngine(ctx)
		for _, bean := range []any{new(apps_model.Key), new(apps_model.Request)} {
			if _, err := e.Where("app_id = ?", app.ID).Delete(bean); err != nil {
				return err
			}
		}
		if _, err := e.ID(app.ID).Delete(new(apps_model.App)); err != nil {
			return err
		}
		return slithub_audit.RecordTxWith(ctx, doer, ActionAppDelete, scopeOfApp(ctx, app), appFields(app), nil, map[string]any{"app": app.Name})
	})
	if err != nil || bot == nil {
		return err
	}
	return user_service.DeleteUser(ctx, bot, true)
}

func appUser(ctx context.Context, id int64) api.SlithubAppUser {
	out := api.SlithubAppUser{ID: id}
	if u, err := user_model.GetUserByID(ctx, id); err == nil {
		out.Login = u.Name
	}
	return out
}

// ToAPI converts an app; full adds the URLs only managers see.
func ToAPI(ctx context.Context, app *apps_model.App, full bool) *api.SlithubApp {
	perms := apps_model.DecodePermissions(app.Permissions)
	out := &api.SlithubApp{
		ID: app.ID, Name: app.Name, Description: app.Description, Owner: appUser(ctx, app.OwnerID), WebhookActive: app.WebhookActive,
		Visibility: app.Visibility, DefaultPermissions: perms, DefaultEvents: nonNil(apps_model.DecodeList[string](app.Events)),
		AvailableEvents: Events(perms), BotUser: appUser(ctx, app.BotID), Created: app.CreatedUnix.AsTime().UTC(), Updated: app.UpdatedUnix.AsTime().UTC(),
	}
	if full {
		out.RedirectURIs = nonNil(apps_model.DecodeList[string](app.CallbackURLs))
		out.SetupURL, out.WebhookURL = app.SetupURL, app.WebhookURL
	}
	return out
}
