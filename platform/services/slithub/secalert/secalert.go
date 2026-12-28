// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package secalert holds the business rules of secret alerts and repository security settings (contract S37
// section 4, BR-IAM-04-003, BR-IAM-04-009): one function per action for REST and web; each takes the doer and the
// doer's repository permission and checks the alert level itself. Changes are audited in their transaction (R8).
package secalert

import (
	"context"
	"slices"
	"strings"
	"unicode/utf8"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_role_model "gitea.dev/models/slithub/role"
	model "gitea.dev/models/slithub/secalert"
	user_model "gitea.dev/models/user"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
)

// Audit actions (contract S37 section 3).
var (
	ActionAlertCreate = audit_model.Define("secret_alert_create", "Created a secret alert in {scope}.")
	ActionAlertUpdate = audit_model.Define("secret_alert_update", "Changed the state of a secret alert in {scope}.")
	ActionSettingsSet = audit_model.Define("security_settings_set", "Changed the security settings of {scope}.")
)

// maxTitleLength mirrors the VARCHAR(255) title column (R9: a column width, not a registry limit).
const maxTitleLength = 255

var (
	ErrRole     = util.ErrorWrap(util.ErrPermissionDenied, "secret_alerts: rule role: secret alerts are visible to Write and Maintain for their own commits and to Admin and Security Manager for all")
	ErrAuditor  = util.ErrorWrap(util.ErrPermissionDenied, "secret_alerts: rule auditor_class: an auditor makes no changes")
	ErrManage   = util.ErrorWrap(util.ErrPermissionDenied, "secret_alerts: rule manage: only a repository administrator or a security manager changes alerts and security settings")
	errScanReq  = util.ErrorWrap(util.ErrUnprocessableContent, "secret_scanning: rule required")
	errTitleReq = util.ErrorWrap(util.ErrUnprocessableContent, "title: rule required")
	errTitleMax = util.ErrorWrap(util.ErrUnprocessableContent, "title: rule max_size: at most 255 characters")
	errState    = util.ErrorWrap(util.ErrUnprocessableContent, "state: rule enum: one of open, dismissed, resolved")
)

// Level is the doer's alert level on repo.
func Level(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, p access_model.Permission) (model.Level, error) {
	return model.ViewLevel(ctx, repo, doer, p)
}

func mayChange(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, p access_model.Permission) error {
	if slithub_role_model.IsAuditor(ctx, doer) {
		return ErrAuditor
	}
	l, err := model.ViewLevel(ctx, repo, doer, p)
	if err != nil {
		return err
	}
	if l < model.LevelManage {
		return ErrManage
	}
	return nil
}

func viewOpts(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, p access_model.Permission) (model.FindOptions, error) {
	l, err := model.ViewLevel(ctx, repo, doer, p)
	if err != nil {
		return model.FindOptions{}, err
	}
	switch l {
	case model.LevelNone:
		return model.FindOptions{}, ErrRole
	case model.LevelOwn:
		return model.FindOptions{RepoID: repo.ID, AuthorID: doer.ID}, nil
	}
	return model.FindOptions{RepoID: repo.ID}, nil
}

// List lists the alerts of repo the doer may see (003 #1-#3): Own sees the detected alerts of his pushes, Manage all.
func List(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, p access_model.Permission, state string, lo db.ListOptions) ([]*model.Alert, int64, error) {
	o, err := viewOpts(ctx, doer, repo, p)
	if err != nil {
		return nil, 0, err
	}
	o.State, o.ListOptions = state, lo
	return model.FindAlerts(ctx, o)
}

// Get is one alert the doer may see; 404 when it is not listed for him.
func Get(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, p access_model.Permission, id int64) (*model.Alert, error) {
	o, err := viewOpts(ctx, doer, repo, p)
	if err != nil {
		return nil, err
	}
	a, err := model.GetAlert(ctx, repo.ID, id)
	if err != nil {
		return nil, err
	}
	if o.AuthorID > 0 && (a.Kind != model.KindDetected || a.AuthorID != o.AuthorID) {
		return nil, model.ErrAlertNotExist
	}
	return a, nil
}

// GetSettings returns the security settings at Own level and above.
func GetSettings(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, p access_model.Permission) (*model.Setting, error) {
	if _, err := viewOpts(ctx, doer, repo, p); err != nil {
		return nil, err
	}
	return model.GetSetting(ctx, repo.ID)
}

// SetSettings changes the security settings (009 #4); security_settings_set is recorded when the value changes.
func SetSettings(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, p access_model.Permission, secretScanning *bool) (*model.Setting, error) {
	if err := mayChange(ctx, doer, repo, p); err != nil {
		return nil, err
	}
	if secretScanning == nil {
		return nil, errScanReq
	}
	s := &model.Setting{RepoID: repo.ID, SecretScanning: *secretScanning, UpdatedBy: doer.ID}
	return s, db.WithTx(ctx, func(ctx context.Context) error {
		prev, err := model.SetSetting(ctx, s)
		if err != nil || prev == s.SecretScanning {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionSettingsSet, audit.ScopeFromRepository(repo),
			map[string]any{"secret_scanning": prev}, map[string]any{"secret_scanning": s.SecretScanning})
	})
}

func validState(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if !slices.Contains(model.States, s) {
		return "", errState
	}
	return s, nil
}

// Create records a manual alert (009 #5).
func Create(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, p access_model.Permission, title, state string) (*model.Alert, error) {
	if err := mayChange(ctx, doer, repo, p); err != nil {
		return nil, err
	}
	if strings.TrimSpace(title) == "" {
		return nil, errTitleReq
	}
	if utf8.RuneCountInString(title) > maxTitleLength {
		return nil, errTitleMax
	}
	if state == "" {
		state = model.StateOpen
	}
	state, err := validState(state)
	if err != nil {
		return nil, err
	}
	a := &model.Alert{RepoID: repo.ID, State: state, Kind: model.KindManual, Title: title, CreatedBy: doer.ID}
	return a, db.WithTx(ctx, func(ctx context.Context) error {
		if err := model.CreateAlert(ctx, a); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionAlertCreate, audit.ScopeFromRepository(repo), nil,
			map[string]any{"id": a.ID, "title": a.Title, "state": a.State})
	})
}

// SetState changes the state of an alert (009 #5); secret_alert_update is recorded when it changes.
func SetState(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, p access_model.Permission, id int64, state string) (*model.Alert, error) {
	if err := mayChange(ctx, doer, repo, p); err != nil {
		return nil, err
	}
	state, err := validState(state)
	if err != nil {
		return nil, err
	}
	var a *model.Alert
	err = db.WithTx(ctx, func(ctx context.Context) error {
		var err error
		if a, err = model.GetAlert(ctx, repo.ID, id); err != nil {
			return err
		}
		prev := a.State
		if prev == state {
			return nil
		}
		if err := model.UpdateState(ctx, a, state, doer.ID); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionAlertUpdate, audit.ScopeFromRepository(repo),
			map[string]any{"id": a.ID, "state": prev}, map[string]any{"id": a.ID, "state": state})
	})
	return a, err
}

// ToAPI converts alerts; Author is the login of the pusher ("" when unknown or manual).
func ToAPI(ctx context.Context, alerts ...*model.Alert) []*api.SlithubSecretAlert {
	names := map[int64]string{}
	out := make([]*api.SlithubSecretAlert, 0, len(alerts))
	for _, a := range alerts {
		if _, ok := names[a.AuthorID]; !ok && a.AuthorID > 0 {
			if u, err := user_model.GetUserByID(ctx, a.AuthorID); err == nil {
				names[a.AuthorID] = u.Name
			} else {
				names[a.AuthorID] = ""
			}
		}
		out = append(out, &api.SlithubSecretAlert{
			ID: a.ID, Kind: a.Kind, Title: a.Title, CommitSHA: a.CommitSHA, Path: a.Path, Pattern: a.Pattern,
			Author: names[a.AuthorID], State: a.State, Created: a.CreatedUnix.AsTime().UTC(), Updated: a.UpdatedUnix.AsTime().UTC(),
		})
	}
	return out
}
