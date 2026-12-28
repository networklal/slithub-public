// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package apps

import (
	"context"
	"net/http"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	apps_model "gitea.dev/models/slithub/apps"
	"gitea.dev/models/slithub/grouprole"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/timeutil"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_setting "gitea.dev/services/slithub/setting"
)

func createRequest(ctx context.Context, doer *user_model.User, app *apps_model.App, org *user_model.User, repos []*repo_model.Repository) (*apps_model.Request, error) {
	ids := make([]int64, 0, len(repos))
	for _, r := range repos {
		ids = append(ids, r.ID)
	}
	req := &apps_model.Request{
		AppID: app.ID, OrgID: org.ID, RequesterID: doer.ID, RepoIDs: apps_model.Encode(ids), Status: apps_model.StatusPending,
		CreatedUnix: timeutil.TimeStampNow(),
	}
	return req, db.WithTx(ctx, func(ctx context.Context) error {
		if err := db.Insert(ctx, req); err != nil {
			return err
		}
		return slithub_audit.RecordTxWith(ctx, doer, ActionAppInstallRequest, audit.ScopeFromUser(org), nil,
			map[string]any{"request_id": req.ID, "app_id": app.ID, "repo_ids": ids, "status": req.Status}, map[string]any{"app": app.Name})
	})
}

// Request asks the owners of org to install app on chosen repositories; apps.who_may_request decides who may ask
// (BR-API-04-005 #2, Rule 1).
func Request(ctx context.Context, doer *user_model.User, appID int64, org *user_model.User, names []string) (*apps_model.Request, error) {
	if err := checkWriter(ctx, doer); err != nil {
		return nil, err
	}
	app, _, err := visibleApp(ctx, doer, appID)
	if err != nil {
		return nil, err
	}
	if app.Visibility == apps_model.VisibilityPrivate && org.ID != app.OwnerID {
		return nil, refuse(http.StatusForbidden, "app_id", "visibility", "this app installs only on its owner's account")
	}
	who := registry.String(registry.KeyAppsWhoMayRequest, slithub_setting.ScopeOfOrg(org))
	if who == registry.AppsRequestNobody {
		return nil, refuse(http.StatusForbidden, "request", "who_may_request", "app requests are not allowed in %s", org.Name)
	}
	gate, err := nameGate(ctx, doer, Account{User: org})
	if err != nil {
		return nil, err
	}
	if gate != nil {
		// The rule is checked before names are resolved when it holds whatever names are sent, so a refused
		// user learns nothing about repository names (BR-API-04-005 #7) and the name gate stays for the rest (X13-28).
		if err := refuseWhoBeforeNames(ctx, doer, org, who); err != nil {
			return nil, err
		}
	}
	repos, err := resolveRepos(ctx, gate, Account{User: org}, names)
	if err != nil {
		return nil, err
	}
	notAdmin, err := firstNotAdmin(ctx, doer, repos)
	if err != nil {
		return nil, err
	}
	if notAdmin != nil {
		if who == registry.AppsRequestRepoAdmins {
			return nil, refuse(http.StatusForbidden, "request", "who_may_request", "only repository administrators may request apps in %s", org.Name)
		}
		member, err := organization.IsOrganizationMember(ctx, org.ID, doer.ID)
		if err != nil {
			return nil, err
		}
		if !member {
			return nil, refuse(http.StatusForbidden, "request", "who_may_request", "only members and repository administrators may request apps in %s", org.Name)
		}
	}
	return createRequest(ctx, doer, app, org, repos)
}

// refuseWhoBeforeNames refuses a doer who administers no repository of org and whom the who-may-request rule
// refuses as such (repo_admins; members for a non-member): the 403 of the rule, before any name is resolved.
func refuseWhoBeforeNames(ctx context.Context, doer, org *user_model.User, who string) error {
	if doer.IsAdmin {
		return nil
	}
	admin, err := administersAnyRepo(ctx, doer, org)
	if err != nil || admin {
		return err
	}
	if who == registry.AppsRequestRepoAdmins {
		return refuse(http.StatusForbidden, "request", "who_may_request", "only repository administrators may request apps in %s", org.Name)
	}
	member, err := organization.IsOrganizationMember(ctx, org.ID, doer.ID)
	if err != nil || member {
		return err
	}
	return refuse(http.StatusForbidden, "request", "who_may_request", "only members and repository administrators may request apps in %s", org.Name)
}

func requireOrgOwner(ctx context.Context, doer, org *user_model.User) error {
	ok, err := grouprole.IsOwner(ctx, doer, org.ID)
	if err != nil {
		return err
	}
	if !ok {
		return refuse(http.StatusForbidden, "request", "owner", "only an owner of %s decides app requests", org.Name)
	}
	return nil
}

// ListRequests lists the requests of org for its owners, pending first.
func ListRequests(ctx context.Context, doer, org *user_model.User, opts db.ListOptions) ([]*api.SlithubAppInstallRequest, int64, error) {
	if err := requireOrgOwner(ctx, doer, org); err != nil {
		return nil, 0, err
	}
	rows, total, err := apps_model.ListRequests(ctx, org.ID, opts)
	if err != nil {
		return nil, 0, err
	}
	out := make([]*api.SlithubAppInstallRequest, 0, len(rows))
	for _, r := range rows {
		out = append(out, RequestAPI(ctx, r))
	}
	return out, total, nil
}

// Decide approves (installing as the owner) or denies a pending request (BR-API-04-005 #3, #4).
func Decide(ctx context.Context, doer, org *user_model.User, id int64, approve bool) (*apps_model.Request, error) {
	if err := checkWriter(ctx, doer); err != nil {
		return nil, err
	}
	if err := requireOrgOwner(ctx, doer, org); err != nil {
		return nil, err
	}
	req, err := apps_model.GetRequest(ctx, id)
	if err != nil {
		return nil, err
	}
	if req == nil || req.OrgID != org.ID {
		return nil, refuse(http.StatusNotFound, "request", "exists", "request not found")
	}
	if req.Status != apps_model.StatusPending {
		return nil, refuse(http.StatusConflict, "request", "pending", "the request is already %s", req.Status)
	}
	app, err := apps_model.GetApp(ctx, req.AppID)
	if err != nil {
		return nil, err
	}
	if app == nil {
		return nil, errAppNotFound
	}
	// The app may have turned private since the request; approval re-checks it, denial does not (X13-28).
	if approve && app.Visibility == apps_model.VisibilityPrivate && app.OwnerID != org.ID {
		return nil, refuse(http.StatusForbidden, "app_id", "visibility", "this app installs only on its owner's account")
	}
	var repos []*repo_model.Repository
	for _, rid := range apps_model.DecodeList[int64](req.RepoIDs) {
		if r, err := repo_model.GetRepositoryByID(ctx, rid); err == nil && r.OwnerID == org.ID {
			repos = append(repos, r)
		} else if err != nil && !repo_model.IsErrRepoNotExist(err) {
			return nil, err
		}
	}
	action, status := ActionAppInstallRequestDeny, apps_model.StatusDenied
	if approve {
		action, status = ActionAppInstallRequestApprove, apps_model.StatusApproved
	}
	err = db.WithTx(ctx, func(ctx context.Context) error {
		if approve && len(repos) > 0 {
			if _, err := installTx(ctx, doer, app, apps_model.TargetOrganization, org.ID, repos); err != nil {
				return err
			}
		}
		req.Status, req.DecidedBy, req.DecidedUnix = status, doer.ID, timeutil.TimeStampNow()
		if n, err := db.GetEngine(ctx).ID(req.ID).Where("status = ?", apps_model.StatusPending).Cols("status", "decided_by", "decided_unix").Update(req); err != nil {
			return err
		} else if n == 0 {
			return refuse(http.StatusConflict, "request", "pending", "the request is already decided")
		}
		return slithub_audit.RecordTxWith(ctx, doer, action, audit.ScopeFromUser(org), map[string]any{"request_id": req.ID, "status": apps_model.StatusPending},
			map[string]any{"request_id": req.ID, "status": status, "app_id": app.ID}, map[string]any{"app": app.Name})
	})
	if err != nil {
		return nil, err
	}
	return req, nil
}

// RequestAPI converts a request.
func RequestAPI(ctx context.Context, r *apps_model.Request) *api.SlithubAppInstallRequest {
	out := &api.SlithubAppInstallRequest{
		ID: r.ID, AppID: r.AppID, Requester: appUser(ctx, r.RequesterID), Repositories: []string{}, Status: r.Status,
		Created: r.CreatedUnix.AsTime().UTC(),
	}
	if app, err := apps_model.GetApp(ctx, r.AppID); err == nil && app != nil {
		out.AppName = app.Name
	}
	for _, id := range apps_model.DecodeList[int64](r.RepoIDs) {
		if repo, err := repo_model.GetRepositoryByID(ctx, id); err == nil {
			out.Repositories = append(out.Repositories, repo.FullName())
		}
	}
	return out
}
