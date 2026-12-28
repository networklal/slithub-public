// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package apps

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	apps_model "gitea.dev/models/slithub/apps"
	"gitea.dev/models/slithub/grouprole"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/timeutil"
	"gitea.dev/services/audit"
	repo_service "gitea.dev/services/repository"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_ratelimit "gitea.dev/services/slithub/ratelimit"
	slithub_setting "gitea.dev/services/slithub/setting"
)

// Account names an installation account: nil User is the instance.
type Account struct {
	User *user_model.User
}

func (a Account) target() string {
	switch {
	case a.User == nil:
		return apps_model.TargetInstance
	case a.User.IsOrganization():
		return apps_model.TargetOrganization
	}
	return apps_model.TargetUser
}

func (a Account) id() int64 {
	if a.User == nil {
		return 0
	}
	return a.User.ID
}

func (a Account) name() string {
	if a.User == nil {
		return "the instance"
	}
	return a.User.Name
}

func scopeOfAccount(ctx context.Context, target string, accountID int64) audit_model.EntityRef {
	if target == apps_model.TargetInstance {
		return audit.ScopeSystem()
	}
	return audit.ScopeFromUserID(ctx, accountID)
}

// nameGate returns the doer whose read access gates repository names: nil for an account owner, who may name every
// repository of the account (X13-28).
func nameGate(ctx context.Context, doer *user_model.User, acc Account) (*user_model.User, error) {
	owner, err := isAccountOwner(ctx, doer, acc.target(), acc.id())
	if err != nil || owner {
		return nil, err
	}
	return doer, nil
}

// resolveRepos finds the named repositories: relative to the account or owner/name of it; owner/name only on the
// instance (contract S34 section 2, naming default). A non-nil gate gets the not-found refusal for a repository it
// cannot read, so repository names cannot be probed (X13-28).
func resolveRepos(ctx context.Context, gate *user_model.User, acc Account, names []string) ([]*repo_model.Repository, error) {
	if len(names) == 0 {
		return nil, refuse(http.StatusUnprocessableEntity, "repositories", "required", "choose at least one repository")
	}
	if max := registry.Int(registry.KeyTokenRestrictionRepos, instance); int64(len(names)) > max {
		return nil, refuse(http.StatusUnprocessableEntity, "repositories", "max", "at most %d repositories", max)
	}
	out := []*repo_model.Repository{}
	seen := map[int64]bool{}
	for _, n := range names {
		repo, err := resolveRepo(ctx, gate, acc, n)
		if err != nil {
			return nil, err
		}
		if !seen[repo.ID] {
			seen[repo.ID] = true
			out = append(out, repo)
		}
	}
	return out, nil
}

func resolveRepo(ctx context.Context, gate *user_model.User, acc Account, n string) (*repo_model.Repository, error) {
	owner, name, full := strings.Cut(strings.TrimSpace(n), "/")
	if !full {
		if acc.User == nil {
			return nil, refuse(http.StatusUnprocessableEntity, "repositories", "format", "%s must be owner/name on an instance installation", n)
		}
		owner, name = acc.User.Name, owner
	} else if acc.User != nil && !strings.EqualFold(owner, acc.User.Name) {
		return nil, refuse(http.StatusUnprocessableEntity, "repositories", "exists", "%s not found in %s", n, acc.name())
	}
	repo, err := repo_model.GetRepositoryByOwnerAndName(ctx, owner, name)
	if err != nil {
		if repo_model.IsErrRepoNotExist(err) {
			return nil, refuse(http.StatusUnprocessableEntity, "repositories", "exists", "%s not found in %s", n, acc.name())
		}
		return nil, err
	}
	if gate != nil {
		p, err := access_model.GetDoerRepoPermission(ctx, repo, gate)
		if err != nil {
			return nil, err
		}
		if !p.HasAnyUnitAccessOrPublicAccess() {
			return nil, refuse(http.StatusUnprocessableEntity, "repositories", "exists", "%s not found in %s", n, acc.name())
		}
	}
	return repo, nil
}

// firstNotAdmin returns the first repository the doer does not administer, or nil.
func firstNotAdmin(ctx context.Context, doer *user_model.User, repos []*repo_model.Repository) (*repo_model.Repository, error) {
	for _, r := range repos {
		p, err := access_model.GetDoerRepoPermission(ctx, r, doer)
		if err != nil {
			return nil, err
		}
		if !p.IsAdmin() {
			return r, nil
		}
	}
	return nil, nil
}

// isAccountOwner: the user himself, an owner of the organisation, a site administrator for the instance.
func isAccountOwner(ctx context.Context, doer *user_model.User, target string, accountID int64) (bool, error) {
	switch target {
	case apps_model.TargetUser:
		return doer.ID == accountID, nil
	case apps_model.TargetOrganization:
		return grouprole.IsOwner(ctx, doer, accountID)
	}
	return doer.IsAdmin, nil
}

// Install installs app on chosen repositories of the account (BR-API-04-005 #1). A repository administrator whose
// installation needs approval gets a pending request instead (second result).
func Install(ctx context.Context, doer *user_model.User, appID int64, acc Account, names []string) (*apps_model.Installation, *apps_model.Request, error) {
	if err := checkWriter(ctx, doer); err != nil {
		return nil, nil, err
	}
	app, _, err := visibleApp(ctx, doer, appID)
	if err != nil {
		return nil, nil, err
	}
	target := acc.target()
	if app.Visibility == apps_model.VisibilityPrivate && acc.id() != app.OwnerID {
		return nil, nil, refuse(http.StatusForbidden, "app_id", "visibility", "this app installs only on its owner's account")
	}
	owner, err := isAccountOwner(ctx, doer, target, acc.id())
	if err != nil {
		return nil, nil, err
	}
	var gate *user_model.User
	if !owner {
		gate = doer
	}
	repos, err := resolveRepos(ctx, gate, acc, names)
	if err != nil {
		return nil, nil, err
	}
	if !owner {
		if target != apps_model.TargetOrganization {
			return nil, nil, refuse(http.StatusForbidden, "repositories", "owner", "only the owner of %s installs apps on it", acc.name())
		}
		if r, err := firstNotAdmin(ctx, doer, repos); err != nil {
			return nil, nil, err
		} else if r != nil {
			return nil, nil, refuse(http.StatusForbidden, "repositories", "admin", "you are not an administrator of %s", r.Name)
		}
		approval := registry.Bool(registry.KeyAppsInstallApproval, slithub_setting.ScopeOfOrg(acc.User))
		if approval || HasOrgLevel(apps_model.DecodePermissions(app.Permissions)) {
			req, err := createRequest(ctx, doer, app, acc.User, repos)
			return nil, req, err
		}
	}
	var inst *apps_model.Installation
	err = db.WithTx(ctx, func(ctx context.Context) error {
		inst, err = installTx(ctx, doer, app, target, acc.id(), repos)
		return err
	})
	return inst, nil, err
}

// installTx creates or extends the installation of app on the account with repos.
func installTx(ctx context.Context, doer *user_model.User, app *apps_model.App, target string, accountID int64, repos []*repo_model.Repository) (*apps_model.Installation, error) {
	inst, err := apps_model.FindInstallation(ctx, app.ID, accountID, target)
	if err != nil {
		return nil, err
	}
	now := timeutil.TimeStampNow()
	if inst == nil {
		active := WithinTarget(apps_model.DecodePermissions(app.Permissions), target)
		inst = &apps_model.Installation{
			AppID: app.ID, AccountID: accountID, Target: target, Permissions: apps_model.Encode(active),
			Events: apps_model.Encode(EventsWithin(apps_model.DecodeList[string](app.Events), active)), CreatedBy: doer.ID, CreatedUnix: now, UpdatedUnix: now,
		}
		if err := db.Insert(ctx, inst); err != nil {
			return nil, err
		}
		if target != apps_model.TargetInstance {
			if inst.OwnerHookID, err = createHook(ctx, app, inst, 0, accountID); err != nil {
				return nil, err
			}
			if _, err := db.GetEngine(ctx).ID(inst.ID).Cols("owner_hook_id").Update(inst); err != nil {
				return nil, err
			}
		}
	}
	rows, err := apps_model.InstallationRepos(ctx, inst.ID)
	if err != nil {
		return nil, err
	}
	have := map[int64]bool{}
	for _, r := range rows {
		have[r.RepoID] = true
	}
	added := []int64{}
	for _, r := range repos {
		if !have[r.ID] {
			added = append(added, r.ID)
		}
	}
	if max := registry.Int(registry.KeyTokenRestrictionRepos, instance); int64(len(rows)+len(added)) > max {
		return nil, refuse(http.StatusUnprocessableEntity, "repositories", "max", "at most %d repositories", max)
	}
	bot, err := user_model.GetUserByID(ctx, app.BotID)
	if err != nil {
		return nil, err
	}
	mode := Mode(apps_model.DecodePermissions(inst.Permissions))
	for _, r := range repos {
		if have[r.ID] {
			continue
		}
		row := &apps_model.InstallationRepo{InstallationID: inst.ID, RepoID: r.ID}
		if row.WebhookID, err = createHook(ctx, app, inst, r.ID, 0); err != nil {
			return nil, err
		}
		if err := db.Insert(ctx, row); err != nil {
			return nil, err
		}
		other, err := botMode(ctx, app, r.ID, inst.ID)
		if err != nil {
			return nil, err
		}
		if err := repo_service.AddOrUpdateCollaborator(ctx, r, bot, max(mode, other)); err != nil {
			return nil, err
		}
	}
	return inst, slithub_audit.RecordTxWith(ctx, doer, ActionAppInstall, scopeOfAccount(ctx, target, accountID), nil,
		map[string]any{"installation_id": inst.ID, "app_id": app.ID, "target": target, "repo_ids": added, "permissions": apps_model.DecodePermissions(inst.Permissions)},
		map[string]any{"app": app.Name})
}

// botMode is the highest collaboration mode the app's installations other than skipInstID need on the repository;
// AccessModeNone when none holds it (X13-33: two installations share one bot collaboration).
func botMode(ctx context.Context, app *apps_model.App, repoID, skipInstID int64) (perm.AccessMode, error) {
	insts, err := apps_model.ListInstallations(ctx, "app_id = ? AND id <> ?", app.ID, skipInstID)
	if err != nil {
		return perm.AccessModeNone, err
	}
	best := perm.AccessModeNone
	for _, inst := range insts {
		has, err := db.GetEngine(ctx).Where("installation_id = ? AND repo_id = ?", inst.ID, repoID).Exist(new(apps_model.InstallationRepo))
		if err != nil {
			return perm.AccessModeNone, err
		}
		if has {
			best = max(best, Mode(apps_model.DecodePermissions(inst.Permissions)))
		}
	}
	return best, nil
}

// applyActive stores the installation with the active set, updates the bot's collaborations and the webhooks.
func applyActive(ctx context.Context, app *apps_model.App, inst *apps_model.Installation, active apps_model.Permissions) error {
	inst.Permissions = apps_model.Encode(active)
	inst.Events = apps_model.Encode(EventsWithin(apps_model.DecodeList[string](app.Events), active))
	inst.UpdatedUnix = timeutil.TimeStampNow()
	if _, err := db.GetEngine(ctx).ID(inst.ID).Cols("permissions", "events", "pending_permissions", "updated_unix").Update(inst); err != nil {
		return err
	}
	bot, err := user_model.GetUserByID(ctx, app.BotID)
	if err != nil {
		return err
	}
	rows, err := liveRepos(ctx, inst)
	if err != nil {
		return err
	}
	for _, row := range rows {
		other, err := botMode(ctx, app, row.repo.ID, inst.ID)
		if err != nil {
			return err
		}
		if err := repo_service.AddOrUpdateCollaborator(ctx, row.repo, bot, max(Mode(active), other)); err != nil {
			return err
		}
	}
	// A lowered set ends every live token wider than it at once (X13-58, BR-API-04-002 Rule 2).
	if err := deleteTokens(ctx, app, inst, func(t *apps_model.Token) (bool, error) {
		return Exceeds(apps_model.DecodePermissions(t.Permissions), active), nil
	}); err != nil {
		return err
	}
	return syncHooks(ctx, app, inst)
}

type liveRepo struct {
	row  *apps_model.InstallationRepo
	repo *repo_model.Repository
}

// liveRepos returns the repository rows whose repository exists and drops the others with their webhooks.
func liveRepos(ctx context.Context, inst *apps_model.Installation) ([]liveRepo, error) {
	rows, err := apps_model.InstallationRepos(ctx, inst.ID)
	if err != nil {
		return nil, err
	}
	out := []liveRepo{}
	for _, row := range rows {
		repo, err := repo_model.GetRepositoryByID(ctx, row.RepoID)
		if repo_model.IsErrRepoNotExist(err) {
			if _, err := db.GetEngine(ctx).ID(row.ID).Delete(new(apps_model.InstallationRepo)); err != nil {
				return nil, err
			}
			if err := deleteHook(ctx, row.WebhookID); err != nil {
				return nil, err
			}
			continue
		} else if err != nil {
			return nil, err
		}
		if left(inst, repo) { // X15-28: the repository left the account (backstop of the transfer hook)
			if err := dropRepo(ctx, inst, row, repo); err != nil {
				return nil, err
			}
			continue
		}
		out = append(out, liveRepo{row, repo})
	}
	return out, nil
}

func init() {
	apps_model.RepoTransferred = dropTransferred
}

// left reports whether repo no longer belongs to the account of a user or organisation installation; an instance
// installation spans owners (BR-API-04-007 #6).
func left(inst *apps_model.Installation, repo *repo_model.Repository) bool {
	return inst.Target != apps_model.TargetInstance && repo.OwnerID != inst.AccountID
}

// dropTransferred drops repo from every installation whose account it left (X15-28, D-167); called inside the
// transfer transaction.
func dropTransferred(ctx context.Context, repo *repo_model.Repository) error {
	var rows []*apps_model.InstallationRepo
	if err := db.GetEngine(ctx).Where("repo_id = ?", repo.ID).Asc("id").Find(&rows); err != nil {
		return err
	}
	for _, row := range rows {
		inst, err := apps_model.GetInstallation(ctx, row.InstallationID)
		if err != nil {
			return err
		}
		if inst != nil && left(inst, repo) {
			if err := dropRepo(ctx, inst, row, repo); err != nil {
				return err
			}
		}
	}
	return nil
}

// dropRepo removes one repository from an installation: the row, its app webhook, and the bot collaboration down to
// what the app's other installations still need. No audit event of its own, as the drop of a deleted repository: the
// transfer is the recorded change.
func dropRepo(ctx context.Context, inst *apps_model.Installation, row *apps_model.InstallationRepo, repo *repo_model.Repository) error {
	if _, err := db.GetEngine(ctx).ID(row.ID).Delete(new(apps_model.InstallationRepo)); err != nil {
		return err
	}
	if err := deleteHook(ctx, row.WebhookID); err != nil {
		return err
	}
	app, err := apps_model.GetApp(ctx, inst.AppID)
	if err != nil || app == nil {
		return err
	}
	bot, err := user_model.GetUserByID(ctx, app.BotID)
	if user_model.IsErrUserNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	mode, err := botMode(ctx, app, repo.ID, inst.ID)
	if err != nil {
		return err
	}
	if mode == perm.AccessModeNone {
		return repo_service.DeleteCollaboration(ctx, repo, bot)
	}
	return repo_service.AddOrUpdateCollaborator(ctx, repo, bot, mode)
}

// uninstallTx removes collaborations, webhooks, tokens and rows of an installation.
func uninstallTx(ctx context.Context, doer *user_model.User, app *apps_model.App, inst *apps_model.Installation) error {
	rows, err := liveRepos(ctx, inst)
	if err != nil {
		return err
	}
	bot, err := user_model.GetUserByID(ctx, app.BotID)
	if err != nil && !user_model.IsErrUserNotExist(err) {
		return err
	}
	repoIDs := []int64{}
	for _, r := range rows {
		repoIDs = append(repoIDs, r.repo.ID)
		if bot != nil {
			other, err := botMode(ctx, app, r.repo.ID, inst.ID)
			if err != nil {
				return err
			}
			if other == perm.AccessModeNone {
				err = repo_service.DeleteCollaboration(ctx, r.repo, bot)
			} else {
				err = repo_service.AddOrUpdateCollaborator(ctx, r.repo, bot, other)
			}
			if err != nil {
				return err
			}
		}
		if err := deleteHook(ctx, r.row.WebhookID); err != nil {
			return err
		}
	}
	if err := deleteHook(ctx, inst.OwnerHookID); err != nil {
		return err
	}
	if err := deleteTokens(ctx, app, inst, nil); err != nil {
		return err
	}
	if _, err := apps_model.DeleteInstallationRows(ctx, inst); err != nil {
		return err
	}
	return slithub_audit.RecordTxWith(ctx, doer, ActionAppUninstall, scopeOfAccount(ctx, inst.Target, inst.AccountID),
		map[string]any{"installation_id": inst.ID, "app_id": app.ID, "target": inst.Target, "repo_ids": repoIDs}, nil, map[string]any{"app": app.Name})
}

// Filter limits an installation route to one target and account; Any (admin routes) admits every installation.
type Filter struct {
	Target    string
	AccountID int64
	Any       bool
}

func (f Filter) admits(inst *apps_model.Installation) bool {
	return f.Any || (inst.Target == f.Target && inst.AccountID == f.AccountID)
}

// FilterOf is the filter of an account route.
func FilterOf(acc Account) Filter {
	return Filter{Target: acc.target(), AccountID: acc.id()}
}

func loadInstallation(ctx context.Context, f Filter, id int64) (*apps_model.Installation, *apps_model.App, error) {
	inst, err := apps_model.GetInstallation(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	notFound := refuse(http.StatusNotFound, "installation", "exists", "installation not found")
	if inst == nil || !f.admits(inst) {
		return nil, nil, notFound
	}
	app, err := apps_model.GetApp(ctx, inst.AppID)
	if err != nil {
		return nil, nil, err
	}
	if app == nil {
		return nil, nil, notFound
	}
	return inst, app, nil
}

// Uninstall removes an installation; the account owner decides (BR-API-04-005).
func Uninstall(ctx context.Context, doer *user_model.User, f Filter, id int64) error {
	if err := checkWriter(ctx, doer); err != nil {
		return err
	}
	inst, app, err := loadInstallation(ctx, f, id)
	if err != nil {
		return err
	}
	if ok, err := isAccountOwner(ctx, doer, inst.Target, inst.AccountID); err != nil {
		return err
	} else if !ok && !doer.IsAdmin {
		return refuse(http.StatusForbidden, "installation", "owner", "only the account owner uninstalls apps")
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		return uninstallTx(ctx, doer, app, inst)
	})
}

// ApprovePermissions activates the pending permission set; only the account owner approves (BR-API-04-005 #5).
func ApprovePermissions(ctx context.Context, doer *user_model.User, f Filter, id int64) (*api.SlithubAppInstallation, error) {
	if err := checkWriter(ctx, doer); err != nil {
		return nil, err
	}
	inst, app, err := loadInstallation(ctx, f, id)
	if err != nil {
		return nil, err
	}
	if ok, err := isAccountOwner(ctx, doer, inst.Target, inst.AccountID); err != nil {
		return nil, err
	} else if !ok {
		return nil, refuse(http.StatusForbidden, "permissions", "owner", "only the account owner approves updated permissions")
	}
	if inst.PendingPermissions == "" {
		return nil, refuse(http.StatusConflict, "permissions", "pending", "no updated permissions wait for approval")
	}
	before := apps_model.DecodePermissions(inst.Permissions)
	active := WithinTarget(apps_model.DecodePermissions(inst.PendingPermissions), inst.Target)
	inst.PendingPermissions = ""
	err = db.WithTx(ctx, func(ctx context.Context) error {
		if err := applyActive(ctx, app, inst, active); err != nil {
			return err
		}
		return slithub_audit.RecordTxWith(ctx, doer, ActionAppPermissionsApprove, scopeOfAccount(ctx, inst.Target, inst.AccountID),
			map[string]any{"installation_id": inst.ID, "permissions": before}, map[string]any{"installation_id": inst.ID, "permissions": active},
			map[string]any{"app": app.Name})
	})
	if err != nil {
		return nil, err
	}
	return InstallationAPI(ctx, app, inst, "update")
}

// ListInstallations lists the installations admitted by f; for an app (appID > 0) the doer must manage it.
func ListInstallations(ctx context.Context, doer *user_model.User, f Filter, appID int64) ([]*api.SlithubAppInstallation, error) {
	var insts []*apps_model.Installation
	var err error
	if appID > 0 {
		if _, err := managedApp(ctx, doer, appID); err != nil {
			return nil, err
		}
		insts, err = apps_model.ListInstallations(ctx, "app_id = ?", appID)
	} else if f.Any {
		insts, err = apps_model.ListInstallations(ctx, "target = ?", apps_model.TargetInstance)
	} else {
		if ok, err := isAccountOwner(ctx, doer, f.Target, f.AccountID); err != nil {
			return nil, err
		} else if !ok {
			return nil, refuse(http.StatusForbidden, "installation", "owner", "only the account owner lists its installations")
		}
		insts, err = apps_model.ListInstallations(ctx, "target = ? AND account_id = ?", f.Target, f.AccountID)
	}
	if err != nil {
		return nil, err
	}
	out := []*api.SlithubAppInstallation{}
	for _, inst := range insts {
		app, err := apps_model.GetApp(ctx, inst.AppID)
		if err != nil {
			return nil, err
		}
		if app == nil {
			continue
		}
		v, err := InstallationAPI(ctx, app, inst, "")
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// InstallationAPI converts an installation; action "install" or "update" adds the setup redirect.
func InstallationAPI(ctx context.Context, app *apps_model.App, inst *apps_model.Installation, action string) (*api.SlithubAppInstallation, error) {
	rows, err := liveRepos(ctx, inst)
	if err != nil {
		return nil, err
	}
	out := &api.SlithubAppInstallation{
		ID: inst.ID, AppID: inst.AppID, Target: inst.Target, Repositories: []string{},
		ActivePermissions: apps_model.DecodePermissions(inst.Permissions), PendingPermissions: apps_model.DecodePermissions(inst.PendingPermissions),
		Events: nonNil(apps_model.DecodeList[string](inst.Events)), Created: inst.CreatedUnix.AsTime().UTC(),
	}
	if inst.Target != apps_model.TargetInstance {
		u := appUser(ctx, inst.AccountID)
		out.Account = &u
	}
	for _, r := range rows {
		out.Repositories = append(out.Repositories, r.repo.FullName())
	}
	if action != "" && app.SetupURL != "" {
		sep := "?"
		if strings.Contains(app.SetupURL, "?") {
			sep = "&"
		}
		out.SetupRedirect = fmt.Sprintf("%s%sinstallation_id=%d&setup_action=%s", app.SetupURL, sep, inst.ID, action)
	}
	out.RateLimit, err = slithub_ratelimit.InstallationLimit(ctx, inst)
	if err != nil {
		return nil, err
	}
	return out, nil
}
