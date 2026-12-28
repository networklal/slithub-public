// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package setting

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	slithub_setting_model "gitea.dev/models/slithub/setting"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
)

const documentVersion = 1

var scopeOrder = map[string]int{string(registry.ScopeInstance): 0, string(registry.ScopeOrg): 1, string(registry.ScopeRepo): 2}

type target struct {
	kind string
	id   int64
	key  string
}

// names gives the org names and repo full names of rows; deleted ones are missing.
func names(ctx context.Context, rows []*slithub_setting_model.Setting) (map[int64]*user_model.User, map[int64]*repo_model.Repository, error) {
	var orgIDs, repoIDs []int64
	for _, r := range rows {
		switch registry.ScopeKind(r.ScopeKind) {
		case registry.ScopeOrg:
			orgIDs = append(orgIDs, r.ScopeID)
		case registry.ScopeRepo:
			repoIDs = append(repoIDs, r.ScopeID)
		}
	}
	orgs, err := user_model.GetUsersMapByIDs(ctx, orgIDs)
	if err != nil {
		return nil, nil, err
	}
	repos, err := repo_model.GetRepositoriesMapByIDs(ctx, repoIDs)
	if err != nil {
		return nil, nil, err
	}
	for _, r := range repos {
		if err := r.LoadOwner(ctx); err != nil {
			return nil, nil, err
		}
	}
	return orgs, repos, nil
}

// Export returns every stored value with a known key and an existing scope; site administrators only.
func Export(ctx context.Context, doer *user_model.User) (*structs.SlithubSettingsDocument, error) {
	if doer == nil || !doer.IsAdmin {
		return nil, util.ErrPermissionDenied
	}
	rows, err := slithub_setting_model.All(ctx)
	if err != nil {
		return nil, err
	}
	orgs, repos, err := names(ctx, rows)
	if err != nil {
		return nil, err
	}
	items := make([]structs.SlithubSettingsDocumentItem, 0, len(rows))
	for _, r := range rows {
		v, ok := r.Decode()
		if !ok {
			continue
		}
		it := structs.SlithubSettingsDocumentItem{Scope: r.ScopeKind, Key: r.SettingKey, Value: v, Locked: r.Locked}
		switch registry.ScopeKind(r.ScopeKind) {
		case registry.ScopeInstance:
		case registry.ScopeOrg:
			o := orgs[r.ScopeID]
			if o == nil || !o.IsOrganization() {
				continue
			}
			it.Org = o.Name
		case registry.ScopeRepo:
			rp := repos[r.ScopeID]
			if rp == nil {
				continue
			}
			it.Repo = rp.FullName()
		default:
			continue
		}
		items = append(items, it)
	}
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if a.Scope != b.Scope {
			return scopeOrder[a.Scope] < scopeOrder[b.Scope]
		}
		if a.Org+a.Repo != b.Org+b.Repo {
			return a.Org+a.Repo < b.Org+b.Repo
		}
		return a.Key < b.Key
	})
	return &structs.SlithubSettingsDocument{Version: documentVersion, ExportedAt: time.Now().UTC().Truncate(time.Second), Settings: items}, nil
}

type wanted struct {
	target
	orgID int64
	item  structs.SlithubSettingsDocumentItem
	row   *slithub_setting_model.Setting
	ref   audit_model.EntityRef
}

// resolveItem finds the scope of a document item; it returns a validation message or an error.
func resolveItem(ctx context.Context, it structs.SlithubSettingsDocumentItem) (s registry.Scope, ref audit_model.EntityRef, msg string, err error) {
	switch registry.ScopeKind(it.Scope) {
	case registry.ScopeInstance:
		return ScopeInstance(), audit.ScopeSystem(), "", nil
	case registry.ScopeOrg:
		org, err := organization.GetOrgByName(ctx, it.Org)
		if organization.IsErrOrgNotExist(err) {
			return s, ref, fmt.Sprintf("org: rule scope_not_found: organisation %q does not exist", it.Org), nil
		} else if err != nil {
			return s, ref, "", err
		}
		return ScopeOfOrg(org.AsUser()), audit.ScopeFromUser(org.AsUser()), "", nil
	case registry.ScopeRepo:
		owner, name, _ := strings.Cut(it.Repo, "/")
		repo, err := repo_model.GetRepositoryByOwnerAndName(ctx, owner, name)
		if repo_model.IsErrRepoNotExist(err) {
			return s, ref, fmt.Sprintf("repo: rule scope_not_found: repository %q does not exist", it.Repo), nil
		} else if err != nil {
			return s, ref, "", err
		}
		s, err := ScopeOfRepo(ctx, repo)
		return s, audit.ScopeFromRepository(repo), "", err
	}
	return s, ref, fmt.Sprintf("scope: rule format: scope must be instance, org or repo, not %q", it.Scope), nil
}

func state(row *slithub_setting_model.Setting) *structs.SlithubSettingState {
	if row == nil {
		return nil
	}
	v, _ := row.Decode()
	return &structs.SlithubSettingState{Value: v, Locked: row.Locked}
}

// Apply makes the stored values equal doc (D11); with dryRun it only lists the changes. Site administrators only.
func Apply(ctx context.Context, doer *user_model.User, doc *structs.SlithubSettingsDocument, dryRun bool) (*structs.SlithubSettingsApplyResult, error) {
	if doer == nil || !doer.IsAdmin {
		return nil, util.ErrPermissionDenied
	}
	var errs []string
	if doc.Version != documentVersion {
		errs = append(errs, fmt.Sprintf("version: rule format: version must be %d", documentVersion))
	}
	var want []*wanted
	seen := map[target]bool{}
	for i, it := range doc.Settings {
		p := fmt.Sprintf("settings[%d].", i)
		e, ok := registry.Lookup(it.Key)
		if !ok {
			errs = append(errs, fmt.Sprintf("%skey: rule unknown_key: %s is not a registry entry", p, it.Key))
			continue
		}
		s, ref, msg, err := resolveItem(ctx, it)
		if err != nil {
			return nil, err
		}
		if msg != "" {
			errs = append(errs, p+msg)
			continue
		}
		v, err := registry.Validate(e, s.Kind, it.Value)
		if err != nil {
			errs = append(errs, p+err.Error())
			continue
		}
		if err := verifyOnWrite(ctx, it.Key, v); err != nil {
			errs = append(errs, p+err.Error())
			continue
		}
		if it.Locked && s.Kind == registry.ScopeRepo {
			errs = append(errs, fmt.Sprintf("%slocked: rule lock_scope: %s cannot be locked at repo scope", p, it.Key))
			continue
		} else if it.Locked && !e.CanLockAt(s.Kind) {
			errs = append(errs, fmt.Sprintf("%slocked: rule lockable: %s cannot be locked at %s scope", p, it.Key, s.Kind))
			continue
		}
		t := target{string(s.Kind), s.ID, it.Key}
		if seen[t] {
			errs = append(errs, fmt.Sprintf("%skey: rule duplicate: %s appears twice at this scope", p, it.Key))
			continue
		}
		seen[t] = true
		text, err := encode(v)
		if err != nil {
			return nil, err
		}
		if e.Unit == registry.UnitBackup { // D-166, X16f 4.8: only the backup service writes backup settings
			cur, has, err := slithub_setting_model.Get(ctx, s.Kind, s.ID, it.Key)
			if err != nil {
				return nil, err
			}
			if !has || cur.Value != text || cur.Locked != it.Locked {
				errs = append(errs, fmt.Sprintf("%skey: rule unit: %s is a backup setting; change it through PUT /api/v1/admin/backup/settings", p, it.Key))
			}
			continue // an item equal to the stored row changes nothing
		}
		want = append(want, &wanted{target: t, orgID: s.OrgID, item: it, ref: ref,
			row: &slithub_setting_model.Setting{ScopeKind: t.kind, ScopeID: t.id, SettingKey: t.key, Value: text, Locked: it.Locked}})
	}
	for _, w := range want {
		for _, l := range want {
			if !l.row.Locked || l.key != w.key || l == w {
				continue
			}
			if (l.kind == string(registry.ScopeInstance) && w.kind != l.kind) ||
				(l.kind == string(registry.ScopeOrg) && w.kind == string(registry.ScopeRepo) && w.orgID == l.id) {
				errs = append(errs, fmt.Sprintf("settings: rule locked: %s at %s scope is below a lock at %s scope", w.key, w.kind, l.kind))
			}
		}
	}
	if len(errs) > 0 {
		return nil, util.ErrorWrap(util.ErrUnprocessableContent, "%s", strings.Join(errs, "; "))
	}

	type step struct {
		action    audit_model.Action
		ref       audit_model.EntityRef
		cur, next *slithub_setting_model.Setting
	}
	// plan compares want with the stored rows; a real apply runs it inside the transaction of the writes, so a row
	// or lock committed meanwhile is part of the comparison (review, race).
	plan := func(ctx context.Context) (*structs.SlithubSettingsApplyResult, []step, error) {
		rows, err := slithub_setting_model.All(ctx)
		if err != nil {
			return nil, nil, err
		}
		current := map[target]*slithub_setting_model.Setting{}
		for _, r := range rows {
			if e, ok := registry.Lookup(r.SettingKey); ok && e.Unit != registry.UnitBackup { // shortcut: rows of keys this binary does not know stay untouched; backup rows stay too (X16f 4.8)
				current[target{r.ScopeKind, r.ScopeID, r.SettingKey}] = r
			}
		}
		var steps []step
		res := &structs.SlithubSettingsApplyResult{DryRun: dryRun, Changes: []structs.SlithubSettingChange{}}
		add := func(action audit_model.Action, ref audit_model.EntityRef, it structs.SlithubSettingsDocumentItem, cur, next *slithub_setting_model.Setting) {
			steps = append(steps, step{action, ref, cur, next})
			res.Changes = append(res.Changes, structs.SlithubSettingChange{
				Action: string(action), Scope: it.Scope, Org: it.Org, Repo: it.Repo, Key: it.Key, Before: state(cur), After: state(next),
			})
		}
		for _, w := range want {
			cur := current[w.target]
			delete(current, w.target)
			switch {
			case cur == nil || cur.Value != w.row.Value:
				if cur != nil {
					w.row.ID = cur.ID
				}
				add(ActionSet, w.ref, w.item, cur, w.row)
			case cur.Locked != w.row.Locked:
				w.row.ID = cur.ID
				action := ActionUnlock
				if w.row.Locked {
					action = ActionLock
				}
				add(action, w.ref, w.item, cur, w.row)
			}
		}
		gone := make([]*slithub_setting_model.Setting, 0, len(current))
		for _, r := range current {
			gone = append(gone, r)
		}
		sort.Slice(gone, func(i, j int) bool { return gone[i].ID < gone[j].ID })
		orgs, repos, err := names(ctx, gone)
		if err != nil {
			return nil, nil, err
		}
		for _, r := range gone {
			it := structs.SlithubSettingsDocumentItem{Scope: r.ScopeKind, Key: r.SettingKey}
			ref := audit.ScopeSystem()
			switch registry.ScopeKind(r.ScopeKind) {
			case registry.ScopeOrg:
				ref = audit_model.EntityRef{Type: audit_model.ScopeOrganization, ID: r.ScopeID}
				if o := orgs[r.ScopeID]; o != nil {
					it.Org, ref = o.Name, audit.ScopeFromUser(o)
				}
			case registry.ScopeRepo:
				ref = audit_model.EntityRef{Type: audit_model.ScopeRepository, ID: r.ScopeID}
				if rp := repos[r.ScopeID]; rp != nil {
					it.Repo, ref = rp.FullName(), audit.ScopeFromRepository(rp)
				}
			}
			add(ActionUnset, ref, it, r, nil)
		}
		return res, steps, nil
	}
	if dryRun {
		res, _, err := plan(ctx)
		return res, err
	}
	var res *structs.SlithubSettingsApplyResult
	changed := false
	err := db.WithTx(ctx, func(ctx context.Context) error {
		var steps []step
		var err error
		if res, steps, err = plan(ctx); err != nil {
			return err
		}
		for _, st := range steps {
			if err := writeRow(ctx, doer, st.action, st.ref, st.cur, st.next); err != nil {
				return err
			}
		}
		changed = len(steps) > 0
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !changed {
		return res, nil
	}
	return res, slithub_setting_model.Load(ctx)
}
