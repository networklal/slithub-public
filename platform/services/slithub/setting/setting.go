// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package setting reads and changes slithub registry values with permission checks and audit events.
package setting

import (
	"context"
	"errors"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/grouprole"
	slithub_setting_model "gitea.dev/models/slithub/setting"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_repository "gitea.dev/services/slithub/repository"
)

var (
	ActionSet    = audit_model.Define("setting_set", "Set a registry setting.")
	ActionUnset  = audit_model.Define("setting_unset", "Removed a registry setting.")
	ActionLock   = audit_model.Define("setting_lock", "Locked a registry setting.")
	ActionUnlock = audit_model.Define("setting_unlock", "Unlocked a registry setting.")
)

func ScopeInstance() registry.Scope { return registry.Scope{Kind: registry.ScopeInstance} }

func ScopeOfOrg(org *user_model.User) registry.Scope {
	return registry.Scope{Kind: registry.ScopeOrg, ID: org.ID, OrgID: org.ID, Groups: grouptree.Ancestors(org.ID)}
}

func ScopeOfRepo(ctx context.Context, repo *repo_model.Repository) (registry.Scope, error) {
	if err := repo.LoadOwner(ctx); err != nil {
		return registry.Scope{}, err
	}
	s := registry.Scope{Kind: registry.ScopeRepo, ID: repo.ID}
	if repo.Owner.IsOrganization() {
		s.OrgID = repo.OwnerID
		s.Groups = grouptree.Ancestors(repo.OwnerID)
	}
	return s, nil
}

type op int

const (
	opRead op = iota
	opWrite
	opLock
)

// authorize applies D7 to key at s and returns the audit scope of s; key is only read for writes (admin_only).
func authorize(ctx context.Context, doer *user_model.User, s registry.Scope, key string, o op) (audit_model.EntityRef, error) {
	ref, err := authorizeScope(ctx, doer, s, o)
	if err == nil && o != opRead && s.Kind == registry.ScopeOrg && grouptree.IsSubgroup(s.ID) { // slithub: BR-CR-09-001
		if e, ok := registry.Lookup(key); ok && e.RootOnly { // slithub: BR-CR-09-001 site administrators too
			err = util.ErrorWrap(util.ErrUnprocessableContent, "%s: rule root_only: set on the top-level group only", key) // slithub: BR-CR-09-001
		} // slithub: BR-CR-09-001
	} // slithub: BR-CR-09-001
	if o == opLock && s.Kind == registry.ScopeOrg && errors.Is(err, util.ErrPermissionDenied) { // slithub: BR-REPO-01-009
		err = allowOwnerLock(ctx, doer, s.ID, key) // slithub: BR-REPO-01-009
	} // slithub: BR-REPO-01-009
	if o == opWrite && s.Kind == registry.ScopeRepo && errors.Is(err, util.ErrPermissionDenied) {
		err = allowRepoAdmin(ctx, doer, s.ID, key)
	}
	return ref, refuseAdminOnly(doer, key, o, err)
}

// allowOwnerLock lets an owner of the organisation lock an OwnerLockable entry there; else 403. // slithub: BR-REPO-01-009
func allowOwnerLock(ctx context.Context, doer *user_model.User, orgID int64, key string) error { // slithub: BR-REPO-01-009
	if e, ok := registry.Lookup(key); !ok || !e.OwnerLockable || doer == nil { // slithub: BR-REPO-01-009
		return util.ErrPermissionDenied // slithub: BR-REPO-01-009
	} // slithub: BR-REPO-01-009
	ok, err := grouprole.IsOwner(ctx, doer, orgID) // slithub: BR-REPO-01-009
	if err != nil {                                // slithub: BR-REPO-01-009
		return err // slithub: BR-REPO-01-009
	} // slithub: BR-REPO-01-009
	if !ok { // slithub: BR-REPO-01-009
		return util.ErrPermissionDenied // slithub: BR-REPO-01-009
	} // slithub: BR-REPO-01-009
	return nil // slithub: BR-REPO-01-009
} // slithub: BR-REPO-01-009

// keptLocked reports a locked row that doer may not change: only a site administrator may (D7), or for an // slithub: BR-REPO-01-009
// OwnerLockable key an owner who may lock it there (a row does not record who locked it).
func keptLocked(ctx context.Context, doer *user_model.User, s registry.Scope, key string, cur *slithub_setting_model.Setting) bool { // slithub: BR-REPO-01-009
	if cur == nil || !cur.Locked || doer.IsAdmin { // slithub: BR-REPO-01-009
		return false // slithub: BR-REPO-01-009
	} // slithub: BR-REPO-01-009
	return s.Kind != registry.ScopeOrg || allowOwnerLock(ctx, doer, s.ID, key) != nil // slithub: BR-REPO-01-009
} // slithub: BR-REPO-01-009

// allowRepoAdmin lets a repository administrator write a Copied or RepoAdmins entry at repo scope (F10 D3); else 403. // slithub: BR-REPO-07-002
func allowRepoAdmin(ctx context.Context, doer *user_model.User, repoID int64, key string) error {
	if e, ok := registry.Lookup(key); !ok || !(e.Copied || e.RepoAdmins) { // slithub: BR-REPO-07-002
		return util.ErrPermissionDenied
	}
	repo, err := repo_model.GetRepositoryByID(ctx, repoID)
	if err != nil {
		return err
	}
	perm, err := access_model.GetDoerRepoPermission(ctx, repo, doer)
	if err != nil {
		return err
	}
	if !perm.IsAdmin() {
		return util.ErrPermissionDenied
	}
	return nil
}

// refuseAdminOnly turns an allowed or refused write of an admin_only entry by a non-administrator into
// 403 rule admin_only (D7, A-12); a 404 or any other error of the scope check stays as it is.
func refuseAdminOnly(doer *user_model.User, key string, o op, err error) error {
	if o == opRead || (doer != nil && doer.IsAdmin) || (err != nil && !errors.Is(err, util.ErrPermissionDenied)) {
		return err
	}
	if e, ok := registry.Lookup(key); ok && e.AdminOnly {
		return util.ErrorWrap(util.ErrPermissionDenied, "%s: rule admin_only: set by site administrators only", key)
	}
	return err
}

// CheckWrite runs the permission and visibility check of a write of key at s, so a handler can answer 404 or 403
// before it reads the request body (review S10).
func CheckWrite(ctx context.Context, doer *user_model.User, s registry.Scope, key string) error {
	_, err := authorize(ctx, doer, s, key, opWrite)
	return err
}

func authorizeScope(ctx context.Context, doer *user_model.User, s registry.Scope, o op) (audit_model.EntityRef, error) {
	isAdmin := doer != nil && doer.IsAdmin
	switch s.Kind {
	case registry.ScopeInstance:
		if !isAdmin {
			return audit_model.EntityRef{}, util.ErrPermissionDenied
		}
		return audit.ScopeSystem(), nil
	case registry.ScopeOrg:
		org, err := user_model.GetUserByID(ctx, s.ID)
		if user_model.IsErrUserNotExist(err) || (err == nil && !org.IsOrganization()) {
			return audit_model.EntityRef{}, util.ErrNotExist
		} else if err != nil {
			return audit_model.EntityRef{}, err
		}
		if !organization.HasOrgOrUserVisible(ctx, org, doer) {
			return audit_model.EntityRef{}, util.ErrNotExist
		}
		ref := audit.ScopeFromUser(org)
		if isAdmin {
			return ref, nil
		}
		var ok bool
		switch o {
		case opRead: // F5 D12: members of an ancestor group read
			ok, err = grouprole.IsMember(ctx, doer, org.ID)
		case opWrite: // F5 D12: owners of an ancestor group write
			ok, err = grouprole.IsOwner(ctx, doer, org.ID)
		}
		if err != nil {
			return ref, err
		}
		if !ok {
			return ref, util.ErrPermissionDenied
		}
		return ref, nil
	case registry.ScopeRepo:
		repo, err := repo_model.GetRepositoryByID(ctx, s.ID)
		if repo_model.IsErrRepoNotExist(err) {
			return audit_model.EntityRef{}, util.ErrNotExist
		} else if err != nil {
			return audit_model.EntityRef{}, err
		}
		if _, err := slithub_repository.Readable(ctx, doer, false, repo); err != nil { // X-16: REST guards public-only tokens
			return audit_model.EntityRef{}, err
		}
		ref := audit.ScopeFromRepository(repo)
		if o == opRead || isAdmin {
			return ref, nil
		}
		if o == opWrite && s.OrgID != 0 && doer != nil {
			ok, err := grouprole.IsOwnerActing(ctx, doer, s.OrgID) // slithub: BR-GOV-02-008 (X-13: owners of ancestor groups too)
			if err != nil {
				return ref, err
			}
			if ok {
				return ref, nil
			}
		}
		return ref, util.ErrPermissionDenied
	}
	return audit_model.EntityRef{}, util.ErrNotExist
}

func lookup(key string) (*registry.Entry, error) {
	e, ok := registry.Lookup(key)
	if !ok {
		return nil, util.ErrorWrap(util.ErrNotExist, "setting %s does not exist", key)
	}
	return e, nil
}

func unprocessable(err error) error {
	return util.ErrorWrap(util.ErrUnprocessableContent, "%s", err.Error())
}

// checkLockAboveTx is checkLockAbove on the rows in the database, run inside the transaction of the write
// so that a lock committed after the cached check is seen (review, race).
func checkLockAboveTx(ctx context.Context, key string, s registry.Scope) error {
	above := []registry.Scope{}
	if s.Kind != registry.ScopeInstance {
		above = append(above, ScopeInstance())
	}
	if s.Kind != registry.ScopeInstance {
		for i := len(s.Groups) - 1; i >= 0; i-- { // X-13: ancestor groups from the root down
			above = append(above, registry.Scope{Kind: registry.ScopeOrg, ID: s.Groups[i]})
		}
	}
	if s.Kind == registry.ScopeRepo && s.OrgID != 0 {
		above = append(above, registry.Scope{Kind: registry.ScopeOrg, ID: s.OrgID})
	}
	for _, a := range above {
		row, has, err := slithub_setting_model.Get(ctx, a.Kind, a.ID, key)
		if err != nil {
			return err
		}
		if has && row.Locked {
			return util.ErrorWrap(util.ErrAlreadyExist, "value: rule locked: %s is locked at %s scope", key, a.Kind)
		}
	}
	return nil
}

// checkLockAbove refuses a change under a lock above s (D8); it reads the cache, checkLockAboveTx re-checks.
func checkLockAbove(key string, s registry.Scope) error {
	if at := registry.Resolve(key, s).LockedAt; at != "" && at != s.Kind {
		return util.ErrorWrap(util.ErrAlreadyExist, "value: rule locked: %s is locked at %s scope", key, at)
	}
	return nil
}

func encode(v any) (string, error) {
	b, err := json.Marshal(v)
	return string(b), err
}

// auditState is the before or after of an audit event, or nil without a row (D10).
func auditState(row *slithub_setting_model.Setting) any {
	if row == nil {
		return nil
	}
	v, _ := row.Decode()
	return map[string]any{"key": row.SettingKey, "scope": row.ScopeKind, "scope_id": row.ScopeID, "value": v, "locked": row.Locked}
}

func same(a, b *slithub_setting_model.Setting) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Value == b.Value && a.Locked == b.Locked
}

// writeRow stores next in place of cur (nil deletes) and records action; the caller holds the transaction.
func writeRow(ctx context.Context, doer *user_model.User, action audit_model.Action, ref audit_model.EntityRef, cur, next *slithub_setting_model.Setting) error {
	if same(cur, next) {
		return nil
	}
	if next == nil {
		if err := slithub_setting_model.Delete(ctx, registry.ScopeKind(cur.ScopeKind), cur.ScopeID, cur.SettingKey); err != nil {
			return err
		}
	} else {
		next.UpdatedBy, next.UpdatedUnix = doer.ID, timeutil.TimeStampNow()
		if err := slithub_setting_model.Upsert(ctx, next); err != nil {
			return err
		}
	}
	if err := slithub_audit.RecordTx(ctx, doer, action, ref, auditState(cur), auditState(next)); err != nil {
		return err
	}
	return runOnChange(ctx, doer, cur, next)
}

// ChangeFunc runs inside the transaction of a change of its key with the decoded values (nil without a row); an
// error rolls the change back (S1 D3).
type ChangeFunc func(ctx context.Context, doer *user_model.User, before, after any) error

var onChange = map[string][]ChangeFunc{}

// OnChange registers fn for changes of key; call it from init only.
func OnChange(key string, fn ChangeFunc) {
	onChange[key] = append(onChange[key], fn)
}

func decoded(row *slithub_setting_model.Setting) any {
	if row == nil {
		return nil
	}
	v, _ := row.Decode()
	return v
}

func runOnChange(ctx context.Context, doer *user_model.User, cur, next *slithub_setting_model.Setting) error {
	row := cur
	if row == nil {
		row = next
	}
	for _, fn := range onChange[row.SettingKey] {
		if err := fn(ctx, doer, decoded(cur), decoded(next)); err != nil {
			return err
		}
	}
	return nil
}

// change reads the row at s, lets fn derive the next one, writes it and reloads the cache after commit.
func change(ctx context.Context, doer *user_model.User, action audit_model.Action, ref audit_model.EntityRef, s registry.Scope, key string,
	fn func(cur *slithub_setting_model.Setting) (*slithub_setting_model.Setting, error),
) error {
	err := db.WithTx(ctx, func(ctx context.Context) error {
		cur, has, err := slithub_setting_model.Get(ctx, s.Kind, s.ID, key)
		if err != nil {
			return err
		}
		if !has {
			cur = nil
		}
		if err := checkLockAboveTx(ctx, key, s); err != nil {
			return err
		}
		// D7: only a site administrator changes or removes a locked row, here in the transaction
		if keptLocked(ctx, doer, s, key, cur) { // slithub: BR-REPO-01-009
			return util.ErrorWrap(util.ErrAlreadyExist, "value: rule locked: %s is locked at %s scope", key, cur.ScopeKind)
		}
		next, err := fn(cur)
		if err != nil {
			return err
		}
		return writeRow(ctx, doer, action, ref, cur, next)
	})
	if err != nil {
		return err
	}
	return slithub_setting_model.Load(ctx)
}

func newRow(s registry.Scope, key string, cur *slithub_setting_model.Setting) *slithub_setting_model.Setting {
	if cur == nil {
		return &slithub_setting_model.Setting{ScopeKind: string(s.Kind), ScopeID: s.ID, SettingKey: key}
	}
	c := *cur
	return &c
}

// Set stores value for key at s.
func Set(ctx context.Context, doer *user_model.User, s registry.Scope, key string, value any) (*structs.SlithubSetting, error) {
	ref, err := authorize(ctx, doer, s, key, opWrite)
	if err != nil {
		return nil, err
	}
	e, err := lookup(key)
	if err != nil {
		return nil, err
	}
	v, err := registry.Validate(e, s.Kind, value)
	if err != nil {
		return nil, unprocessable(err)
	}
	if err := verifyOnWrite(ctx, key, v); err != nil {
		return nil, unprocessable(err)
	}
	if err := checkLockAbove(key, s); err != nil {
		return nil, err
	}
	text, err := encode(v)
	if err != nil {
		return nil, err
	}
	err = change(ctx, doer, ActionSet, ref, s, key, func(cur *slithub_setting_model.Setting) (*slithub_setting_model.Setting, error) {
		next := newRow(s, key, cur)
		next.Value = text
		return next, nil
	})
	if err != nil {
		return nil, err
	}
	return view(ctx, doer, e, s)
}

// Unset removes the row of key at s.
func Unset(ctx context.Context, doer *user_model.User, s registry.Scope, key string) error {
	ref, err := authorize(ctx, doer, s, key, opWrite)
	if err != nil {
		return err
	}
	if _, err := lookup(key); err != nil {
		return err
	}
	if err := checkLockAbove(key, s); err != nil {
		return err
	}
	return change(ctx, doer, ActionUnset, ref, s, key, func(*slithub_setting_model.Setting) (*slithub_setting_model.Setting, error) {
		return nil, nil
	})
}

// UnsetMany removes the rows of keys at s in one transaction, one setting_unset event per deleted row; any
// refusal rolls back all (X-12).
func UnsetMany(ctx context.Context, doer *user_model.User, s registry.Scope, keys []string) error {
	var ref audit_model.EntityRef
	for _, key := range keys {
		r, err := authorize(ctx, doer, s, key, opWrite)
		if err != nil {
			return err
		}
		ref = r
		if _, err := lookup(key); err != nil {
			return err
		}
		if err := checkLockAbove(key, s); err != nil {
			return err
		}
	}
	if len(keys) == 0 {
		return nil
	}
	err := db.WithTx(ctx, func(ctx context.Context) error {
		for _, key := range keys {
			cur, has, err := slithub_setting_model.Get(ctx, s.Kind, s.ID, key)
			if err != nil {
				return err
			}
			if !has {
				continue
			}
			if err := checkLockAboveTx(ctx, key, s); err != nil {
				return err
			}
			if keptLocked(ctx, doer, s, key, cur) { // slithub: BR-REPO-01-009
				return util.ErrorWrap(util.ErrAlreadyExist, "value: rule locked: %s is locked at %s scope", key, cur.ScopeKind)
			}
			if err := writeRow(ctx, doer, ActionUnset, ref, cur, nil); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return slithub_setting_model.Load(ctx)
}

// SetMany stores values at s in one transaction, one setting_set event per changed row, with doer as actor
// (F10 D9). It checks no permission: callers are system paths such as copying push rules into a new repository.
func SetMany(ctx context.Context, doer *user_model.User, s registry.Scope, values map[string]any) error {
	if len(values) == 0 {
		return nil
	}
	ref := audit.ScopeSystem()
	switch s.Kind {
	case registry.ScopeOrg:
		ref = audit.ScopeFromUserID(ctx, s.ID)
	case registry.ScopeRepo:
		repo, err := repo_model.GetRepositoryByID(ctx, s.ID)
		if err != nil {
			return err
		}
		ref = audit.ScopeFromRepository(repo)
	}
	texts := make(map[string]string, len(values))
	for key, value := range values {
		e, err := lookup(key)
		if err != nil {
			return err
		}
		v, err := registry.Validate(e, s.Kind, value)
		if err != nil {
			return unprocessable(err)
		}
		if err := verifyOnWrite(ctx, key, v); err != nil {
			return unprocessable(err)
		}
		if texts[key], err = encode(v); err != nil {
			return err
		}
	}
	err := db.WithTx(ctx, func(ctx context.Context) error {
		for key, text := range texts {
			cur, has, err := slithub_setting_model.Get(ctx, s.Kind, s.ID, key)
			if err != nil {
				return err
			}
			if !has {
				cur = nil
			}
			next := newRow(s, key, cur)
			next.Value = text
			if err := writeRow(ctx, doer, ActionSet, ref, cur, next); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return slithub_setting_model.Load(ctx)
}

// SetManyAs stores values and removes the rows of unset at s for doer in one transaction, with the F3 checks of
// Set and UnsetMany (authorize, admin_only, lock above, locked row, validation); any refusal rolls back all
// (X4-17, X4-28). Events: setting_set and setting_unset per changed row.
func SetManyAs(ctx context.Context, doer *user_model.User, s registry.Scope, values map[string]any, unset []string) error {
	var ref audit_model.EntityRef
	check := func(key string) error {
		r, err := authorize(ctx, doer, s, key, opWrite)
		if err != nil {
			return err
		}
		ref = r
		if _, err := lookup(key); err != nil {
			return err
		}
		return checkLockAbove(key, s)
	}
	texts := make(map[string]string, len(values))
	for key, value := range values {
		if err := check(key); err != nil {
			return err
		}
		e, _ := lookup(key)
		v, err := registry.Validate(e, s.Kind, value)
		if err != nil {
			return unprocessable(err)
		}
		if err := verifyOnWrite(ctx, key, v); err != nil {
			return unprocessable(err)
		}
		if texts[key], err = encode(v); err != nil {
			return err
		}
	}
	for _, key := range unset {
		if err := check(key); err != nil {
			return err
		}
	}
	if len(texts) == 0 && len(unset) == 0 {
		return nil
	}
	err := db.WithTx(ctx, func(ctx context.Context) error {
		locked := func(key string, cur *slithub_setting_model.Setting) error {
			if err := checkLockAboveTx(ctx, key, s); err != nil {
				return err
			}
			if keptLocked(ctx, doer, s, key, cur) { // slithub: BR-REPO-01-009
				return util.ErrorWrap(util.ErrAlreadyExist, "value: rule locked: %s is locked at %s scope", key, cur.ScopeKind)
			}
			return nil
		}
		for key, text := range texts {
			cur, has, err := slithub_setting_model.Get(ctx, s.Kind, s.ID, key)
			if err != nil {
				return err
			}
			if !has {
				cur = nil
			}
			if err := locked(key, cur); err != nil {
				return err
			}
			next := newRow(s, key, cur)
			next.Value = text
			if err := writeRow(ctx, doer, ActionSet, ref, cur, next); err != nil {
				return err
			}
		}
		for _, key := range unset {
			cur, has, err := slithub_setting_model.Get(ctx, s.Kind, s.ID, key)
			if err != nil {
				return err
			}
			if !has {
				continue
			}
			if err := locked(key, cur); err != nil {
				return err
			}
			if err := writeRow(ctx, doer, ActionUnset, ref, cur, nil); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return slithub_setting_model.Load(ctx)
}

func setLock(ctx context.Context, doer *user_model.User, s registry.Scope, key string, locked bool) (*structs.SlithubSetting, error) {
	ref, err := authorize(ctx, doer, s, key, opLock)
	if err != nil {
		return nil, err
	}
	e, err := lookup(key)
	if err != nil {
		return nil, err
	}
	if s.Kind == registry.ScopeRepo {
		return nil, util.ErrorWrap(util.ErrUnprocessableContent, "scope: rule lock_scope: %s cannot be locked at repo scope", key)
	}
	if !e.CanLockAt(s.Kind) {
		return nil, util.ErrorWrap(util.ErrUnprocessableContent, "key: rule lockable: %s cannot be locked at %s scope", key, s.Kind)
	}
	if err := checkLockAbove(key, s); err != nil {
		return nil, err
	}
	action := ActionUnlock
	if locked {
		action = ActionLock
	}
	err = change(ctx, doer, action, ref, s, key, func(cur *slithub_setting_model.Setting) (*slithub_setting_model.Setting, error) {
		if cur == nil && !locked {
			return nil, nil
		}
		next := newRow(s, key, cur)
		if cur == nil { // D4: lock the value effective here now
			text, err := encode(registry.Resolve(key, s).Value)
			if err != nil {
				return nil, err
			}
			next.Value = text
		}
		next.Locked = locked
		return next, nil
	})
	if err != nil {
		return nil, err
	}
	return view(ctx, doer, e, s)
}

// Lock locks key at s (instance or org).
func Lock(ctx context.Context, doer *user_model.User, s registry.Scope, key string) (*structs.SlithubSetting, error) {
	return setLock(ctx, doer, s, key, true)
}

// Unlock unlocks key at s; the row and its value stay.
func Unlock(ctx context.Context, doer *user_model.User, s registry.Scope, key string) (*structs.SlithubSetting, error) {
	return setLock(ctx, doer, s, key, false)
}

// Get returns one entry at instance scope; site administrators only.
func Get(ctx context.Context, doer *user_model.User, key string) (*structs.SlithubSetting, error) {
	s := ScopeInstance()
	if _, err := authorize(ctx, doer, s, key, opRead); err != nil {
		return nil, err
	}
	e, err := lookup(key)
	if err != nil {
		return nil, err
	}
	return view(ctx, doer, e, s)
}

// List returns every entry resolved at s, or at the scope of repo when repo is not nil.
func List(ctx context.Context, doer *user_model.User, s registry.Scope, repo *repo_model.Repository) ([]*structs.SlithubSetting, error) {
	if repo != nil {
		var err error
		if s, err = ScopeOfRepo(ctx, repo); err != nil {
			return nil, err
		}
	}
	if _, err := authorize(ctx, doer, s, "", opRead); err != nil {
		return nil, err
	}
	es := registry.Entries()
	res := make([]*structs.SlithubSetting, 0, len(es))
	for _, e := range es {
		if e.Key == registry.KeyLinksCompany && (doer == nil || doer.ID <= 0) { // slithub: BR-PLANS-01-014 signed-in persons only, no job token
			continue // slithub: BR-PLANS-01-014
		} // slithub: BR-PLANS-01-014
		v, err := view(ctx, doer, e, s)
		if err != nil {
			return nil, err
		}
		res = append(res, v)
	}
	return res, nil
}

// view renders e resolved at s; updated_by and updated_at only for site administrators.
func view(ctx context.Context, doer *user_model.User, e *registry.Entry, s registry.Scope) (*structs.SlithubSetting, error) {
	eff := registry.Resolve(e.Key, s)
	res := &structs.SlithubSetting{
		Name: e.Key, Kind: string(e.Kind), Type: string(e.Type), Unit: e.Unit, Description: e.Description,
		Default: e.Default(), DefaultSource: "code", Lockable: e.Lockable, Hard: !e.Soft, Mode: "enforce",
		Scope: string(s.Kind), Value: eff.Value, Source: string(eff.Source), Locked: eff.LockedAt != "", LockedAt: string(eff.LockedAt),
	}
	if e.IniKey != "" {
		res.DefaultSource = "app.ini " + e.IniKey
	}
	if e.Type == registry.TypeInt {
		res.Min, res.Max = &e.Min, &e.Max
	}
	if e.LogOnly {
		res.Mode = "log_only"
	}
	for _, sk := range e.Scopes {
		res.Scopes = append(res.Scopes, string(sk))
	}
	if eff.Current != nil {
		res.Current = eff.Current.Value
	}
	if eff.Row != nil && doer != nil && doer.IsAdmin {
		u, err := user_model.GetUserByID(ctx, eff.Row.UpdatedBy)
		if err == nil {
			res.UpdatedBy = u.Name
		} else if !user_model.IsErrUserNotExist(err) {
			return nil, err
		}
		t := time.Unix(eff.Row.UpdatedUnix, 0).UTC()
		res.UpdatedAt = &t
	}
	return res, nil
}
