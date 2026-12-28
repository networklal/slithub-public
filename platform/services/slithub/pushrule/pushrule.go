// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package pushrule holds slithub push rules: copy on creation, fork network, REST read and delete, and the
// pre-receive check engine (F10, BR-REPO-06-001).
package pushrule

import (
	"context"
	"strings"

	audit_model "gitea.dev/models/audit"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_repovisibility_model "gitea.dev/models/slithub/repovisibility" // slithub: BR-REPO-01-029
	slithub_setting_model "gitea.dev/models/slithub/setting"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	slithub_repository "gitea.dev/services/slithub/repository"
	slithub_setting "gitea.dev/services/slithub/setting"
)

var ActionPushReject = audit_model.Define("push_reject", "Refused a push that broke a push rule.")

// Rules are the push rule values of one repository.
type Rules = structs.SlithubPushRuleValues

// copiedKeys are the push.* entries copied into new repositories (D4).
func copiedKeys() []string {
	var keys []string
	for _, e := range registry.Entries() {
		if e.Copied && strings.HasPrefix(e.Key, "push.") {
			keys = append(keys, e.Key)
		}
	}
	return keys
}

// RulesRepo returns the repository whose rules apply to pushes into repo and whether it differs from repo (D5).
func RulesRepo(ctx context.Context, repo *repo_model.Repository) (src *repo_model.Repository, managed bool, err error) {
	root := repo
	seen := map[int64]bool{repo.ID: true}
	for root.IsFork && root.ForkID != 0 && !seen[root.ForkID] {
		base, err := repo_model.GetRepositoryByID(ctx, root.ForkID)
		if repo_model.IsErrRepoNotExist(err) {
			break
		} else if err != nil {
			return nil, false, err
		}
		seen[base.ID] = true
		root = base
	}
	if root.ID == repo.ID {
		return repo, false, nil
	}
	if err := root.LoadOwner(ctx); err != nil {
		return nil, false, err
	}
	level, err := slithub_repovisibility_model.Of(ctx, root.ID, root.IsPrivate, root.Owner.Visibility) // slithub: BR-REPO-01-029
	if err != nil {                                                                                    // slithub: BR-REPO-01-029
		return nil, false, err // slithub: BR-REPO-01-029
	} // slithub: BR-REPO-01-029
	if level != slithub_repovisibility_model.Public { // slithub: BR-REPO-01-029
		return root, true, nil
	}
	return repo, false, nil
}

// Load returns the rules that apply to pushes into repo, the repository they come from and whether it is managed.
func Load(ctx context.Context, repo *repo_model.Repository) (*Rules, *repo_model.Repository, bool, error) {
	src, managed, err := RulesRepo(ctx, repo)
	if err != nil {
		return nil, nil, false, err
	}
	s, err := slithub_setting.ScopeOfRepo(ctx, src)
	if err != nil {
		return nil, nil, false, err
	}
	str := func(k string) string { return registry.Resolve(k, s).Value.(string) }
	on := func(k string) bool { return registry.Resolve(k, s).Value.(bool) }
	return &Rules{
		BranchNamePattern:    str(registry.KeyPushBranchNamePattern),
		CommitMessagePattern: str(registry.KeyPushCommitMessagePattern),
		AuthorEmailDomains:   str(registry.KeyPushAuthorEmailDomains),
		ForbiddenFileNames:   str(registry.KeyPushForbiddenFileNames),
		MaxFileSizeMB:        registry.Int(registry.KeyPushMaxFileSizeMB, s),
		RejectSecrets:        on(registry.KeyPushRejectSecrets),
		RejectSecretFiles:    on(registry.KeyPushRejectSecretFiles), // slithub: BR-REPO-06-005
		RequireSignedCommits: on(registry.KeyPushRequireSignedCommits),

		RejectPartialSignatures: on(registry.KeyPushRejectPartialSignatures), // slithub: BR-REPO-06-009
	}, src, managed, nil
}

func permission(ctx context.Context, doer *user_model.User, repo *repo_model.Repository) (access_model.Permission, error) {
	return slithub_repository.Readable(ctx, doer, false, repo) // X-16: REST guards public-only tokens
}

// hasRow tells whether key has a row stored at exactly s (model Get, not the cascade).
func hasRow(ctx context.Context, s registry.Scope, key string) (*slithub_setting_model.Setting, bool, error) {
	return slithub_setting_model.Get(ctx, s.Kind, s.ID, key)
}

// Get returns the rules of repo for a doer who can see it; others get util.ErrNotExist.
func Get(ctx context.Context, doer *user_model.User, repo *repo_model.Repository) (*structs.SlithubPushRules, error) {
	if _, err := permission(ctx, doer, repo); err != nil {
		return nil, err
	}
	rules, src, managed, err := Load(ctx, repo)
	if err != nil {
		return nil, err
	}
	res := &structs.SlithubPushRules{Rules: *rules}
	if managed {
		res.ManagedBy = src.FullName()
	}
	return res, nil
}

// Delete removes every repo-scope push rule row of repo; repository or site administrators only (D3).
func Delete(ctx context.Context, doer *user_model.User, repo *repo_model.Repository) error {
	perm, err := permission(ctx, doer, repo)
	if err != nil {
		return err
	}
	if !perm.IsAdmin() { // site administrators get admin permission here too
		return util.ErrPermissionDenied
	}
	s, err := slithub_setting.ScopeOfRepo(ctx, repo)
	if err != nil {
		return err
	}
	var keys []string
	for _, key := range copiedKeys() {
		_, has, err := hasRow(ctx, s, key)
		if err != nil {
			return err
		}
		eff := registry.Resolve(key, s)
		if !has || (eff.Row != nil && eff.Row.Locked && eff.Row != eff.Current) {
			continue // X-12: a row under a lock above has no effect; skip it so one lock does not refuse the rest
		}
		keys = append(keys, key)
	}
	return slithub_setting.UnsetMany(ctx, doer, s, keys) // X-12: one transaction
}

// CopyDefaults copies the push rule rows of the nearest of the organisation and its ancestor groups that has
// any into a new repository, else the instance rows (D4, X-12). Only stored rows count, never locks or cascade.
func CopyDefaults(ctx context.Context, doer *user_model.User, repo *repo_model.Repository) error {
	s, err := slithub_setting.ScopeOfRepo(ctx, repo)
	if err != nil {
		return err
	}
	keys := copiedKeys()
	from := slithub_setting.ScopeInstance()
	if s.OrgID != 0 {
		cands := []registry.Scope{{Kind: registry.ScopeOrg, ID: s.OrgID, OrgID: s.OrgID, Groups: s.Groups}}
		for _, g := range s.Groups { // nearest ancestor first
			cands = append(cands, registry.Scope{Kind: registry.ScopeOrg, ID: g, OrgID: g, Groups: grouptree.Ancestors(g)})
		}
	found:
		for _, cand := range cands {
			for _, key := range keys {
				_, has, err := hasRow(ctx, cand, key)
				if err != nil {
					return err
				}
				if has {
					from = cand
					break found
				}
			}
		}
	}
	values := map[string]any{}
	for _, key := range keys {
		row, has, err := hasRow(ctx, from, key)
		if err != nil {
			return err
		}
		if !has {
			continue
		}
		if v, ok := row.Decode(); ok { // an undecodable row is skipped, as the cache load does
			values[key] = v
		}
	}
	return slithub_setting.SetMany(ctx, doer, s, values)
}
