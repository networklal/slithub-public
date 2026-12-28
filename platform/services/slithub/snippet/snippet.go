// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package snippet creates, forks, reads and guards personal snippets (contract W18-COLLAB03b 4.2,
// BR-COLLAB-03-021, BR-COLLAB-03-023, BR-ADMIN-03-005). Every function that returns snippet data or acts on a
// snippet checks the doer itself (R5).
package snippet

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	snippet_model "gitea.dev/models/slithub/snippet"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitrepo"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	slithub_limit "gitea.dev/modules/slithub/limit"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
	slithub_audit "gitea.dev/services/slithub/audit"
	"gitea.dev/services/slithub/pushrule"
)

// ActionVisibilityUpdate records a level change (D11, R8).
var ActionVisibilityUpdate = audit_model.Define("snippet_visibility_update", "Changed visibility of snippet {snippet} from {before} to {after}.")

// Refused is a refusal with its pinned status and text (D14, R6).
type Refused struct {
	Status int
	Text   string
}

func (r *Refused) Error() string { return r.Text }

// The refusals of D9 and D14.
var (
	ErrVisibilityLevel = &Refused{http.StatusUnprocessableEntity, "snippet: rule visibility_level: must be one of private, unlisted, internal"}
	ErrForcePrivate    = &Refused{http.StatusUnprocessableEntity, "snippet: rule force_private: only site administrators may create or set unlisted or internal snippets on this instance"}
	ErrUnlistListed    = &Refused{http.StatusUnprocessableEntity, "snippet: rule unlist_listed: a snippet that has been internal can be made unlisted only when the administrator allows it (snippets.unlist_listed)"}
	ErrOwnerOnly       = &Refused{http.StatusForbidden, "snippet: rule owner_only: only the owner of a snippet can push to it"}
	ErrFields          = &Refused{http.StatusUnprocessableEntity, "snippet: rule fields: a title and content are required"}
	ErrDescription     = &Refused{http.StatusUnprocessableEntity, "snippet: rule description: a description has at most 2048 characters"}
	ErrFileName        = &Refused{http.StatusUnprocessableEntity, "snippet: rule file_name: a file name is one path segment of letters, digits, dot, dash and underscore, and not . or .."}
	ErrConcurrent      = &Refused{http.StatusConflict, "snippet: rule concurrent_change: the visibility changed meanwhile, try again"}
	ErrNotFound        = &Refused{http.StatusNotFound, "Snippet not found"}

	ErrUnauthorized = &Refused{http.StatusUnauthorized, "Unauthorized"}
	ErrTokenScope   = &Refused{http.StatusForbidden, "Forbidden"}
	// the base texts of routers/web/repo/githttp.go
	ErrTwoFactorPassword = &Refused{http.StatusUnauthorized, "Users with two-factor authentication enabled cannot perform HTTP/HTTPS operations via plain username and password. Please create and use a personal access token on the user settings page"}
	ErrAccountDisabled   = &Refused{http.StatusForbidden, "Your account is disabled."}
)

// getTwoFactor is swapped by tests.
var getTwoFactor = auth_model.GetTwoFactorByUID

// maxDescriptionRunes is a robustness cap (A-50), the MaxSize of a repository description.
const maxDescriptionRunes = 2048

// defaultFileName is used when the form names no file (RS-13).
const defaultFileName = "snippet.txt"

var fileNameRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,255}$`)

func maxBytes() int64 {
	return registry.Int(registry.KeySnippetsMaxSizeMB, registry.Scope{Kind: registry.ScopeInstance}) << 20
}

// PushLimit is the largest pack a push to s may send, "0" without a limit (Git's receive.maxInputSize).
func PushLimit(s *snippet_model.Snippet) (string, error) {
	limit := maxBytes()
	if limit == 0 {
		return "0", nil
	}
	size, err := git.CalcRepositorySize(snippet_model.StorageRepo(s.ID))
	return strconv.FormatInt(max(limit-size, 1), 10), err
}

// CreateOptions are the fields of the new-snippet form; a nil Visibility takes the effective default.
type CreateOptions struct {
	Title       string
	Description string
	FileName    string
	Content     string
	Visibility  *string
}

// forcePrivate: [repository] FORCE_PRIVATE restricts non-administrators to private snippets (RS-8).
func forcePrivate(doer *user_model.User) bool {
	return setting.Repository.ForcePrivate && !doer.IsAdmin
}

// AllowedLevels are the levels doer may create or set (D5).
func AllowedLevels(doer *user_model.User) []string {
	if forcePrivate(doer) {
		return []string{snippet_model.Private}
	}
	return slices.Clone(snippet_model.Levels)
}

// EffectiveDefault is the level of a new snippet without a chosen one (D10).
func EffectiveDefault(doer *user_model.User) string {
	if forcePrivate(doer) {
		return snippet_model.Private
	}
	return registry.String(registry.KeySnippetsDefaultVisibility, registry.Scope{Kind: registry.ScopeInstance})
}

func unlistListed() bool {
	return registry.Bool(registry.KeySnippetsUnlistListed, registry.Scope{Kind: registry.ScopeInstance})
}

// VisibilityTargets are the options of the change control: the stored level and the targets doer may set (D5).
func VisibilityTargets(doer *user_model.User, s *snippet_model.Snippet) []string {
	allowed := AllowedLevels(doer)
	return slices.DeleteFunc(slices.Clone(snippet_model.Levels), func(level string) bool {
		if level == s.Visibility {
			return false
		}
		if level == snippet_model.Private {
			return false
		}
		return !slices.Contains(allowed, level) || (level == snippet_model.Unlisted && s.WasListed && !unlistListed())
	})
}

// authorize returns the owner of s when doer may read it, else ErrNotFound (D3).
func authorize(ctx context.Context, doer *user_model.User, s *snippet_model.Snippet) (*user_model.User, error) {
	owner, err := user_model.GetUserByID(ctx, s.OwnerID)
	if user_model.IsErrUserNotExist(err) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, err
	}
	if !snippet_model.CanRead(ctx, s, owner, doer) {
		return nil, ErrNotFound
	}
	return owner, nil
}

// Get returns the snippet of slug and its owner when doer may read it, else ErrNotFound.
func Get(ctx context.Context, doer *user_model.User, slug string) (*snippet_model.Snippet, *user_model.User, error) {
	s, err := snippet_model.GetBySlug(ctx, slug)
	if errors.Is(err, util.ErrNotExist) {
		return nil, nil, ErrNotFound
	} else if err != nil {
		return nil, nil, err
	}
	owner, err := authorize(ctx, doer, s)
	if err != nil {
		return nil, nil, err
	}
	return s, owner, nil
}

// Create validates the form, then stores the row and a repository holding the creation commit (D6).
func Create(ctx context.Context, doer *user_model.User, opts CreateOptions) (*snippet_model.Snippet, error) {
	title := strings.TrimSpace(opts.Title)
	if title == "" || utf8.RuneCountInString(title) > 255 || strings.TrimSpace(opts.Content) == "" {
		return nil, ErrFields
	}
	if limit := maxBytes(); limit > 0 && int64(len(opts.Content)) > limit {
		return nil, &Refused{http.StatusUnprocessableEntity, fmt.Sprintf("snippet: rule max_size: a snippet has at most %d MiB (snippets.max_size_mb)", limit>>20)}
	}
	if utf8.RuneCountInString(opts.Description) > maxDescriptionRunes {
		return nil, ErrDescription
	}
	name := opts.FileName
	if name == "" {
		name = defaultFileName
	}
	// ".git" is refused beside . and ..: Git cannot check such an entry out
	if !fileNameRe.MatchString(name) || name == "." || name == ".." || strings.EqualFold(name, ".git") {
		return nil, ErrFileName
	}
	level := EffectiveDefault(doer)
	if opts.Visibility != nil {
		level = *opts.Visibility
	}
	if !slices.Contains(snippet_model.Levels, level) {
		return nil, ErrVisibilityLevel
	}
	if !slices.Contains(AllowedLevels(doer), level) {
		return nil, ErrForcePrivate
	}
	if err := slithub_limit.CountContent(ctx, doer.ID); err != nil {
		return nil, err
	}
	s := &snippet_model.Snippet{
		OwnerID: doer.ID, Title: title, Description: opts.Description,
		Visibility: level, WasListed: level == snippet_model.Internal,
	}
	var rows []*snippet_model.Finding
	if err := store(ctx, s, func(ctx context.Context, repo gitrepo.RepositoryFacade) error {
		commit, err := firstCommit(ctx, repo, doer.NewGitSig(), name, opts.Content)
		if err != nil {
			return err
		}
		found := metaFindings(title, opts.Description)
		if pattern := pushrule.SecretIn([]byte(opts.Content)); pattern != "" {
			found = append(found, pushrule.Finding{Commit: commit, Path: name, Pattern: pattern})
		}
		rows, err = record(ctx, s, found) // in the transaction of the row: a snippet and its findings come together
		return err
	}); err != nil {
		return s, err
	}
	if len(rows) > 0 {
		notify(ctx, s, doer, rows)
	}
	return s, nil
}

// Fork copies src, with the full history of its branch, into a private snippet of doer (D7).
func Fork(ctx context.Context, doer *user_model.User, src *snippet_model.Snippet) (*snippet_model.Snippet, error) {
	if _, err := authorize(ctx, doer, src); err != nil {
		return nil, err
	}
	if err := slithub_limit.CountContent(ctx, doer.ID); err != nil {
		return nil, err
	}
	s := &snippet_model.Snippet{
		OwnerID: doer.ID, Title: src.Title, Description: src.Description,
		Visibility: snippet_model.Private, ForkID: src.ID,
	}
	if err := store(ctx, s, func(ctx context.Context, repo gitrepo.RepositoryFacade) error {
		return fetchBranch(ctx, repo, snippet_model.StorageRepo(src.ID))
	}); err != nil {
		return s, err
	}
	if err := scanAndRecord(context.WithoutCancel(ctx), doer, s, nil, metaFindings(s.Title, s.Description)); err != nil {
		log.Error("snippet secret scan: snippet %d: %v", s.ID, err) // the fork stands
	}
	return s, nil
}

// store inserts the row and makes the repository in one transaction; any failure, a failed commit included,
// removes the new directory.
func store(ctx context.Context, s *snippet_model.Snippet, fill func(context.Context, gitrepo.RepositoryFacade) error) error {
	dir := ""
	err := db.WithTx(ctx, func(ctx context.Context) error {
		if err := snippet_model.Insert(ctx, s); err != nil {
			return err
		}
		repo := snippet_model.StorageRepo(s.ID)
		dir = gitrepo.RepoLocalPath(repo)
		if err := initRepo(ctx, repo); err != nil {
			return err
		}
		return fill(ctx, repo)
	})
	if err != nil && dir != "" {
		if rmErr := util.RemoveAllWithRetry(dir); rmErr != nil {
			log.Error("slithub snippet: remove %s: %v", dir, rmErr)
		}
	}
	return err
}

// ChangeVisibility sets the level of s for its owner and records it (D5, D11). The checks run in this order: owner,
// level value, force_private, unlist_listed; the stored level as target writes and records nothing.
func ChangeVisibility(ctx context.Context, doer *user_model.User, s *snippet_model.Snippet, target string) error {
	if doer == nil || doer.ID != s.OwnerID {
		return ErrNotFound
	}
	if !slices.Contains(snippet_model.Levels, target) {
		return ErrVisibilityLevel
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		cur, err := snippet_model.GetByID(ctx, s.ID)
		if err != nil {
			return err
		}
		before, beforeListed := cur.Visibility, cur.WasListed
		if target == before {
			return nil
		}
		if !slices.Contains(AllowedLevels(doer), target) {
			return ErrForcePrivate
		}
		if target == snippet_model.Unlisted && cur.WasListed && !unlistListed() {
			return ErrUnlistListed
		}
		cur.Visibility = target
		cur.WasListed = cur.WasListed || target == snippet_model.Internal
		if ok, err := snippet_model.UpdateVisibility(ctx, cur, before, beforeListed); err != nil {
			return err
		} else if !ok {
			return ErrConcurrent
		}
		*s = *cur
		return slithub_audit.RecordTxWith(ctx, doer, ActionVisibilityUpdate,
			audit_model.EntityRef{Type: audit_model.ScopeUser, ID: doer.ID, Name: doer.Name}, before, target,
			map[string]any{"snippet": s.Slug})
	})
}

// GitAccess applies D9 steps 3 to 5 to a Git request: token scopes, the basic password of a two-factor user, the
// disabled account and the read rule. s is nil for an unknown slug; scope is nil when no token carries one.
func GitAccess(ctx context.Context, doer *user_model.User, scope *auth_model.AccessTokenScope, isBasicPassword bool, s *snippet_model.Snippet, push bool) error {
	if doer == nil {
		return ErrUnauthorized
	}
	if scope != nil {
		publicOnly, err := scope.PublicOnly()
		if err != nil {
			return err
		}
		if publicOnly { // no snippet is public (RS-11)
			return ErrTokenScope
		}
		level := auth_model.Read
		if push {
			level = auth_model.Write
		}
		ok, err := scope.HasAnyScope(auth_model.GetRequiredScopes(level, auth_model.AccessTokenScopeCategoryRepository)...)
		if err != nil {
			return err
		}
		if !ok {
			return ErrTokenScope
		}
	}
	if isBasicPassword && doer.IsIndividual() {
		_, err := getTwoFactor(ctx, doer.ID)
		if err == nil {
			return ErrTwoFactorPassword
		} else if !auth_model.IsErrTwoFactorNotEnrolled(err) {
			return err
		}
	}
	if !doer.IsActive || doer.ProhibitLogin {
		return ErrAccountDisabled
	}
	if s == nil {
		return ErrNotFound
	}
	_, err := authorize(ctx, doer, s)
	return err
}

// CheckPush is D9 step 8: only the owner pushes.
func CheckPush(doer *user_model.User, s *snippet_model.Snippet) error {
	if doer == nil || doer.ID != s.OwnerID {
		return ErrOwnerOnly
	}
	return nil
}
