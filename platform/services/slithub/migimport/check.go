// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package migimport holds the import rules of contract W18-MIG04b: the email-privacy check of imported history
// (BR-MIG-04-005) and the roles of imported memberships (BR-MIG-04-015). It imports no services/migrations or
// services/task package.
package migimport // slithub: BR-MIG-04-005

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	repo_model "gitea.dev/models/repo"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/git/gitrepo"
	"gitea.dev/modules/globallock"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
	"gitea.dev/services/slithub/emailprivacy"
)

var pushBlock = emailprivacy.PushBlock // a variable for the tests

// Hit is one commit that carries a private address of the importer.
type Hit struct{ SHA, Role string }

// ErrPrivateEmail refuses an import whose history carries a private address of the importer.
type ErrPrivateEmail struct {
	Hits        []Hit
	More        int
	Placeholder string
}

func (e *ErrPrivateEmail) Error() string {
	list := make([]string, len(e.Hits))
	for i, h := range e.Hits {
		list[i] = h.SHA + " (" + h.Role + ")"
	}
	more := ""
	if e.More > 0 {
		more = fmt.Sprintf(" and %d more", e.More)
	}
	return fmt.Sprintf(`Import refused by the email-privacy setting "Block pushes that expose my private email address": these commits carry a private email address of your account: %s%s. Rewrite the history of the source repository to use %s, or turn off the setting in your profile settings, then import again.`,
		strings.Join(list, ", "), more, e.Placeholder)
}

// gate reports whether the check applies to doer: the email is hidden and the push block is on.
func gate(ctx context.Context, doer *user_model.User) (bool, error) {
	if !doer.KeepEmailPrivate {
		return false, nil
	}
	return pushBlock(ctx, doer.ID)
}

// PrivateAddressCommits reads all history of repoDir, then of wikiDir ("" is no wiki); nil, nil when the gate is off or
// nothing is found.
func PrivateAddressCommits(ctx context.Context, doer *user_model.User, repoDir, wikiDir string) (*ErrPrivateEmail, error) {
	if on, err := gate(ctx, doer); err != nil || !on {
		return nil, err
	}
	own, err := emailprivacy.Addresses(ctx, doer)
	if err != nil {
		return nil, err
	}
	found := &ErrPrivateEmail{Placeholder: doer.GetPlaceholderEmail()}
	limit := int(registry.Int("import.private_email_report_max", registry.Scope{Kind: registry.ScopeInstance}))
	if err := scan(ctx, repoDir, "", own, limit, found); err != nil {
		return nil, err
	}
	if wikiDir != "" {
		if err := scan(ctx, wikiDir, "wiki ", own, limit, found); err != nil {
			return nil, err
		}
	}
	if len(found.Hits) == 0 {
		return nil, nil
	}
	return found, nil
}

// scan streams the history, which can be very large; only hits up to limit are kept.
func scan(ctx context.Context, dir, prefix string, own map[string]bool, limit int, found *ErrPrivateEmail) error {
	cmd := gitcmd.NewCommand("log", "--all", "--format=%H%x00%ae%x00%ce")
	out, closeOut := cmd.MakeStdoutPipe()
	defer closeOut()
	return cmd.WithDir(dir).WithTimeout(time.Duration(setting.Git.Timeout.Migrate) * time.Second).
		WithPipelineFunc(func(gitcmd.Context) error {
			lines := bufio.NewScanner(out)
			for lines.Scan() {
				f := strings.Split(lines.Text(), "\x00")
				if len(f) != 3 {
					continue
				}
				author, committer := own[strings.ToLower(f[1])], own[strings.ToLower(f[2])]
				role := ""
				switch {
				case author && committer:
					role = "author and committer"
				case author:
					role = "author"
				case committer:
					role = "committer"
				default:
					continue
				}
				if len(found.Hits) < limit {
					found.Hits = append(found.Hits, Hit{SHA: f[0], Role: prefix + role})
				} else {
					found.More++
				}
			}
			return lines.Err()
		}).RunWithStderr(ctx)
}

// Precheck is the check before an import starts, on a blob-less clone of its own. Anything that stops the check lets
// the import go on; CheckImported stays authoritative.
func Precheck(ctx context.Context, doer *user_model.User, cloneAddr string) error {
	on, err := gate(ctx, doer)
	if err != nil {
		log.Error("import pre-check of user %d: %v", doer.ID, err)
	}
	if !on {
		return nil
	}
	// one clone per user at a time: the import counter runs only when the repository is created (SEC-05)
	ok, release, err := globallock.TryLock(ctx, fmt.Sprintf("slithub_import_precheck_%d", doer.ID))
	if err != nil || !ok {
		log.Info("import pre-check of user %d skipped: another one runs (%v)", doer.ID, err)
		return nil
	}
	defer release()
	timeout := time.Duration(registry.Int("import.private_email_check_seconds", registry.Scope{Kind: registry.ScopeInstance})) * time.Second
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dir, cleanup, err := setting.AppDataTempDir("slithub-import-precheck").MkdirTempRandom("source.git")
	if err != nil {
		log.Error("import pre-check of user %d: %v", doer.ID, err)
		return nil
	}
	defer cleanup()
	if err := git.Clone(ctx, cloneAddr, dir, git.CloneRepoOptions{Bare: true, Filter: "blob:none", Timeout: timeout, SkipTLSVerify: setting.Migrations.SkipTLSVerify}); err != nil {
		log.Info("import pre-check of user %d skipped: %s", doer.ID, util.SanitizeCredentialURLs(err.Error()))
		return nil
	}
	hit, err := PrivateAddressCommits(ctx, doer, dir, "")
	if err != nil {
		log.Error("import pre-check of user %d: %v", doer.ID, err)
		return nil
	}
	if hit != nil {
		return hit
	}
	return nil
}

// CheckImported checks the cloned code and wiki of a running import. On a hit, and on any error of the check, it
// removes both directories before it returns, so that nobody can fetch the refused history (MB-23).
func CheckImported(ctx context.Context, doer *user_model.User, repo *repo_model.Repository) error {
	hit, err := checkDirs(ctx, doer, repo)
	if hit == nil && err == nil {
		return nil
	}
	ctx = context.WithoutCancel(ctx)
	for _, r := range []gitrepo.RepositoryFacade{repo.CodeStorageRepo(), repo.WikiStorageRepo()} {
		if err := git.DeleteRepository(ctx, r); err != nil {
			log.Error("removing the refused history of repository %d at %s: %v", repo.ID, gitrepo.RepoLocalPath(r), err)
		}
	}
	if hit != nil {
		return hit
	}
	return err
}

func checkDirs(ctx context.Context, doer *user_model.User, repo *repo_model.Repository) (*ErrPrivateEmail, error) {
	if on, err := gate(ctx, doer); err != nil || !on {
		return nil, err
	}
	wiki := ""
	exist, err := git.IsRepositoryExist(ctx, repo.WikiStorageRepo())
	if err != nil {
		return nil, err
	}
	if exist {
		wiki = gitrepo.RepoLocalPath(repo.WikiStorageRepo())
	}
	return PrivateAddressCommits(ctx, doer, gitrepo.RepoLocalPath(repo.CodeStorageRepo()), wiki)
}

// CheckFailedImport covers an import that failed after the code clone: it returns the refusal when the history carries
// a private address, else cause.
func CheckFailedImport(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, cause error) error {
	if on, err := gate(ctx, doer); err == nil && !on {
		return cause
	}
	var refusal *ErrPrivateEmail
	if errors.As(CheckImported(ctx, doer, repo), &refusal) {
		return refusal
	}
	return cause
}
