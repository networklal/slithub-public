// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pushrule

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	mergequeue_model "gitea.dev/models/slithub/mergequeue"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/log"
	"gitea.dev/modules/private" // slithub: BR-CR-07-020
	"gitea.dev/modules/slithub/gitcap"
	"gitea.dev/modules/slithub/registry"
	slithub_secretbypass "gitea.dev/modules/slithub/secretbypass" // slithub: BR-CR-07-020
	"gitea.dev/services/audit"
	gitea_context "gitea.dev/services/context"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_refname "gitea.dev/services/slithub/refname"
)

const mebibyte = 1 << 20

// Refuse runs CheckRef for the pre-receive hook and writes the answer: 500 on an error, 403 with the rule text
// on a refusal; true when it wrote (X-17, BR-REPO-06-001).
func Refuse(ctx *gitea_context.PrivateContext, env []string, isWiki bool, oldID, newID string, ref git.RefName, pushOptions private.GitPushOptions) bool {
	var b bypassReq                                                     // slithub: BR-CR-07-020
	b.reason, b.given = pushOptions[slithub_secretbypass.PushOptionKey] // slithub: BR-CR-07-020
	msg, err := checkRef(ctx, ctx.Doer, ctx.Repo.Repository, ctx.Repo.GitRepo, env, isWiki, oldID, newID, ref, b)
	if err != nil {
		ctx.PrivateInternalErrorf("push rules: %v", err)
		return true
	}
	if msg != "" {
		ctx.PrivateUserErrorf(http.StatusForbidden, "%s", msg)
		return true
	}
	return false
}

// refusal is a broken rule: the D10 reason, the commit and the path ("" when the rule is not about a file).
type refusal struct {
	key, reason, commit, path string
}

// CheckBranchName applies push.branch_name_pattern to a branch name that is created without a push, as a rename is
// (X21c finding 34). The refusal is a refname.ErrNameRule, which the callers already answer.
func CheckBranchName(ctx context.Context, repo *repo_model.Repository, name string) error {
	rules, src, _, err := Load(ctx, repo)
	if err != nil {
		return err
	}
	re, err := compile(rules.BranchNamePattern)
	if err != nil || re == nil || re.MatchString(name) {
		return err
	}
	return &slithub_refname.ErrNameRule{Kind: "branch", Name: name, Rule: fmt.Sprintf("push rule %s of %s: branch name does not match %s",
		registry.KeyPushBranchNamePattern, src.FullName(), rules.BranchNamePattern)}
}

// compiled holds the parsed rules of one CheckRef call (nil when the rule is off).
type compiled struct {
	*Rules
	branch, message, files *regexp.Regexp
	domains                []string
	scanMax                int64
	gitRepo                *git.Repository
	env                    []string
}

func compile(p string) (*regexp.Regexp, error) {
	if p == "" {
		return nil, nil
	}
	return regexp.Compile(p)
}

// CheckRef checks one pushed ref against the push rules that apply to repo (D6). It returns ("", nil) when the
// ref passes, (msg, nil) after recording push_reject, and ("", err) on a git or database error.
func CheckRef(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, gitRepo *git.Repository, env []string, isWiki bool, oldID, newID string, ref git.RefName) (string, error) {
	return checkRef(ctx, doer, repo, gitRepo, env, isWiki, oldID, newID, ref, bypassReq{})
}

// checkRef is CheckRef with the secret bypass reason of the push (BR-CR-07-020, D6).
func checkRef(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, gitRepo *git.Repository, env []string, isWiki bool, oldID, newID string, ref git.RefName, b bypassReq) (string, error) {
	if isWiki || strings.Trim(newID, "0") == "" {
		return "", nil
	}
	rules, src, _, err := Load(ctx, repo)
	if err != nil {
		return "", err
	}
	if *rules == (Rules{}) {
		return "", nil
	}
	if synced, err := inBase(ctx, repo, newID); err != nil || synced {
		return "", err
	}
	c := &compiled{
		Rules: rules, gitRepo: gitRepo, env: env,
		scanMax: registry.Int(registry.KeyPushSecretScanMaxBytes, registry.Scope{Kind: registry.ScopeInstance}),
	}
	if c.branch, err = compile(rules.BranchNamePattern); err != nil {
		return "", err
	}
	if c.message, err = compile(rules.CommitMessagePattern); err != nil {
		return "", err
	}
	if c.files, err = compile(rules.ForbiddenFileNames); err != nil {
		return "", err
	}
	if rules.AuthorEmailDomains != "" {
		c.domains = strings.Split(strings.ToLower(rules.AuthorEmailDomains), ",")
	}
	r, err := c.check(ctx, newID, ref)
	if err != nil || r == nil {
		return "", err
	}
	suffix := ""
	if r.key == registry.KeyPushRejectSecrets { // slithub: BR-CR-07-020
		next, text, granted, err := c.tryBypass(ctx, doer, repo, src, newID, ref, r, b) // slithub: BR-CR-07-020
		if err != nil {                                                                 // slithub: BR-CR-07-020
			return "", err // slithub: BR-CR-07-020
		} else if granted { // slithub: BR-CR-07-020
			return "", nil // slithub: BR-CR-07-020
		} // slithub: BR-CR-07-020
		if next != nil { // slithub: BR-CR-07-020
			r = next // slithub: BR-CR-07-020
		} // slithub: BR-CR-07-020
		suffix = text // slithub: BR-CR-07-020
	} // slithub: BR-CR-07-020
	msg := fmt.Sprintf("Push refused by push rule %s of %s: %s (ref %s, commit %s)", r.key, src.FullName(), r.reason, ref.String(), r.commit) + suffix
	after := map[string]any{"rule": r.key, "ref": ref.String(), "commit": r.commit, "path": r.path, "rules_from": src.FullName()}
	if err := db.WithTx(ctx, func(ctx context.Context) error {
		return slithub_audit.RecordTx(ctx, doer, ActionPushReject, audit.ScopeFromRepository(repo), nil, after)
	}); err != nil {
		log.Error("push rules: record push_reject in %s: %v", repo.FullName(), err)
	}
	return msg, nil
}

// inBase reports whether newID already exists in the direct base of a fork: a fork sync, not checked (D6).
func inBase(ctx context.Context, repo *repo_model.Repository, newID string) (bool, error) {
	if !repo.IsFork || repo.ForkID == 0 {
		return false, nil
	}
	base, err := repo_model.GetRepositoryByID(ctx, repo.ForkID)
	if repo_model.IsErrRepoNotExist(err) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	_, _, runErr := gitcmd.NewCommand("cat-file", "-e").AddDynamicArguments(newID + "^{commit}").WithRepo(base).RunStdString(ctx)
	return runErr == nil, nil
}

// maxGitOutput caps what one Git command of a check holds in memory (A-50 robustness constant, LR-94): above it the
// check fails and the push is refused. A variable so a test can lower it.
var maxGitOutput int64 = 64 * mebibyte

func (c *compiled) git(ctx context.Context, cmd *gitcmd.Command) ([]byte, error) {
	// a file up to scanMax is read whole for the secret scan
	return gitcap.Output(ctx, cmd.WithRepo(c.gitRepo).WithEnv(c.env), max(maxGitOutput, c.scanMax))
}

func (c *compiled) check(ctx context.Context, newID string, ref git.RefName) (*refusal, error) {
	if c.branch != nil && ref.IsBranch() && !c.branch.MatchString(ref.BranchName()) {
		return &refusal{registry.KeyPushBranchNamePattern, "branch name does not match " + c.BranchNamePattern, newID, ""}, nil
	}
	commitRules := c.RequireSignedCommits || c.domains != nil || c.message != nil
	fileRules := c.files != nil || c.MaxFileSizeMB > 0 || c.RejectSecrets || c.RejectSecretFiles // slithub: BR-REPO-06-005
	if !commitRules && !fileRules {
		return nil, nil
	}
	out, err := c.newCommits(ctx, newID)
	if err != nil {
		return nil, err
	}
	// shortcut: one git process per commit and per file; a cat-file --batch reader if large pushes get slow.
	for _, sha := range strings.Fields(string(out)) {
		if commitRules {
			if r, err := c.checkCommit(ctx, sha); err != nil || r != nil {
				return r, err
			}
		}
		if fileRules {
			if r, err := c.checkFiles(ctx, sha); err != nil || r != nil {
				return r, err
			}
		}
	}
	return nil, nil
}

// newCommits lists the commits newID brings.
// branches only: refs/pull holds fork commits and the tag API takes any commit, both without this check
func (c *compiled) newCommits(ctx context.Context, newID string) ([]byte, error) {
	return c.git(ctx, gitcmd.NewCommand("rev-list").AddDynamicArguments(newID).AddArguments("--not", mergequeue_model.NotQueueBranches, "--branches"))
}

func (c *compiled) readCommit(ctx context.Context, sha string) (*git.Commit, error) {
	raw, err := c.git(ctx, gitcmd.NewCommand("cat-file", "commit").AddDynamicArguments(sha))
	if err != nil {
		return nil, err
	}
	id, err := git.NewIDFromString(sha)
	if err != nil {
		return nil, err
	}
	return git.CommitFromReader(id, bytes.NewReader(raw))
}

func (c *compiled) checkCommit(ctx context.Context, sha string) (*refusal, error) {
	commit, err := c.readCommit(ctx, sha)
	if err != nil {
		return nil, err
	}
	if c.RequireSignedCommits {
		key, reason, err := signatureRefusal(ctx, commit, c.RejectPartialSignatures) // slithub: BR-REPO-06-009
		if err != nil {
			return nil, err
		} else if key != "" {
			return &refusal{key, reason, sha, ""}, nil
		}
	}
	if c.domains != nil {
		email := strings.ToLower(commit.Author.Email)
		if !slices.Contains(c.domains, email[strings.LastIndex(email, "@")+1:]) {
			return &refusal{registry.KeyPushAuthorEmailDomains, "author email domain is not one of " + c.AuthorEmailDomains, sha, ""}, nil
		}
	}
	if c.message != nil && !c.message.MatchString(commit.MessageUTF8()) {
		return &refusal{registry.KeyPushCommitMessagePattern, "commit message does not match " + c.CommitMessagePattern, sha, ""}, nil
	}
	return nil, nil
}

// changedFiles parses `git diff-tree -c -r -z` output into the added or modified paths, their blob IDs and status
// letters. A merge commit lists what differs from all its parents; its status is A only when no parent had the path.
func changedFiles(out string) (paths, blobs, status []string) {
	parts := strings.Split(out, "\x00")
	for i := 0; i+1 < len(parts); i += 2 {
		// ":<old mode> <new mode> <old id> <new id> <status>"; n parents: n colons, n+1 modes and IDs, n letters
		n := len(parts[i]) - len(strings.TrimLeft(parts[i], ":"))
		f := strings.Fields(parts[i])
		if n == 0 || len(f) != 2*n+3 {
			continue
		}
		mode, letters := f[n], f[2*n+2]
		if mode == "160000" || mode == "000000" || !strings.ContainsAny(letters, "AMT") {
			continue
		}
		st := letters[:1]
		if st == "A" && strings.Trim(letters, "A") != "" {
			st = "M"
		}
		paths, blobs, status = append(paths, parts[i+1]), append(blobs, f[2*n+1]), append(status, st)
	}
	return paths, blobs, status
}

// diffTree lists what the commit sha adds or changes, a merge commit included (X21c finding 31).
func diffTree(sha string) *gitcmd.Command {
	return gitcmd.NewCommand("diff-tree", "-c", "-r", "-z", "--no-commit-id", "--root").AddDynamicArguments(sha)
}

func (c *compiled) checkFiles(ctx context.Context, sha string) (*refusal, error) {
	out, err := c.git(ctx, diffTree(sha))
	if err != nil {
		return nil, err
	}
	paths, blobs, status := changedFiles(string(out))
	for i, p := range paths {
		shown := p
		if findSecret([]byte(p)) != "" { // a file named after a secret is never shown or audited
			shown = "(redacted)"
		}
		if c.RejectSecretFiles && status[i] == "A" { // slithub: BR-REPO-06-005 only newly added paths, by name
			if kind := SecretFileKind(p); kind != "" {
				return &refusal{registry.KeyPushRejectSecretFiles, fmt.Sprintf("path %s is a secret-bearing file (%s)", shown, kind), sha, shown}, nil
			}
		}
		if c.files != nil && c.files.MatchString(p) {
			return &refusal{registry.KeyPushForbiddenFileNames, fmt.Sprintf("path %s matches %s", shown, c.ForbiddenFileNames), sha, shown}, nil
		}
		if c.MaxFileSizeMB <= 0 && !c.RejectSecrets {
			continue
		}
		out, err := c.git(ctx, gitcmd.NewCommand("cat-file", "-s").AddDynamicArguments(blobs[i]))
		if err != nil {
			return nil, err
		}
		size, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
		if err != nil {
			return nil, err
		}
		if c.MaxFileSizeMB > 0 && size > c.MaxFileSizeMB*mebibyte {
			return &refusal{registry.KeyPushMaxFileSizeMB, fmt.Sprintf("file %s is larger than %d MiB", shown, c.MaxFileSizeMB), sha, shown}, nil
		}
		if !c.RejectSecrets || size > c.scanMax {
			continue
		}
		blob, err := c.git(ctx, gitcmd.NewCommand("cat-file", "blob").AddDynamicArguments(blobs[i]))
		if err != nil {
			return nil, err
		}
		if name := findSecret(blob); name != "" {
			return &refusal{registry.KeyPushRejectSecrets, fmt.Sprintf("file %s contains a secret (%s)", shown, name), sha, shown}, nil
		}
	}
	return nil, nil
}
