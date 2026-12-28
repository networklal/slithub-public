// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package obs

import (
	"context"
	"fmt"
	"os"
	"os/user"
	"strings"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_delegation_model "gitea.dev/models/slithub/delegation"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/log"
	"gitea.dev/modules/private"
	"gitea.dev/modules/slithub/auditmeta"
	"gitea.dev/modules/slithub/logfmt"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
)

// Audit actions of C5 4.5.
var (
	ActionAlertFire           = audit_model.Define("alert_fire", "An observability alert fired.")
	ActionAlertResolve        = audit_model.Define("alert_resolve", "An observability alert was resolved.")
	ActionCLICommandRun       = audit_model.Define("cli_command_run", "Ran a gitea command on the command line.")
	ActionSupportBundleCreate = audit_model.Define("support_bundle_create", "Created a support bundle.")
	ActionRepoPush            = audit_model.Define("repo_push", "Pushed to a repository.")
)

// record writes one best-effort event in its own transaction; a failure is counted and returned for logging.
func record(ctx context.Context, doer *user_model.User, action audit_model.Action, scope audit_model.EntityRef, after any) error {
	err := db.WithTx(ctx, func(ctx context.Context) error {
		return slithub_audit.RecordTx(ctx, doer, action, scope, nil, after)
	})
	if err != nil {
		slithub_audit_model.WriteFailures.Inc()
	}
	return err
}

// GitPush writes the push line to slithub_git and records repo_push (hook 6, D19); refs cut to logs.git_refs_max.
func GitPush(ctx context.Context, opts *private.HookOptions, repo *repo_model.Repository) {
	n := len(opts.RefFullNames)
	keep := min(n, int(limit("logs.git_refs_max")))
	refs, names := make([]map[string]string, 0, keep), make([]string, 0, keep)
	for i := range keep {
		r := map[string]string{"ref": opts.RefFullNames[i].String()}
		if i < len(opts.OldCommitIDs) && i < len(opts.NewCommitIDs) {
			r["old"], r["new"] = opts.OldCommitIDs[i], opts.NewCommitIDs[i]
		}
		refs, names = append(refs, r), append(names, r["ref"])
	}
	logfmt.Write("slithub_git", log.INFO, logfmt.Fields{"repo": repo.FullName(), "pusher_id": opts.UserID, "refs": refs, "ref_count": n})
	_, doer, err := user_model.GetPossibleUserByID(ctx, opts.UserID)
	if err != nil || doer == nil {
		doer = user_model.NewGhostUser()
	}
	TrustDelegate(ctx, opts)
	if err := record(ctx, doer, ActionRepoPush, audit.ScopeFromRepository(repo), map[string]any{"ref_count": n, "refs": names}); err != nil {
		log.Error("slithub obs: record repo_push: %v", err)
	}
}

// TrustDelegate sets the Delegate that a delegated REST request put into the push environment (X15-05, D-138):
// only when its member is the pusher and a grant of its organisation still exists; otherwise nothing changes. It reports
// false for an entry that it cannot verify. The names are read from the user rows (X16-41).
func TrustDelegate(ctx context.Context, opts *private.HookOptions) bool {
	if opts.SlithubDelegate == "" {
		return true
	}
	var d auditmeta.Delegate
	if err := json.Unmarshal([]byte(opts.SlithubDelegate), &d); err != nil {
		log.Warn("slithub obs: push delegate entry does not decode")
		return false
	}
	if d.MemberID != opts.UserID {
		log.Warn("slithub obs: push delegate member %d is not the pusher %d", d.MemberID, opts.UserID)
		return false
	}
	g, err := slithub_delegation_model.GetGrant(ctx, d.ID)
	if err != nil || g == nil || g.OrgID != d.OrgID {
		log.Warn("slithub obs: push delegate %d has no grant of organisation %d (%v)", d.ID, d.OrgID, err)
		return false
	}
	// the names come from the user rows, never from the entry (X16-41)
	sa, err := user_model.GetUserByID(ctx, d.ID)
	var member *user_model.User
	if err == nil {
		member, err = user_model.GetUserByID(ctx, opts.UserID)
	}
	if err != nil {
		log.Warn("slithub obs: push delegate %d or member %d not found: %v", d.ID, opts.UserID, err)
		return false
	}
	d.Name, d.MemberName = sa.Name, member.Name
	auditmeta.SetDelegate(ctx, d)
	return true
}

// secretFlags are the flag names whose values a cli_command_run event never holds (D12); "p" is the alias of
// --password in `gitea admin user change-password` (cmd/admin_user_change_password.go). Every name holding
// password, secret, token or key is redacted too (--azureblob-account-key, --minio-secret-access-key).
// shortcut: a name match, not the urfave/cli flag definitions; a bool flag such as -p of another command
// over-redacts the next word, which only loses audit detail, never leaks a value.
var secretFlags = map[string]bool{"p": true, "password": true, "token": true, "secret": true, "key": true, "bind-password": true, "client-secret": true}

func isSecretFlag(name string) bool {
	name = strings.ToLower(name)
	return secretFlags[name] || strings.Contains(name, "password") || strings.Contains(name, "secret") ||
		strings.Contains(name, "token") || strings.Contains(name, "key")
}

// commandText joins the command words with secret flag values as [redacted]; the joined text then passes the
// free-text rules of logfmt.Redact (URL userinfo, key=value and JSON secrets, tokens; contract X10a).
func commandText(args []string) string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		name, _, hasVal := strings.Cut(strings.TrimLeft(a, "-"), "=")
		if !strings.HasPrefix(a, "-") || !isSecretFlag(name) {
			out = append(out, a)
			continue
		}
		if hasVal {
			out = append(out, a[:strings.Index(a, "=")+1]+"[redacted]")
			continue
		}
		out = append(out, a)
		if i+1 < len(args) {
			out = append(out, "[redacted]")
			i++
		}
	}
	return logfmt.Redact(strings.Join(out, " "))
}

func osUser() string {
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return "unknown"
}

// cliAfter is the after value of cli_command_run: the OS account and the command words without the binary.
func cliAfter(args []string) map[string]any {
	if len(args) > 0 {
		args = args[1:]
	}
	return map[string]any{"os_user": osUser(), "command": commandText(args)}
}

// RecordCLI records cli_command_run for a gitea command that opened the database (hook 10, D12); recording never
// blocks the command: a failure is one stderr line and the counter.
func RecordCLI(ctx context.Context, args []string) {
	ctx = audit.WithOrigin(ctx, audit_model.OriginCLI)
	if err := record(ctx, user_model.NewCliUser(), ActionCLICommandRun, audit.ScopeSystem(), cliAfter(args)); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "slithub: the command was not recorded in the audit trail: %v\n", err)
	}
}
