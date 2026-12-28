// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package snippet

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"gitea.dev/models/db"
	slithub_role_model "gitea.dev/models/slithub/role"
	snippet_model "gitea.dev/models/slithub/snippet"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/globallock"
	"gitea.dev/modules/log"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	slithub_mail "gitea.dev/services/slithub/mail"
	"gitea.dev/services/slithub/pushrule"
)

// Secret scanning of snippets (contract W18-COLLAB03c, BR-COLLAB-03-029).

// maxShownFindings bounds the findings on the owner's page (robustness, A-50): pushed content decides their number.
const maxShownFindings = 100

// scanCommits is swapped by tests.
var scanCommits = pushrule.ScanCommits

func pushMax() int {
	return int(registry.Int(registry.KeySecretAlertsPushMax, registry.Scope{Kind: registry.ScopeInstance}))
}

// metaFindings is the finding of the title and description, or none.
func metaFindings(title, description string) []pushrule.Finding {
	if pattern := pushrule.SecretIn([]byte(title + "\n" + description)); pattern != "" {
		return []pushrule.Finding{{Pattern: pattern}}
	}
	return nil
}

// ListFindings returns the newest findings of s and their total to its owner, and nothing to anyone else.
func ListFindings(ctx context.Context, doer *user_model.User, s *snippet_model.Snippet) ([]*snippet_model.Finding, int64, error) {
	if doer == nil || doer.ID != s.OwnerID {
		return nil, 0, nil
	}
	return snippet_model.ListFindings(ctx, s.ID, maxShownFindings)
}

// RefTips are the object IDs the refs of s name.
func RefTips(ctx context.Context, s *snippet_model.Snippet) ([]string, error) {
	out, _, err := gitcmd.NewCommand("for-each-ref", "--format=%(objectname)").WithRepo(snippet_model.StorageRepo(s.ID)).RunStdString(ctx)
	if err != nil {
		return nil, err
	}
	return strings.Fields(out), nil
}

// ScanNew scans the commits of s that no object of before reaches, stores the new findings and warns. doer is the
// owner of s.
func ScanNew(ctx context.Context, doer *user_model.User, s *snippet_model.Snippet, before []string) error {
	return scanAndRecord(ctx, doer, s, before, nil)
}

func newFindings(ctx context.Context, s *snippet_model.Snippet, before []string) ([]pushrule.Finding, error) {
	repo := snippet_model.StorageRepo(s.ID)
	cmd := gitcmd.NewCommand("rev-list", "--all")
	if len(before) > 0 { // on stdin: a snippet may have more refs than a command line holds
		cmd.AddArguments("--stdin").WithStdinBytes([]byte("^" + strings.Join(before, "\n^") + "\n"))
	}
	out, _, err := cmd.WithRepo(repo).RunStdString(ctx)
	if err != nil {
		return nil, err
	}
	return scanCommits(ctx, repo, strings.Fields(out), pushMax()+1) // one more, so that record sees the cut
}

// scanAndRecord stores meta even when the commit scan fails; meta goes first, so the cap never drops it.
func scanAndRecord(ctx context.Context, doer *user_model.User, s *snippet_model.Snippet, before []string, meta []pushrule.Finding) error {
	found, scanErr := newFindings(ctx, s, before)
	if scanErr != nil {
		found = nil
	}
	var rows []*snippet_model.Finding
	err := globallock.LockAndDo(ctx, fmt.Sprintf("slithub_snippet_finding_%d", s.ID), func(ctx context.Context) (err error) {
		rows, err = record(ctx, s, append(meta, found...))
		return err
	})
	if err != nil {
		rows = nil // rolled back
	}
	if len(rows) > 0 {
		notify(ctx, s, doer, rows)
	}
	return errors.Join(scanErr, err)
}

// record stores the findings not stored yet, at most secret_alerts.push_max of found, and returns the new rows.
func record(ctx context.Context, s *snippet_model.Snippet, found []pushrule.Finding) ([]*snippet_model.Finding, error) {
	if limit := pushMax(); len(found) > limit {
		log.Warn("snippet secret scan: snippet %d: more than %d findings in one save, the rest skipped (secret_alerts.push_max)", s.ID, limit)
		found = found[:limit]
	}
	var rows []*snippet_model.Finding
	return rows, db.WithTx(ctx, func(ctx context.Context) error {
		for _, f := range found {
			// PostgreSQL refuses other bytes. A pushed path has no length limit of its own: kept, shown and mailed cut
			path := util.TruncateStringBytes(strings.ToValidUTF8(f.Path, "\uFFFD"), maxPathBytes)
			if pushrule.SecretIn([]byte(f.Path)) != "" { // a file named after a secret is never stored or shown
				path = "(redacted)"
			}
			if exists, err := snippet_model.FindingExists(ctx, s.ID, f.Commit, path, f.Pattern); err != nil {
				return err
			} else if exists {
				continue
			}
			row := &snippet_model.Finding{SnippetID: s.ID, CommitSHA: f.Commit, Path: path, Pattern: f.Pattern}
			if err := snippet_model.InsertFinding(ctx, row); err != nil {
				return err
			}
			rows = append(rows, row)
		}
		return nil
	})
}

// securityContacts are the site administrators and instance security managers who can be warned, owner excluded.
func securityContacts(ctx context.Context, owner *user_model.User) ([]*user_model.User, error) {
	admins, _, err := user_model.SearchUsers(ctx, user_model.SearchUserOptions{
		Actor: &user_model.User{IsAdmin: true}, // slithub: BR-ADMIN-03-005
		Types: []user_model.UserType{user_model.UserTypeIndividual}, IsAdmin: optional.Some(true), IsActive: optional.Some(true), IsProhibitLogin: optional.Some(false),
		ListOptions: db.ListOptionsAll,
	})
	if err != nil {
		return nil, err
	}
	ids, err := slithub_role_model.InstanceSecurityManagerIDs(ctx)
	if err != nil {
		return nil, err
	}
	managers, err := user_model.GetUsersByIDs(ctx, ids)
	if err != nil {
		return nil, err
	}
	seen := map[int64]bool{owner.ID: true}
	var contacts []*user_model.User
	for _, u := range append(admins, managers...) {
		if !seen[u.ID] && u.IsActive && u.IsIndividual() && !u.ProhibitLogin {
			seen[u.ID] = true
			contacts = append(contacts, u)
		}
	}
	return contacts, nil
}

// notify mails the owner and the security contacts about newly stored findings. No mail holds a matched value, and
// the security mail no title or path. A failure is logged; the findings stay.
func notify(ctx context.Context, s *snippet_model.Snippet, owner *user_model.User, rows []*snippet_model.Finding) {
	ctx = context.WithoutCancel(ctx) // the findings are stored: a client that left must not stop the warnings
	send := func(u *user_model.User, tpl templates.TplName, subjectKey string, subjectArg ...string) {
		data := map[string]any{ // one map per mail: SendAddress writes into it
			"DisplayName": u.DisplayName(), "SnippetURL": setting.AppURL + "-/snippets/" + s.Slug, "Owner": owner.Name, "Findings": rows,
		}
		if len(subjectArg) > 0 {
			data["SubjectArg"] = subjectArg[0]
		}
		if err := slithub_mail.SendUser(ctx, u, tpl, subjectKey, data); err != nil {
			log.Error("slithub snippet %d: secret mail to user %d: %v", s.ID, u.ID, err)
		}
	}
	send(owner, "mail/slithub/snippet_secret_owner", "slithub.mail.snippet_secret_owner")
	contacts, err := securityContacts(ctx, owner)
	if err != nil {
		log.Error("slithub snippet %d: security contacts: %v", s.ID, err)
		return
	}
	for _, u := range contacts {
		send(u, "mail/slithub/snippet_secret_security", "slithub.mail.snippet_secret_security", owner.Name)
	}
}
