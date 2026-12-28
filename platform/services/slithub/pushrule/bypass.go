// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pushrule

import (
	"context"
	"fmt"
	"math"
	"strings"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/registry"
	slithub_secretbypass "gitea.dev/modules/slithub/secretbypass"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_setting "gitea.dev/services/slithub/setting"
)

// ActionSecretBypass is recorded when a permitted user pushes a known secret past push.reject_secrets (BR-CR-07-020).
var ActionSecretBypass = audit_model.Define("secret_bypass", "Pushed a known secret past push.reject_secrets with a stated reason.")

// recordBypass writes the secret_bypass event in its own transaction; a variable so a test can make it fail (D6 step 4).
var recordBypass = func(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, after map[string]any) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		return slithub_audit.RecordTx(ctx, doer, ActionSecretBypass, audit.ScopeFromRepository(repo), nil, after)
	})
}

// bypassSetting is the effective push.secret_bypass of src, the repository whose rules apply.
func bypassSetting(ctx context.Context, src *repo_model.Repository) (string, error) {
	s, err := slithub_setting.ScopeOfRepo(ctx, src)
	if err != nil {
		return "", err
	}
	return registry.String(registry.KeyPushSecretBypass, s), nil
}

// MayBypass tells whether doer may push a known secret past push.reject_secrets of src (D7). System doers (deploy
// keys, Actions: ID 0 or below) never may; permission is read on src, not on a fork pushing into it.
func MayBypass(ctx context.Context, doer *user_model.User, src *repo_model.Repository) (bool, error) {
	if doer == nil || doer.ID <= 0 {
		return false, nil
	}
	who, err := bypassSetting(ctx, src)
	if err != nil || who == registry.PushSecretBypassNobody {
		return false, err
	}
	perm, err := access_model.GetDoerRepoPermission(ctx, src, doer)
	if err != nil {
		return false, err
	}
	switch who {
	case registry.PushSecretBypassAdmins:
		return perm.IsAdmin(), nil
	case registry.PushSecretBypassWriters:
		return perm.CanWrite(unit.TypeCode), nil
	}
	return false, nil
}

// BypassField tells whether the web editor shows the reason field to doer: push.reject_secrets is on for repo and
// doer may bypass. Errors are logged and give false.
func BypassField(ctx context.Context, doer *user_model.User, repo *repo_model.Repository) bool {
	rules, src, _, err := Load(ctx, repo)
	if err != nil || !rules.RejectSecrets {
		if err != nil {
			log.Error("push rules: secret bypass field of %s: %v", repo.FullName(), err)
		}
		return false
	}
	ok, err := MayBypass(ctx, doer, src)
	if err != nil {
		log.Error("push rules: secret bypass field of %s: %v", repo.FullName(), err)
		return false
	}
	return ok
}

// bypassReq is the bypass reason a push carries; given is true when the reason channel was used at all.
type bypassReq struct {
	given  bool
	reason string
}

const (
	bypassHint         = " A user permitted by push.secret_bypass may repeat it with a bypass reason: git push -o secret-bypass-reason=<text>, or the secret bypass reason field of the web editor or the API."
	bypassInvalidText  = " Secret bypass refused: the reason must be 1 to 255 characters without control characters."
	bypassReasonSecret = " Secret bypass refused: the reason must not contain a secret."
	bypassNotRecorded  = " Secret bypass refused: the bypass could not be recorded; try again."
	bypassNotPermitted = " Secret bypass refused: you may not bypass this rule (push.secret_bypass is %s)."
)

// tryBypass applies D6 to first, a refusal of push.reject_secrets. granted: the ref may pass and the bypass is
// recorded. Otherwise next is the refusal of another rule that still holds (nil: first stands) and text is what the
// refusal appends. A failure to record is a refusal, not an error: a bypass without its record lets a secret in unlogged.
func (c *compiled) tryBypass(ctx context.Context, doer *user_model.User, repo, src *repo_model.Repository, newID string, ref git.RefName, first *refusal, b bypassReq) (next *refusal, text string, granted bool, err error) {
	if !b.given {
		return nil, bypassHint, false, nil
	}
	if !slithub_secretbypass.Valid(b.reason) {
		return nil, bypassInvalidText, false, nil
	}
	if findSecret([]byte(strings.TrimSpace(b.reason))) != "" { // the reason is stored in the audit row
		return nil, bypassReasonSecret, false, nil
	}
	may, err := MayBypass(ctx, doer, src)
	if err != nil {
		return nil, "", false, err
	}
	if !may {
		who, err := bypassSetting(ctx, src)
		if err != nil {
			return nil, "", false, err
		}
		return nil, fmt.Sprintf(bypassNotPermitted, who), false, nil
	}
	rest := *c.Rules // every other rule still applies
	rest.RejectSecrets = false
	again := *c
	again.Rules = &rest
	if next, err = again.check(ctx, newID, ref); err != nil || next != nil {
		return next, "", false, err
	}
	found, err := Findings(ctx, c.gitRepo, c.env, newID, math.MaxInt)
	if err == nil && len(found) == 0 {
		err = fmt.Errorf("secret findings gone before record") // the commits became reachable between the two passes
	}
	if err == nil {
		path := found[0].Path
		if findSecret([]byte(path)) != "" {
			path = "(redacted)" // a file named after a secret
		}
		err = recordBypass(ctx, doer, repo, map[string]any{
			"rule": registry.KeyPushRejectSecrets, "ref": ref.String(), "commit": found[0].Commit, "path": path,
			"pattern": found[0].Pattern, "findings": len(found), "reason": strings.TrimSpace(b.reason), "rules_from": src.FullName(),
		})
	}
	if err != nil {
		log.Error("push rules: record secret_bypass in %s: %v", repo.FullName(), err)
		return nil, bypassNotRecorded, false, nil
	}
	return nil, "", true, nil
}
