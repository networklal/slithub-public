// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package codeowner

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	issues_model "gitea.dev/models/issues"
	org_model "gitea.dev/models/organization"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/cache"
	"gitea.dev/modules/git"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/registry"

	"github.com/dlclark/regexp2/v2"
)

// ErrUnevaluable marks a CODEOWNERS file that cannot be evaluated (a cap, the budget, the size limit); callers fail
// closed on a merge or a direct push and never refuse the creation of a change request (contract X18a 4.2).
var ErrUnevaluable = errors.New("CODEOWNERS could not be evaluated")

// IsUnevaluable reports whether err wraps ErrUnevaluable.
func IsUnevaluable(err error) bool { return errors.Is(err, ErrUnevaluable) }

// Robustness caps (A-50): no BRD row or operator sets them; the BRD's own cap is codeowners.max_bytes.
const (
	maxRuleLines   = 5000                   // lines with a pattern and at least one owner token
	maxOwnerTokens = 20000                  // owner tokens over all lines
	maxOwnerNames  = 500                    // distinct owner tokens, the leading "@" trimmed
	maxLineBytes   = 16384                  // one line; the base tokenizer is quadratic in the length of a token
	patternTimeout = 150 * time.Millisecond // one pattern match, as codeOwnerMatchTimeout in models/issues
)

// Lookups go through variables so a test can count them.
var (
	getUserByName = user_model.GetUserByName
	getOrgByName  = org_model.GetOrgByName
	getTeam       = org_model.GetTeam
	// getBlobByPath is the read of one candidate file; a test fails it.
	getBlobByPath = func(ctx context.Context, c *git.Commit, r *git.Repository, p string) (*git.Blob, error) {
		return c.GetBlobByPath(ctx, r, p)
	}
)

// Deadline is the end of one evaluation budget starting now.
func Deadline() time.Time { return time.Now().Add(matchBudget) }

func unevaluable(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrUnevaluable, fmt.Sprintf(format, args...))
}

func spent(deadline time.Time) bool { return !deadline.IsZero() && !time.Now().Before(deadline) }

type ownerLine struct {
	no     int
	tokens []string
}

// Parse reads CODEOWNERS content like issues_model.GetCodeOwnersFromContent (same rules, same warnings) inside deadline
// and the caps. Pass one tokenizes and counts without touching the database; pass two resolves each distinct owner name
// once. Any cap or a spent deadline gives an error wrapping ErrUnevaluable and no rule, never a partial set.
func Parse(ctx context.Context, content string, deadline time.Time) ([]*issues_model.CodeOwnerRule, []string, error) {
	if content == "" {
		return nil, nil, nil
	}
	var lines []ownerLine
	ruleLines, ownerTokens := 0, 0
	glob := isGlob(content)
	names := map[string]struct{}{}
	for i, line := range strings.Split(content, "\n") {
		if spent(deadline) {
			return nil, nil, errBudget
		}
		if len(line) > maxLineBytes {
			return nil, nil, unevaluable("line %d is longer than %d bytes", i+1, maxLineBytes)
		}
		if glob && i == 0 {
			continue // the marker line; a byte order mark before it would read as a token
		}
		tokens := issues_model.TokenizeCodeOwnersLine(line)
		if len(tokens) == 0 {
			continue
		}
		lines = append(lines, ownerLine{no: i + 1, tokens: tokens})
		if len(tokens) < 2 {
			continue
		}
		ruleLines++
		ownerTokens += len(tokens) - 1
		for _, t := range tokens[1:] {
			names[strings.TrimPrefix(t, "@")] = struct{}{}
		}
		switch {
		case ruleLines > maxRuleLines:
			return nil, nil, unevaluable("more than %d rule lines", maxRuleLines)
		case ownerTokens > maxOwnerTokens:
			return nil, nil, unevaluable("more than %d owner tokens", maxOwnerTokens)
		case len(names) > maxOwnerNames:
			return nil, nil, unevaluable("more than %d distinct owners", maxOwnerNames)
		}
	}

	pctx := ctx
	if !deadline.IsZero() { // a lookup that outlasts the deadline fails with its context (not-exist is never that), so the file is unevaluable
		var cancel context.CancelFunc
		pctx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}
	p := &parser{ctx: pctx, glob: glob, users: map[string]*user_model.User{}, orgs: map[string]orgLookup{}, teams: map[string]*org_model.Team{}}
	rules := make([]*issues_model.CodeOwnerRule, 0)
	warnings := make([]string, 0)
	for _, l := range lines {
		if spent(deadline) {
			return nil, nil, errBudget
		}
		if len(l.tokens) < 2 {
			warnings = append(warnings, fmt.Sprintf("Line: %d: incorrect format", l.no))
			continue
		}
		rule, wr, err := p.line(deadline, l.tokens)
		if err != nil {
			return nil, nil, err
		}
		for _, w := range wr {
			warnings = append(warnings, fmt.Sprintf("Line: %d: %s", l.no, w))
		}
		if rule != nil {
			rules = append(rules, rule)
		}
	}
	if spent(deadline) { // a deadline spent during the last line gives no partial set
		return nil, nil, errBudget
	}
	return rules, warnings, nil
}

// orgLookup is the cached lookup of one organisation; failed is "organization" when it does not exist.
type orgLookup struct {
	org    *org_model.Organization
	failed string
}

type parser struct {
	ctx   context.Context
	glob  bool                        // the file is in glob syntax
	users map[string]*user_model.User // nil value: no such user
	orgs  map[string]orgLookup
	teams map[string]*org_model.Team // key org/team; nil value: no such team
	err   error                      // the first lookup error other than not-exist (fail closed, X18b Y-6)
}

func (p *parser) user(name string) *user_model.User {
	u, ok := p.users[name]
	if !ok {
		var err error
		if u, err = getUserByName(p.ctx, name); err != nil {
			u = nil
			if !user_model.IsErrUserNotExist(err) {
				p.err = err
				return nil
			}
		}
		p.users[name] = u
	}
	return u
}

func (p *parser) org(name string) orgLookup {
	o, ok := p.orgs[name]
	if !ok {
		var err error
		if o.org, err = getOrgByName(p.ctx, name); err != nil {
			if !org_model.IsErrOrgNotExist(err) {
				p.err = err
				return o
			}
			o.failed = "organization"
		}
		p.orgs[name] = o
	}
	return o
}

// team looks one organisation/team pair up once per parse; the team counts only on an exact name match, as the base.
func (p *parser) team(org *org_model.Organization, name string) *org_model.Team {
	key := fmt.Sprintf("%d/%s", org.ID, name)
	t, ok := p.teams[key]
	if !ok {
		var err error
		if t, err = getTeam(p.ctx, org.ID, name); err != nil {
			t = nil
			if !org_model.IsErrTeamNotExist(err) {
				p.err = err
				return nil
			}
		} else if t.Name != name {
			t = nil
		}
		p.teams[key] = t
	}
	return t
}

// line is issues_model.ParseCodeOwnersLine (or its glob form) with owner lookups cached per parse. It stops with errBudget before an
// owner token once the deadline is spent, and with an unevaluable error when a lookup fails other than not-exist.
func (p *parser) line(deadline time.Time, tokens []string) (*issues_model.CodeOwnerRule, []string, error) {
	rule := &issues_model.CodeOwnerRule{
		Users:    make([]*user_model.User, 0),
		Teams:    make([]*org_model.Team, 0),
		Negative: strings.HasPrefix(tokens[0], "!"),
	}
	var warnings []string
	var err error
	if p.glob { // slithub: BR-REPO-06-015
		var expr string
		if expr, err = globToRegexp(strings.TrimPrefix(tokens[0], "!")); err == nil {
			rule.Rule, err = regexp2.Compile(expr, regexp2.Singleline)
		}
		if err != nil {
			return nil, append(warnings, fmt.Sprintf("incorrect codeowner glob: %s", err)), nil
		}
	} else {
		pattern := strings.TrimPrefix(strings.TrimPrefix(tokens[0], "!"), "/")
		if rule.Rule, err = regexp2.Compile(fmt.Sprintf("^%s$", pattern), regexp2.Singleline); err != nil {
			return nil, append(warnings, fmt.Sprintf("incorrect codeowner regexp: %s", err)), nil
		}
	}
	rule.Rule.MatchTimeout = patternTimeout

	for _, token := range tokens[1:] {
		if spent(deadline) {
			return nil, nil, errBudget
		}
		name := strings.TrimPrefix(token, "@")
		if strings.Contains(name, "/") { // only @org/team can contain slashes
			s := strings.Split(name, "/")
			if len(s) != 2 {
				warnings = append(warnings, "incorrect codeowner group: "+name)
				continue
			}
			o := p.org(s[0])
			if p.err == nil && o.failed == "" {
				if team := p.team(o.org, s[1]); team != nil {
					rule.Teams = append(rule.Teams, team)
				}
			}
			if p.err != nil {
				log.Error("CODEOWNERS owner lookup: %v", p.err)
				return nil, nil, unevaluable("owner lookup failed")
			}
			if o.failed != "" {
				warnings = append(warnings, "incorrect codeowner "+o.failed+": "+name)
			}
			continue
		}
		u := p.user(name)
		if p.err != nil {
			log.Error("CODEOWNERS owner lookup: %v", p.err)
			return nil, nil, unevaluable("owner lookup failed")
		}
		if u == nil {
			warnings = append(warnings, "incorrect codeowner user: "+name)
			continue
		}
		rule.Users = append(rule.Users, u)
	}
	if len(rule.Users) == 0 && len(rule.Teams) == 0 {
		return nil, append(warnings, "no users/groups matched"), nil
	}
	return rule, warnings, nil
}

// Rules returns the parsed CODEOWNERS rules of commit: the first of Files found, read up to codeowners.max_bytes (a
// larger one is ErrUnevaluable) and parsed inside deadline. A blob that parses is parsed once per request through the
// request cache; a refusal is not cached. No file: nil, nil.
func Rules(ctx context.Context, gitRepo *git.Repository, commit *git.Commit, deadline time.Time) ([]*issues_model.CodeOwnerRule, error) {
	limit := registry.Int(registry.KeyCodeownersMaxBytes, registry.Scope{Kind: registry.ScopeInstance})
	for _, file := range Files {
		blob, err := getBlobByPath(ctx, commit, gitRepo, file)
		if git.IsErrNotExist(err) {
			continue // no CODEOWNERS at this path, try the next candidate
		} else if err != nil { // any other read error is not "no file" (X18b Y-6)
			log.Error("CODEOWNERS read %q: %v", file, err)
			return nil, unevaluable("cannot read %q", file)
		}
		if blob.Size(ctx) > limit {
			return nil, unevaluable("file %q exceeds the maximum readable size", file)
		}
		return cache.GetWithContextCache(ctx, "slithub_codeowner_rules", blob.ID.String(), func(ctx context.Context, _ string) ([]*issues_model.CodeOwnerRule, error) {
			data, err := blob.GetBlobContent(ctx, limit)
			if err != nil {
				return nil, err
			}
			rules, warnings, err := Parse(ctx, data, deadline)
			for _, w := range warnings {
				log.Warn("CODEOWNERS parsing: %s", w)
			}
			return rules, err
		})
	}
	return nil, nil
}

// FileWarnings is the warning list of the file page: a blob above codeowners.max_bytes gives one unevaluable warning and
// runs no lookup; otherwise the parse warnings plus the error text if the parse fails. A read error gives none.
func FileWarnings(ctx context.Context, blob *git.Blob) []string {
	limit := registry.Int(registry.KeyCodeownersMaxBytes, registry.Scope{Kind: registry.ScopeInstance})
	if blob.Size(ctx) > limit {
		return []string{unevaluable("file exceeds the maximum readable size").Error()}
	}
	data, err := blob.GetBlobContent(ctx, limit)
	if err != nil {
		return nil
	}
	_, warnings, err := Parse(ctx, data, Deadline())
	if err != nil {
		return append(warnings, err.Error())
	}
	return append(warnings, Lint(data)...) // slithub: BR-REPO-06-015 only content the parse accepted
}
