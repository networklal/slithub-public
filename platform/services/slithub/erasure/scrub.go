// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package erasure

import (
	"context"
	"fmt"
	"strings"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
)

type nameKind int

const (
	kindLogin nameKind = iota
	kindEmail
	kindFullName
)

type name struct {
	value      string
	kind       nameKind
	linkedOnly bool
}

// nameSet is N of C2 4.1: the subject's logins, e-mails and full names, each tagged.
type nameSet struct {
	list []*name
}

func (s *nameSet) add(v string, k nameKind) {
	v = strings.TrimSpace(v)
	if v == "" {
		return
	}
	for _, n := range s.list {
		if n.kind == k && strings.EqualFold(n.value, v) {
			return
		}
	}
	s.list = append(s.list, &name{value: v, kind: k, linkedOnly: k == kindFullName})
}

// storedName is one element of N as the names column of a request holds it.
type storedName struct {
	Value string   `json:"value"`
	Kind  nameKind `json:"kind"`
}

func (s *nameSet) encode() (string, error) {
	list := make([]storedName, len(s.list))
	for i, n := range s.list {
		list[i] = storedName{n.value, n.kind}
	}
	b, err := json.Marshal(list)
	return string(b), err
}

func (s *nameSet) decode(data string) error {
	var list []storedName
	if err := json.Unmarshal([]byte(data), &list); err != nil {
		return err
	}
	for _, n := range list {
		s.add(n.Value, n.Kind)
	}
	return nil
}

// addAccount adds the account's login, full name and every e-mail row (activated or not); call it before deletion.
func (s *nameSet) addAccount(ctx context.Context, u *user_model.User) {
	s.add(u.Name, kindLogin)
	s.add(u.FullName, kindFullName)
	s.add(u.Email, kindEmail)
	var rows []*user_model.EmailAddress
	if err := db.GetEngine(ctx).Where("uid = ?", u.ID).Find(&rows); err == nil {
		for _, r := range rows {
			s.add(r.Email, kindEmail)
		}
	}
}

// collect adds the names the audit log holds for the subject: actor, impersonator and user-scope names, and the
// metadata values under previous_name, email and previous_full_name of the subject's user-scope events.
func (s *nameSet) collect(ctx context.Context, S int64) error {
	var events []*audit_model.Event
	if err := db.GetEngine(ctx).Where("actor_id = ? OR impersonator_id = ? OR (scope_type = ? AND scope_id = ?)", S, S, audit_model.ScopeUser, S).Find(&events); err != nil {
		return err
	}
	for _, e := range events {
		if e.ActorID == S {
			s.add(e.ActorName, kindLogin)
		}
		if e.ImpersonatorID == S {
			s.add(e.ImpersonatorName, kindLogin)
		}
		if e.ScopeType == audit_model.ScopeUser && e.ScopeID == S {
			s.add(e.ScopeName, kindLogin)
			var md any
			if json.Unmarshal([]byte(e.Metadata), &md) == nil {
				walkKeys(md, func(key, v string) {
					switch key {
					case "previous_name":
						s.add(v, kindLogin)
					case "email":
						s.add(v, kindEmail)
					case "previous_full_name":
						s.add(v, kindFullName)
					}
				})
			}
		}
	}
	return nil
}

func walkKeys(v any, fn func(key, value string)) {
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			if str, ok := x.(string); ok {
				fn(k, str)
			} else {
				walkKeys(x, fn)
			}
		}
	case []any:
		for _, x := range t {
			walkKeys(x, fn)
		}
	}
}

// markLinkedOnly marks every login or e-mail an existing account holds now; it returns their count.
func (s *nameSet) markLinkedOnly(ctx context.Context) int64 {
	var n int64
	for _, e := range s.list {
		var used bool
		switch e.kind {
		case kindLogin:
			used, _ = user_model.IsUserExist(ctx, 0, e.value)
		case kindEmail:
			used, _ = user_model.IsEmailUsed(ctx, e.value)
		}
		if used && !e.linkedOnly {
			e.linkedOnly = true
			n++
		}
	}
	return n
}

// scrub replaces every element of N in text by the pseudonym (failure texts).
func (s *nameSet) scrub(text, p string) string {
	for _, n := range s.list {
		text = replaceToken(text, n.value, p)
	}
	return text
}

func isTokenChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("_.@+-", c) >= 0
}

// replaceToken replaces whole, case-insensitive occurrences of tok: bounded by the ends or a character outside [A-Za-z0-9_.@+-].
func replaceToken(text, tok, repl string) string {
	if tok == "" || len(tok) > len(text) {
		return text
	}
	var b strings.Builder
	i, last := 0, 0
	for i+len(tok) <= len(text) {
		if strings.EqualFold(text[i:i+len(tok)], tok) &&
			(i == 0 || !isTokenChar(text[i-1])) && (i+len(tok) == len(text) || !isTokenChar(text[i+len(tok)])) {
			b.WriteString(text[last:i])
			b.WriteString(repl)
			i += len(tok)
			last = i
			continue
		}
		i++
	}
	if last == 0 {
		return text
	}
	b.WriteString(text[last:])
	return b.String()
}

// attributionSep splits the fixed attribution form "<service account> on behalf of @<member>" (auditmeta).
const attributionSep = " on behalf of @"

// key rules of C2 4.3: action -> metadata keys holding a user name (whole value) or a repository full name (owner segment).
var (
	ownerSegKeys = map[string][]string{
		"repository:fork:create": {"base_repo"},
		"push_reject":            {"rules_from"},
		"secret_bypass":          {"rules_from"}, // slithub: BR-CR-07-020
		"git_fetch":              {"repository"},
		"git_push":               {"repository"},
		"repo_purge":             {"repo", "full_name"}, // X21b
	}
	wholeLoginKeys = map[string][]string{
		"organization:member:remove":      {"member"},
		"organization:team:member:add":    {"member"},
		"organization:team:member:remove": {"member"},
		"repository:collaborator:add":     {"collaborator"},
		"repository:collaborator:access":  {"collaborator"},
		"repository:collaborator:remove":  {"collaborator"},
		"repository:transfer:start":       {"new_owner"},
		"repository:transfer:finish":      {"old_owner", "new_owner"},
		"org_member_remove_twofactor":     {"member"},
	}
	ownScopeLoginKeys = map[string][]string{"user:name:update": {"previous_name"}}
	ownScopeIDKeys    = map[string][]string{
		"user:openid:add":           {"openid"},
		"user:openid:remove":        {"openid"},
		"user:externallogin:add":    {"external_id"},
		"user:key:principal:add":    {"key"},
		"user:key:principal:remove": {"key"},
	}
)

// newChange builds the redaction function for subject S, pseudonym P and name set N (C2 4.3).
func newChange(S int64, P string, N *nameSet) (func(e *audit_model.Event) bool, error) {
	if S <= 0 {
		return nil, slithub_audit_model.ErrRedactSubject
	}
	return func(e *audit_model.Event) bool {
		linked := e.ActorID == S || e.ImpersonatorID == S || (e.ScopeType == audit_model.ScopeUser && e.ScopeID == S)
		active := func(n *name) bool { return !n.linkedOnly || linked }
		var pairs [][2]string // old -> new values for the message
		set := func(field *string, v string) {
			if *field != v {
				if *field != "" {
					pairs = append(pairs, [2]string{*field, v})
				}
				*field = v
			}
		}
		emailsIn := func(v string) string {
			for _, n := range N.list {
				if n.kind == kindEmail && active(n) {
					v = replaceToken(v, n.value, P)
				}
			}
			return v
		}
		ownerSeg := func(v string) string {
			for _, n := range N.list {
				if n.kind == kindLogin && active(n) && len(v) > len(n.value) && strings.EqualFold(v[:len(n.value)+1], n.value+"/") {
					return P + v[len(n.value):]
				}
			}
			return v
		}
		isLogin := func(v string) bool {
			for _, n := range N.list {
				if n.kind == kindLogin && active(n) && strings.EqualFold(v, n.value) {
					return true
				}
			}
			return false
		}

		orig := *e
		var origMD map[string]any
		_ = json.Unmarshal([]byte(e.Metadata), &origMD)
		templated := orig.Message != "" && renderMessage(&orig, origMD) == orig.Message
		if e.ActorID == S {
			set(&e.ActorName, P)
			e.IPAddress = ""
		}
		if e.ImpersonatorID == S {
			set(&e.ImpersonatorName, P)
			e.IPAddress = ""
		}
		if e.ScopeType == audit_model.ScopeUser && e.ScopeID == S {
			set(&e.ScopeName, P)
		}
		if e.ScopeType == audit_model.ScopeRepository {
			set(&e.ScopeName, ownerSeg(e.ScopeName))
		}
		set(&e.ScopeName, emailsIn(e.ScopeName))

		ownScope := e.ScopeType == audit_model.ScopeUser && e.ScopeID == S
		action := string(e.Action)
		var md any
		if e.Metadata != "" && json.Unmarshal([]byte(e.Metadata), &md) == nil {
			changed := false
			apply := func(m map[string]any) {
				rule := func(keys []string, fn func(string) string) {
					for _, k := range keys {
						if v, ok := m[k].(string); ok {
							if nv := fn(v); nv != v {
								pairs = append(pairs, [2]string{v, nv})
								m[k] = nv
								changed = true
							}
						}
					}
				}
				rule(ownerSegKeys[action], ownerSeg)
				whole := func(v string) string {
					if isLogin(v) {
						return P
					}
					return v
				}
				rule(wholeLoginKeys[action], whole)
				if ownScope {
					rule(ownScopeLoginKeys[action], whole)
					rule(ownScopeIDKeys[action], func(string) string { return P })
				}
			}
			// delegated events (S40, X15-20): on_behalf_of and attribution may name the subject on any action
			delegated := func(m map[string]any) {
				if obo, ok := m["on_behalf_of"].(map[string]any); ok {
					id, _ := obo["id"].(float64)
					if v, ok := obo["name"].(string); ok && v != P && (int64(id) == S || isLogin(v)) {
						pairs = append(pairs, [2]string{v, P})
						obo["name"] = P
						changed = true
					}
				}
				v, ok := m["attribution"].(string)
				if !ok {
					return
				}
				nv := N.scrub(v, P)
				if a, b, form := strings.Cut(v, attributionSep); form {
					for _, x := range []*string{&a, &b} {
						if isLogin(*x) {
							pairs = append(pairs, [2]string{"@" + *x, "@" + P}, [2]string{*x, P})
							*x = P
						}
					}
					nv = a + attributionSep + b
				}
				if nv != v {
					pairs = append(pairs, [2]string{v, nv})
					m["attribution"] = nv
					changed = true
				}
			}
			if top, ok := md.(map[string]any); ok {
				apply(top)
				delegated(top)
				for _, k := range []string{"before", "after"} {
					if sub, ok := top[k].(map[string]any); ok {
						apply(sub)
					}
				}
				// bot_delete keeps its name under before
				if action == "bot_delete" {
					if before, ok := top["before"].(map[string]any); ok {
						if uid, ok := before["user_id"].(float64); ok && int64(uid) == S {
							if v, ok := before["name"].(string); ok && v != P {
								pairs = append(pairs, [2]string{v, P})
								before["name"] = P
								changed = true
							}
						}
					}
				}
			}
			md = mapStrings(md, func(v string) string {
				nv := emailsIn(v)
				if linked {
					for _, n := range N.list {
						if n.kind == kindFullName {
							nv = replaceToken(nv, n.value, P)
						}
					}
				}
				if nv != v {
					changed = true
				}
				return nv
			})
			if changed {
				if b, err := json.Marshal(md); err == nil {
					e.Metadata = string(b)
				}
			}
		}

		msg := e.Message
		if templated {
			var newMD map[string]any
			_ = json.Unmarshal([]byte(e.Metadata), &newMD)
			msg = renderMessage(e, newMD)
		}
		for _, p := range pairs {
			msg = replaceToken(msg, p[0], p[1])
		}
		msg = emailsIn(msg)
		if linked {
			for _, n := range N.list {
				if n.kind == kindFullName {
					msg = replaceToken(msg, n.value, P)
				}
			}
		}
		e.Message = msg
		return orig.ActorName != e.ActorName || orig.ImpersonatorName != e.ImpersonatorName || orig.ScopeName != e.ScopeName ||
			orig.IPAddress != e.IPAddress || orig.Message != e.Message || orig.Metadata != e.Metadata
	}, nil
}

func mapStrings(v any, fn func(string) string) any {
	switch t := v.(type) {
	case string:
		return fn(t)
	case map[string]any:
		for k, x := range t {
			t[k] = mapStrings(x, fn)
		}
		return t
	case []any:
		for i, x := range t {
			t[i] = mapStrings(x, fn)
		}
		return t
	}
	return v
}

// renderMessage fills the action's message template from the event's scope, actor and top-level metadata,
// as services/audit renders it when the event is recorded (C2 4.3 message rule).
func renderMessage(e *audit_model.Event, md map[string]any) string {
	tmpl, ok := audit_model.MessageTemplate(e.Action)
	if !ok {
		return ""
	}
	if _, has := md["repo"]; !has && e.Action == "repo_purge" {
		tmpl = "Permanently deleted repository {scope}." // stored before X21b
	}
	var sb strings.Builder
	rest := tmpl
	for {
		start := strings.IndexByte(rest, '{')
		if start < 0 {
			break
		}
		end := strings.IndexByte(rest[start:], '}')
		if end < 0 {
			break
		}
		end += start
		key := rest[start+1 : end]
		sb.WriteString(rest[:start])
		switch key {
		case "scope":
			sb.WriteString(audit_model.EntityRef{Type: e.ScopeType, ID: e.ScopeID, Name: e.ScopeName}.DisplayName())
		case "actor":
			sb.WriteString(audit_model.EntityRef{Type: audit_model.ScopeUser, ID: e.ActorID, Name: e.ActorName}.DisplayName())
		default:
			if v, ok := md[key]; ok {
				sb.WriteString(fmt.Sprint(v))
			} else {
				sb.WriteString(key)
			}
		}
		rest = rest[end+1:]
	}
	sb.WriteString(rest)
	return sb.String()
}
