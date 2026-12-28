// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package ipallow keeps the IP allow lists of organisations and of the instance and decides on the client address
// of every request to a resource of an organisation (contract S47, BR-ORG-04-018).
package ipallow

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"unicode/utf8"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/slithub/grouprole"
	slithub_ipallow_model "gitea.dev/models/slithub/ipallow"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/netaddr"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
)

var (
	ActionIPAllowAdd    = audit_model.Define("ip_allow_add", "Added an IP allow list range to {scope}.")
	ActionIPAllowRemove = audit_model.Define("ip_allow_remove", "Removed an IP allow list range from {scope}.")
)

// descriptionWidth mirrors the description column (A-50).
const descriptionWidth = 255

// Rules of the refusals (Reading (h), (i)).
const (
	RuleInvalid     = "ip_allow_invalid"
	RuleTooBroad    = "ip_allow_too_broad"
	RuleDescription = "ip_allow_description"
	RuleDuplicate   = "ip_allow_duplicate"
	RuleNarrow      = "ip_allow_narrow"
)

// Error is a refusal of the service: status, rule ("" for permission and not found), message, and the values the
// web page puts into its text.
type Error struct {
	Status int
	Rule   string
	Msg    string
	Args   []any
}

func (e *Error) Error() string { return e.Msg }

// AsError returns the refusal inside err.
func AsError(err error) (*Error, bool) {
	var e *Error
	ok := errors.As(err, &e)
	return e, ok
}

var (
	ErrPermission = &Error{Status: http.StatusForbidden, Msg: "ip_allow: you may not manage this list"}
	ErrNotExist   = &Error{Status: http.StatusNotFound, Msg: "ip_allow: no such range in this list"}
)

func ruleError(status int, rule, format string, args ...any) *Error {
	return &Error{Status: status, Rule: rule, Msg: "ip_allow: rule " + rule + ": " + fmt.Sprintf(format, args...), Args: args}
}

// canManage: the instance list needs a site administrator, an organisation list an owner of it or of an ancestor.
func canManage(ctx context.Context, doer *user_model.User, ownerID int64) error {
	if doer == nil {
		return ErrPermission
	}
	if ownerID == 0 {
		if doer.IsAdmin {
			return nil
		}
		return ErrPermission
	}
	ok, err := grouprole.IsOwner(ctx, doer, ownerID)
	if err != nil {
		return err
	}
	if !ok {
		return ErrPermission
	}
	return nil
}

// ParseRange parses one range or bare address into its masked canonical form (Reading (h)).
func ParseRange(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	ps := netaddr.ParsePrefixes([]string{s})
	if s == "" || len(ps) != 1 {
		return netip.Prefix{}, ruleError(http.StatusUnprocessableEntity, RuleInvalid, "%s is not a CIDR range", s)
	}
	if ps[0].Bits() == 0 {
		return netip.Prefix{}, ruleError(http.StatusUnprocessableEntity, RuleTooBroad, "%s is too broad", ps[0].String())
	}
	return ps[0], nil
}

// covers reports whether outer contains the whole of inner.
func covers(outer, inner netip.Prefix) bool {
	return outer.Addr().Is4() == inner.Addr().Is4() && outer.Bits() <= inner.Bits() && outer.Contains(inner.Addr())
}

func scopeOf(ctx context.Context, ownerID int64) audit_model.EntityRef {
	if ownerID == 0 {
		return audit.ScopeSystem()
	}
	return audit.ScopeFromUserID(ctx, ownerID)
}

func ownerName(ctx context.Context, ownerID int64) string {
	if u, err := user_model.GetUserByID(ctx, ownerID); err == nil {
		return u.Name
	}
	return fmt.Sprintf("organisation %d", ownerID)
}

// List returns the entries of ownerID after the permission check.
func List(ctx context.Context, doer *user_model.User, ownerID int64) ([]*slithub_ipallow_model.Entry, error) {
	if err := canManage(ctx, doer, ownerID); err != nil {
		return nil, err
	}
	return slithub_ipallow_model.List(ctx, ownerID)
}

// Add stores a range in the list of ownerID (0 the instance) and audits it in the same transaction (4.8).
func Add(ctx context.Context, doer *user_model.User, ownerID int64, cidr, description string) (*slithub_ipallow_model.Entry, error) {
	if err := canManage(ctx, doer, ownerID); err != nil {
		return nil, err
	}
	p, err := ParseRange(cidr)
	if err != nil {
		return nil, err
	}
	description = strings.TrimSpace(description)
	if utf8.RuneCountInString(description) > descriptionWidth {
		return nil, ruleError(http.StatusUnprocessableEntity, RuleDescription, "the description is longer than %d characters", descriptionWidth)
	}
	own, err := slithub_ipallow_model.List(ctx, ownerID)
	if err != nil {
		return nil, err
	}
	for _, e := range own {
		if e.CIDR == p.String() {
			return nil, ruleError(http.StatusConflict, RuleDuplicate, "%s is already in the list", p.String())
		}
	}
	if ownerID != 0 {
		anc := grouptree.Ancestors(ownerID)
		lists, err := slithub_ipallow_model.ListOwners(ctx, anc)
		if err != nil {
			return nil, err
		}
		for _, a := range anc {
			if len(lists[a]) == 0 {
				continue
			}
			inside := false
			for _, e := range lists[a] {
				if q, err := netip.ParsePrefix(e.CIDR); err == nil && covers(q, p) {
					inside = true
					break
				}
			}
			if !inside {
				return nil, ruleError(http.StatusUnprocessableEntity, RuleNarrow, "%s lies outside the list of %s", p.String(), ownerName(ctx, a))
			}
		}
	}
	e := &slithub_ipallow_model.Entry{OwnerID: ownerID, CIDR: p.String(), Description: description, CreatedBy: doer.ID}
	err = db.WithTx(ctx, func(ctx context.Context) error {
		if err := slithub_ipallow_model.Insert(ctx, e); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionIPAllowAdd, scopeOf(ctx, ownerID), nil,
			map[string]any{"cidr": e.CIDR, "description": e.Description})
	})
	ResetCache() // also after a rollback: no stale count
	if err != nil {
		// a parallel add of the same range passed the check above and the unique index refused this insert
		if rows, lerr := slithub_ipallow_model.List(ctx, ownerID); lerr == nil {
			for _, row := range rows {
				if row.CIDR == p.String() {
					return nil, ruleError(http.StatusConflict, RuleDuplicate, "%s is already in the list", p.String())
				}
			}
		}
		return nil, err
	}
	return e, nil
}

// Remove deletes the range id from the list of ownerID and audits it in the same transaction (4.8).
func Remove(ctx context.Context, doer *user_model.User, ownerID, id int64) (*slithub_ipallow_model.Entry, error) {
	if err := canManage(ctx, doer, ownerID); err != nil {
		return nil, err
	}
	var gone *slithub_ipallow_model.Entry
	err := db.WithTx(ctx, func(ctx context.Context) error {
		e, err := slithub_ipallow_model.Delete(ctx, ownerID, id)
		if err != nil {
			return err
		}
		if e == nil {
			return ErrNotExist
		}
		gone = e
		return slithub_audit.RecordTx(ctx, doer, ActionIPAllowRemove, scopeOf(ctx, ownerID),
			map[string]any{"cidr": e.CIDR, "description": e.Description}, nil)
	})
	ResetCache()
	if err != nil {
		return nil, err
	}
	return gone, nil
}

// ParseAddr parses the address of the check tool.
func ParseAddr(address string) (string, error) {
	address = strings.TrimSpace(address)
	a, err := netip.ParseAddr(address)
	if err != nil {
		return "", ruleError(http.StatusUnprocessableEntity, RuleInvalid, "%s is not an IP address", address)
	}
	return a.Unmap().WithZone("").String(), nil
}

// Check answers whether address would be allowed by the decision of Reading (f) for ownerID, as if it made a
// request; for the instance list (ownerID 0) whether the instance list holds it (Reading (j)).
func Check(ctx context.Context, doer *user_model.User, ownerID int64, address string) (bool, error) {
	if err := canManage(ctx, doer, ownerID); err != nil {
		return false, err
	}
	addr, err := ParseAddr(address)
	if err != nil {
		return false, err
	}
	if ownerID == 0 {
		lists, err := rangesOf(ctx, []int64{0})
		if err != nil {
			return false, err
		}
		return netaddr.Contains(lists[0], addr), nil
	}
	_, allowed, err := decide(ctx, ownerID, addr)
	return allowed, err
}
