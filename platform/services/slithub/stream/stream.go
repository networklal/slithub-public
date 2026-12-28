// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package stream manages audit stream receivers and delivers audit events to them (contract C4, BR-GOV-02-021).
package stream

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"slices"
	"strconv"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	"gitea.dev/models/slithub/grouprole"
	stream_model "gitea.dev/models/slithub/stream"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/secret"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
)

// secretBytes is the signing secret length in bytes; wire format (64 hex characters), not a tunable limit (C4 R12).
const secretBytes = 32

// Audit actions of C4 section 3.
var (
	ActionCreate       = audit_model.Define("audit_stream_create", "Created an audit stream receiver.")
	ActionUpdate       = audit_model.Define("audit_stream_update", "Changed an audit stream receiver.")
	ActionDelete       = audit_model.Define("audit_stream_delete", "Deleted an audit stream receiver.")
	ActionSecretRotate = audit_model.Define("audit_stream_secret_rotate", "Rotated the signing secret of an audit stream receiver.")
	ActionPause        = audit_model.Define("audit_stream_pause", "Paused an audit stream receiver after failed deliveries.")
	ActionSkip         = audit_model.Define("audit_stream_skip", "Skipped audit events an audit stream receiver can no longer receive.")
)

// streamActor is the actor of the events the platform itself records (C4 D19).
func streamActor() *user_model.User { return &user_model.User{ID: -1, Name: "(audit-stream)"} }

func instanceScope() registry.Scope { return registry.Scope{Kind: registry.ScopeInstance} }

func limit(key string) int64 { return registry.Int(key, instanceScope()) }

func ownerID(org *organization.Organization) int64 {
	if org == nil {
		return 0
	}
	return org.ID
}

func scopeOf(org *organization.Organization) audit_model.EntityRef {
	if org == nil {
		return audit.ScopeSystem()
	}
	return audit.ScopeFromUser(org.AsUser())
}

// allowed: site administrators for the instance, administrators or group owners for a group (R5).
func allowed(ctx context.Context, doer *user_model.User, org *organization.Organization) error {
	if doer == nil {
		return util.ErrPermissionDenied
	}
	if doer.IsAdmin {
		return nil
	}
	if org != nil {
		if ok, err := grouprole.IsOwner(ctx, doer, org.ID); err != nil {
			return err
		} else if ok {
			return nil
		}
	}
	return util.ErrPermissionDenied
}

func checkURL(s string) error {
	u, err := url.Parse(s)
	if err != nil || !u.IsAbs() || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return util.NewInvalidArgumentErrorf("rule url: the URL must be an absolute http or https URL")
	}
	if u.User != nil {
		return util.NewInvalidArgumentErrorf("rule url_credentials: the URL must not contain a user name or password")
	}
	return nil
}

// auditURL is the scheme-and-host form of a receiver URL that audit events record (A-82); the port stays part of
// the host. The row, the API answer and the request keep the full URL.
func auditURL(s string) string {
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// urlChangeMarkers writes "changed" into before and after for a changed path and a changed query (X8-25).
func urlChangeMarkers(before, after map[string]any, oldURL, newURL string) {
	o, errO := url.Parse(oldURL)
	n, errN := url.Parse(newURL)
	if errO != nil || errN != nil {
		return
	}
	if o.Path != n.Path {
		before["url_path"], after["url_path"] = "changed", "changed"
	}
	if o.RawQuery != n.RawQuery {
		before["url_query"], after["url_query"] = "changed", "changed"
	}
}

func checkActions(actions []string) error {
	all := audit_model.AllActions()
	for _, a := range actions {
		if !slices.Contains(all, audit_model.Action(a)) {
			return util.NewInvalidArgumentErrorf("rule actions: unknown audit action %s", a)
		}
	}
	return nil
}

func encodeActions(actions []string) string {
	if actions == nil {
		actions = []string{}
	}
	b, _ := json.Marshal(actions)
	return string(b)
}

func decodeActions(s string) []string {
	res := []string{}
	_ = json.Unmarshal([]byte(s), &res)
	return res
}

// newSecret makes a 64-hex-character secret and its encrypted form (C4 D4).
func newSecret() (plain, encrypted string, err error) {
	plain = hex.EncodeToString(util.CryptoRandomBytes(secretBytes))
	encrypted, err = secret.EncryptSecret(setting.SecretKey, plain)
	return plain, encrypted, err
}

// Sign is the X-Slithub-Signature value: "sha256=" + hex HMAC-SHA256(secret, "<unix>.<body>") (C4 D4).
func Sign(secretKey []byte, unix int64, body []byte) string {
	m := hmac.New(sha256.New, secretKey)
	_, _ = m.Write([]byte(strconv.FormatInt(unix, 10) + "."))
	_, _ = m.Write(body)
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}

func unixPtr(u int64) *time.Time {
	if u == 0 {
		return nil
	}
	t := time.Unix(u, 0).UTC()
	return &t
}

func status(r *stream_model.Receiver) string {
	switch {
	case !r.Active:
		return "inactive"
	case r.Paused:
		return "paused"
	case r.FailCount > 0:
		return "retrying"
	}
	return "active"
}

// ToAPI maps a receiver to its REST form; the secret is never set here.
func ToAPI(ctx context.Context, r *stream_model.Receiver) *structs.SlithubAuditStream {
	res := &structs.SlithubAuditStream{
		ID: r.ID, URL: r.URL, Actions: decodeActions(r.Actions), Active: r.Active, Status: status(r),
		CursorSeq: r.CursorSeq, FailCount: r.FailCount, NextAttemptAt: unixPtr(r.NextAttemptUnix),
		LastSuccessAt: unixPtr(r.LastSuccessUnix), LastFailureAt: unixPtr(r.LastFailureUnix),
		LastStatusCode: r.LastStatusCode, LastError: r.LastError, DeliveredEvents: r.DeliveredEvents,
		Created: r.CreatedUnix.AsTime().UTC(), Updated: r.UpdatedUnix.AsTime().UTC(),
	}
	if r.OwnerID != 0 {
		if p, ok := grouptree.PathOf(r.OwnerID); ok {
			res.Group = p
		} else if org, err := organization.GetOrgByID(ctx, r.OwnerID); err == nil {
			res.Group = org.Name
		}
	}
	if u, err := user_model.GetUserByID(ctx, r.CreatedBy); err == nil {
		res.CreatedBy = u.Name
	} else {
		res.CreatedBy = user_model.NewGhostUser().Name
	}
	return res
}

// startAtHead sets the cursor to the chain head inside the caller's transaction.
func startAtHead(ctx context.Context, r *stream_model.Receiver) error {
	head, err := slithub_audit_model.HeadSeq(ctx)
	if err != nil {
		return err
	}
	r.CursorSeq = head
	return stream_model.UpdateCols(ctx, r, "cursor_seq")
}

// Create registers a receiver; the answer carries the secret, the only time besides RotateSecret.
func Create(ctx context.Context, doer *user_model.User, org *organization.Organization, opt structs.SlithubCreateAuditStreamOption) (*structs.SlithubAuditStream, error) {
	if err := allowed(ctx, doer, org); err != nil {
		return nil, err
	}
	if err := checkURL(opt.URL); err != nil {
		return nil, err
	}
	if err := checkActions(opt.Actions); err != nil {
		return nil, err
	}
	active := opt.Active == nil || *opt.Active
	var plain string
	r, err := db.WithTx2(ctx, func(ctx context.Context) (*stream_model.Receiver, error) {
		n, err := stream_model.CountByOwner(ctx, ownerID(org))
		if err != nil {
			return nil, err
		}
		if maxN := limit(registry.KeyStreamMaxReceivers); n >= maxN {
			return nil, util.NewInvalidArgumentErrorf("rule max_receivers: at most %d stream receivers per scope (stream.max_receivers)", maxN)
		}
		var enc string
		if plain, enc, err = newSecret(); err != nil {
			return nil, err
		}
		r := &stream_model.Receiver{OwnerID: ownerID(org), URL: opt.URL, SecretEncrypted: enc, Actions: encodeActions(opt.Actions), Active: active, CreatedBy: doer.ID}
		if err := stream_model.Insert(ctx, r); err != nil {
			return nil, err
		}
		if err := slithub_audit.RecordTx(ctx, doer, ActionCreate, scopeOf(org), nil,
			map[string]any{"id": r.ID, "url": auditURL(r.URL), "actions": decodeActions(r.Actions), "active": r.Active, "secret": "changed"}); err != nil {
			return nil, err
		}
		return r, startAtHead(ctx, r) // after its own event, which RecordTx chained under the head lock (C4 D8)
	})
	if err != nil {
		return nil, err
	}
	res := ToAPI(ctx, r)
	res.Secret = plain
	return res, nil
}

// List lists the receivers of the instance (org nil) or one group.
func List(ctx context.Context, doer *user_model.User, org *organization.Organization, opts db.ListOptions) ([]*structs.SlithubAuditStream, int64, error) {
	if err := allowed(ctx, doer, org); err != nil {
		return nil, 0, err
	}
	list, total, err := stream_model.List(ctx, ownerID(org), opts)
	if err != nil {
		return nil, 0, err
	}
	res := make([]*structs.SlithubAuditStream, len(list))
	for i, r := range list {
		res[i] = ToAPI(ctx, r)
	}
	return res, total, nil
}

// Get shows one receiver of the scope.
func Get(ctx context.Context, doer *user_model.User, org *organization.Organization, id int64) (*structs.SlithubAuditStream, error) {
	if err := allowed(ctx, doer, org); err != nil {
		return nil, err
	}
	r, err := stream_model.GetByID(ctx, ownerID(org), id)
	if err != nil {
		return nil, err
	}
	return ToAPI(ctx, r), nil
}

// Update changes url, actions or active; inactive to active starts at the head, a resume keeps the cursor (C4 4).
func Update(ctx context.Context, doer *user_model.User, org *organization.Organization, id int64, opt structs.SlithubEditAuditStreamOption) (*structs.SlithubAuditStream, error) {
	if err := allowed(ctx, doer, org); err != nil {
		return nil, err
	}
	if opt.URL != nil {
		if err := checkURL(*opt.URL); err != nil {
			return nil, err
		}
	}
	if opt.Actions != nil {
		if err := checkActions(*opt.Actions); err != nil {
			return nil, err
		}
	}
	r, err := db.WithTx2(ctx, func(ctx context.Context) (*stream_model.Receiver, error) {
		r, err := stream_model.GetByID(ctx, ownerID(org), id)
		if err != nil {
			return nil, err
		}
		before, after := map[string]any{"id": r.ID}, map[string]any{"id": r.ID}
		var cols []string
		activated := false
		if opt.URL != nil && *opt.URL != r.URL {
			before["url"], after["url"] = auditURL(r.URL), auditURL(*opt.URL)
			urlChangeMarkers(before, after, r.URL, *opt.URL)
			r.URL = *opt.URL
			cols = append(cols, "url")
		}
		if opt.Actions != nil {
			if enc := encodeActions(*opt.Actions); enc != r.Actions {
				before["actions"], after["actions"] = decodeActions(r.Actions), decodeActions(enc)
				r.Actions = enc
				cols = append(cols, "actions")
			}
		}
		if opt.Active != nil {
			switch {
			case *opt.Active && !r.Active: // activation: start at the head after this event (C4 D8)
				activated = true
				before["active"], after["active"] = false, true
				if r.Paused {
					before["paused"], after["paused"] = true, false
				}
				r.Active, r.Paused, r.FailCount, r.NextAttemptUnix = true, false, 0, 0
				cols = append(cols, "active", "paused", "fail_count", "next_attempt_unix")
				takeOver(r, doer, before, after, &cols)
			case *opt.Active && r.Paused: // resume from the cursor (pause buffer)
				before["paused"], after["paused"] = true, false
				r.Paused, r.FailCount, r.NextAttemptUnix = false, 0, 0
				cols = append(cols, "paused", "fail_count", "next_attempt_unix")
				takeOver(r, doer, before, after, &cols)
			case !*opt.Active && r.Active:
				before["active"], after["active"] = true, false
				r.Active = false
				cols = append(cols, "active")
			}
		}
		if len(cols) == 0 {
			return r, nil
		}
		if err := stream_model.UpdateCols(ctx, r, cols...); err != nil {
			return nil, err
		}
		if err := slithub_audit.RecordTx(ctx, doer, ActionUpdate, scopeOf(org), before, after); err != nil {
			return nil, err
		}
		if activated {
			return r, startAtHead(ctx, r)
		}
		return r, nil
	})
	if err != nil {
		return nil, err
	}
	return ToAPI(ctx, r), nil
}

// takeOver makes the doer who activates or resumes a receiver its creator: the doer passed allowed, so the
// receiver delivers again under an owner of its scope (X8-31, A-83).
func takeOver(r *stream_model.Receiver, doer *user_model.User, before, after map[string]any, cols *[]string) {
	before["created_by"], after["created_by"] = r.CreatedBy, doer.ID
	r.CreatedBy = doer.ID
	*cols = append(*cols, "created_by")
}

// Delete removes a receiver.
func Delete(ctx context.Context, doer *user_model.User, org *organization.Organization, id int64) error {
	if err := allowed(ctx, doer, org); err != nil {
		return err
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		r, err := stream_model.GetByID(ctx, ownerID(org), id)
		if err != nil {
			return err
		}
		if err := stream_model.DeleteByID(ctx, r.ID); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionDelete, scopeOf(org),
			map[string]any{"id": r.ID, "url": auditURL(r.URL), "actions": decodeActions(r.Actions), "active": r.Active, "paused": r.Paused}, nil)
	})
}

// RotateSecret replaces the signing secret; the answer carries the new one.
func RotateSecret(ctx context.Context, doer *user_model.User, org *organization.Organization, id int64) (*structs.SlithubAuditStream, error) {
	if err := allowed(ctx, doer, org); err != nil {
		return nil, err
	}
	var plain string
	r, err := db.WithTx2(ctx, func(ctx context.Context) (*stream_model.Receiver, error) {
		r, err := stream_model.GetByID(ctx, ownerID(org), id)
		if err != nil {
			return nil, err
		}
		if plain, r.SecretEncrypted, err = newSecret(); err != nil {
			return nil, err
		}
		if err := stream_model.UpdateCols(ctx, r, "secret_encrypted"); err != nil {
			return nil, err
		}
		changed := map[string]any{"id": r.ID, "secret": "changed"}
		return r, slithub_audit.RecordTx(ctx, doer, ActionSecretRotate, scopeOf(org), changed, changed)
	})
	if err != nil {
		return nil, err
	}
	res := ToAPI(ctx, r)
	res.Secret = plain
	return res, nil
}
