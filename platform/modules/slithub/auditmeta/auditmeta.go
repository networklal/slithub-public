// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package auditmeta adds the delegated-actor fields to audit event metadata (contract S40 4.2, BR-GOV-02-008).
package auditmeta

import (
	"context"

	"gitea.dev/modules/json"
	"gitea.dev/modules/web/middleware"
)

// DataKeyDelegate is the request data key holding the Delegate of a delegated REST request.
const DataKeyDelegate = "SlithubDelegate"

// AttributionMax is the BRD width of the attribution text (a format width, not operator-tunable, A-50).
const AttributionMax = 255

// AuthorClassDelegated is metadata.author_class of an event recorded during a delegated request.
const AuthorClassDelegated = "delegated"

// Delegate names the service account (ID, Name) acting for the member (MemberID, MemberName) under the grant of
// organisation OrgID.
type Delegate struct {
	ID         int64
	Name       string
	MemberID   int64
	MemberName string
	OrgID      int64
}

// DelegateOf returns the Delegate of the request, or else the one CarryDelegate put on ctx.
func DelegateOf(ctx context.Context) (Delegate, bool) {
	data := middleware.GetContextData(ctx)
	if data == nil {
		d, ok := ctx.Value(carriedKey{}).(Delegate)
		return d, ok
	}
	d, ok := data[DataKeyDelegate].(Delegate)
	return d, ok
}

type carriedKey struct{}

// CarryDelegate is ctx with the Delegate of from, for work that leaves the request context (merge, branch update).
// The request data store itself is not carried: other code takes its presence for a request.
func CarryDelegate(ctx, from context.Context) context.Context {
	d, ok := DelegateOf(from)
	if !ok {
		return ctx
	}
	return context.WithValue(ctx, carriedKey{}, d)
}

// EnvDelegate is the push-environment entry that carries the Delegate of a delegated REST request into the
// post-receive request (X15-05, D-138); only server-built push environments carry it.
const EnvDelegate = "GITEA_SLITHUB_DELEGATE"

// PushEnv is the push-environment entry of the request's Delegate, or nil when the request holds none.
func PushEnv(ctx context.Context) []string {
	d, ok := DelegateOf(ctx)
	if !ok {
		return nil
	}
	b, err := json.Marshal(d)
	if err != nil {
		return nil
	}
	return []string{EnvDelegate + "=" + string(b)}
}

// SetDelegate stores d as the Delegate of the request; it does nothing without request data.
func SetDelegate(ctx context.Context, d Delegate) {
	if data := middleware.GetContextData(ctx); data != nil {
		data[DataKeyDelegate] = d
	}
}

// Delegation returns md with on_behalf_of, author_class and attribution added when the request data holds a
// Delegate and the event's actor is the member; otherwise md unchanged.
func Delegation(ctx context.Context, actorID int64, md map[string]any) map[string]any {
	d, ok := DelegateOf(ctx)
	if !ok || d.MemberID != actorID {
		return md
	}
	out := make(map[string]any, len(md)+3)
	for k, v := range md {
		out[k] = v
	}
	out["on_behalf_of"] = map[string]any{"type": "user", "id": d.ID, "name": d.Name}
	out["author_class"] = AuthorClassDelegated
	attr := d.Name + " on behalf of @" + d.MemberName
	if len(attr) > AttributionMax {
		attr = attr[:AttributionMax]
	}
	out["attribution"] = attr
	return out
}

// OnBehalfOf is metadata.on_behalf_of, or nil.
func OnBehalfOf(md map[string]any) any {
	return md["on_behalf_of"]
}

// AuthorClass is metadata.author_class, or "".
func AuthorClass(md map[string]any) string {
	s, _ := md["author_class"].(string)
	return s
}
