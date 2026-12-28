// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package audit

import (
	"context"
	"reflect"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/services/audit"
)

// Secret is a value that is compared and never written: it reads set or unset, and changed when it was replaced.
type Secret string

func (s Secret) String() string {
	if s == "" {
		return "unset"
	}
	return "set"
}

// GoString keeps %#v from printing the value.
func (s Secret) GoString() string { return s.String() }

// MarshalJSON keeps the value out of the stored metadata.
func (s Secret) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

// Kind names the actions of one kind of object, and the message placeholders with the state key each is taken from.
type Kind struct {
	Add, Update, Remove audit_model.Action
	Fields              map[string]string
}

// Change runs write and records what it changed, both in one transaction (R8). state reads the stored object, nil when
// there is none: it decides between Add, Update and Remove. Equal states record nothing. A nil doer is the actor of
// the context.
func Change(ctx context.Context, doer *user_model.User, kind Kind, scope audit_model.EntityRef,
	state func(context.Context) (map[string]any, error), write func(context.Context) error,
) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		before, err := state(ctx)
		if err != nil {
			return err
		}
		if err := write(ctx); err != nil {
			return err
		}
		after, err := state(ctx)
		if err != nil {
			return err
		}
		action, b, a, src := diff(kind, before, after)
		if action == "" {
			return nil
		}
		fields := map[string]any{}
		for placeholder, key := range kind.Fields {
			fields[placeholder] = src[key]
		}
		if doer == nil {
			doer = audit.DoerFromContext(ctx)
		}
		return RecordTxWith(ctx, doer, action, scope, orNil(b), orNil(a), fields)
	})
}

// diff answers the action, the two sides of the event and the state the placeholders are filled from; no action means
// nothing changed. An update keeps only the keys that differ, and id.
func diff(kind Kind, before, after map[string]any) (action audit_model.Action, b, a, src map[string]any) {
	switch {
	case before == nil && after == nil:
		return "", nil, nil, nil
	case before == nil:
		return kind.Add, nil, after, after
	case after == nil:
		return kind.Remove, before, nil, before
	}
	b, a = map[string]any{}, map[string]any{}
	keys := map[string]bool{}
	for k := range before {
		keys[k] = true
	}
	for k := range after {
		keys[k] = true
	}
	for k := range keys {
		old, cur := before[k], after[k]
		if reflect.DeepEqual(old, cur) {
			continue
		}
		b[k], a[k] = old, cur
		if o, ok := old.(Secret); ok && o != "" {
			if c, ok := cur.(Secret); ok && c != "" {
				a[k] = "changed"
			}
		}
	}
	if len(a) == 0 {
		return "", nil, nil, nil
	}
	if id, ok := after["id"]; ok {
		b["id"], a["id"] = before["id"], id
	}
	return kind.Update, b, a, after
}

// orNil keeps a nil map out of the metadata, so the absent side reads null.
func orNil(m map[string]any) any {
	if m == nil {
		return nil
	}
	return m
}
