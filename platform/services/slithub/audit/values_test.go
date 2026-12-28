// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package audit

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"

	actions_model "gitea.dev/models/actions"
	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	webhook_model "gitea.dev/models/webhook"
	"gitea.dev/modules/json"
	webhook_module "gitea.dev/modules/webhook"
	"gitea.dev/services/audit"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var actionChangeTest = audit_model.Define("change_test", "Changed {thing}.")

func stored(t *testing.T, action audit_model.Action) []*audit_model.Event {
	t.Helper()
	var es []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", string(action)).Asc("id").Find(&es))
	return es
}

func TestChange(t *testing.T) {
	prepare(t)
	kind := Kind{Add: actionChangeTest, Update: actionChangeTest, Remove: actionChangeTest, Fields: map[string]string{"thing": "name"}}
	var cur map[string]any
	change := func(next map[string]any, fail error) error {
		return Change(t.Context(), nil, kind, repoScope,
			func(context.Context) (map[string]any, error) { return cur, nil },
			func(context.Context) error {
				if fail == nil {
					cur = next
				}
				return fail
			})
	}
	last := func(n int) map[string]any {
		es := stored(t, actionChangeTest)
		require.Len(t, es, n)
		return audit_model.DecodeMetadata(es[n-1].Metadata)
	}

	require.NoError(t, change(map[string]any{"id": 1, "name": "a", "list": []int64{}, "same": true}, nil))
	md := last(1)
	assert.Nil(t, md["before"])
	assert.Equal(t, "a", md["thing"])
	assert.Len(t, md["after"], 4)

	require.NoError(t, change(map[string]any{"id": 1, "name": "a", "list": []int64{2}, "same": true}, nil))
	md = last(2)
	assert.Equal(t, map[string]any{"id": 1.0, "list": []any{}}, md["before"], "the changed keys and id only")
	assert.Equal(t, map[string]any{"id": 1.0, "list": []any{2.0}}, md["after"])

	require.NoError(t, change(cur, nil))
	last(2)
	assert.Error(t, change(nil, errors.New("no")))
	last(2)

	require.NoError(t, change(nil, nil))
	md = last(3)
	assert.Nil(t, md["after"])
	assert.Len(t, md["before"], 4, "a removal keeps the whole state")
	assert.Equal(t, "a", md["thing"])

	// a failed event rolls the change back
	_, err := db.GetEngine(t.Context()).Where("1=1").Delete(new(slithub_audit_model.ChainHead))
	require.NoError(t, err)
	err = Change(t.Context(), nil, kind, repoScope,
		func(ctx context.Context) (map[string]any, error) {
			n, err := db.GetEngine(ctx).Where("name = ?", "x27-row").Count(new(webhook_model.Webhook))
			return map[string]any{"name": "x", "n": n}, err
		},
		func(ctx context.Context) error { return db.Insert(ctx, &webhook_model.Webhook{Name: "x27-row"}) })
	assert.Error(t, err)
	unittest.AssertNotExistsBean(t, &webhook_model.Webhook{Name: "x27-row"})
}

func TestSecretNeverWritten(t *testing.T) {
	value := Secret("made-up-" + "value")
	m := map[string]any{"s": value}
	bs, err := json.Marshal(m)
	require.NoError(t, err)
	for _, text := range []string{string(bs), fmt.Sprintf("%v", m), fmt.Sprintf("%+v", m), fmt.Sprintf("%#v", m), fmt.Sprintf("%#v", value)} {
		assert.NotContains(t, text, string(value))
		assert.Contains(t, text, "set")
	}
	bs, err = json.Marshal(Secret(""))
	require.NoError(t, err)
	assert.Equal(t, `"unset"`, string(bs))
	_, b, a, _ := diff(Kind{}, map[string]any{"s": value}, map[string]any{"s": value + "2"})
	assert.Equal(t, value, b["s"])
	assert.Equal(t, "changed", a["s"])
}

func TestWebhookValues(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	// secret-scan:fixture test-only value
	w := &webhook_model.Webhook{RepoID: 1, URL: "https://u:p@hooks.example.com:8443/t/PATHMARK?k=v", Type: "gitea", Secret: "made-up-one", HookEvent: &webhook_module.HookEvent{PushOnly: true}}
	require.NoError(t, w.UpdateEvent())
	save := func(edit func()) {
		require.NoError(t, ChangeWebhook(ctx, SystemWebhookKind(), w, func(ctx context.Context) error {
			edit()
			require.NoError(t, w.UpdateEvent())
			return webhook_model.UpdateWebhook(ctx, w)
		}))
	}
	require.NoError(t, ChangeWebhook(ctx, SystemWebhookKind(), w, func(ctx context.Context) error { return webhook_model.CreateWebhook(ctx, w) }))
	es := stored(t, audit_model.RepositoryWebhookAdd)
	require.Len(t, es, 1)
	assert.Contains(t, es[0].Message, "https://hooks.example.com:8443")
	updates := func(n int) map[string]any {
		es = stored(t, audit_model.RepositoryWebhookUpdate)
		require.Len(t, es, n)
		assert.NotContains(t, es[n-1].Metadata+es[n-1].Message, "PATHMARK")
		assert.NotContains(t, es[n-1].Metadata, "made-up-")
		return audit_model.DecodeMetadata(es[n-1].Metadata)["after"].(map[string]any)
	}
	save(func() { w.URL = "https://hooks.example.com:8443/other/PATHMARK" })
	assert.Equal(t, "changed", updates(1)["url"])
	save(func() { w.Secret = "made-up-two" })
	assert.Equal(t, "changed", updates(2)["secret"])
	require.NoError(t, w.SetHeaderAuthorization("made-up-header"))
	save(func() {})
	assert.Equal(t, "set", updates(3)["authorization_header"])
	require.NoError(t, w.SetHeaderAuthorization("made-up-header")) // a new cipher text of the same value
	save(func() {})
	updates(3)
	save(func() { w.HookEvent = &webhook_module.HookEvent{SendEverything: true} })
	assert.Equal(t, true, updates(4)["send_everything"])

	// a hook of another repository reads as none: nothing is recorded
	foreign := &webhook_model.Webhook{ID: w.ID, RepoID: 2}
	require.NoError(t, ChangeWebhook(ctx, SystemWebhookKind(), foreign, func(context.Context) error { return nil }))
	updates(4)

	for _, c := range []struct {
		ownerID int64
		action  audit_model.Action
	}{{3, audit_model.OrganizationWebhookAdd}, {2, audit_model.UserWebhookAdd}, {0, audit_model.SystemWebhookAdd}} {
		h := &webhook_model.Webhook{OwnerID: c.ownerID, URL: "http://h.example.com/x", Type: "gitea"}
		require.NoError(t, ChangeWebhook(ctx, SystemWebhookKind(), h, func(ctx context.Context) error { return webhook_model.CreateWebhook(ctx, h) }))
		assert.Len(t, stored(t, c.action), 1, c.action)
	}
}

// complete fails when a change of an exported stored field leaves the state as it was, so a new upstream field is noticed.
func complete[T any](t *testing.T, state func(*T) map[string]any, skip ...string) {
	typ := reflect.TypeFor[T]()
	for i := range typ.NumField() {
		f := typ.Field(i)
		if !f.IsExported() || f.Tag.Get("xorm") == "-" || slices.Contains(skip, f.Name) {
			continue
		}
		v := new(T)
		field := reflect.ValueOf(v).Elem().Field(i)
		switch field.Kind() {
		case reflect.Bool:
			field.SetBool(true)
		case reflect.Int64:
			field.SetInt(7)
		case reflect.String:
			field.SetString("x")
		case reflect.Slice:
			field.Set(reflect.Append(field, reflect.Zero(f.Type.Elem())))
		default:
			t.Fatalf("field %s: add its kind to this test", f.Name)
		}
		assert.NotEqual(t, state(new(T)), state(v), "field %s is not in the state", f.Name)
	}
}

func TestRuleValuesComplete(t *testing.T) {
	complete(t, ruleState, "ID", "RepoID", "Repo", "CreatedUnix", "UpdatedUnix")
}

func TestTagRuleValuesComplete(t *testing.T) {
	complete(t, tagRuleState, "ID", "RepoID", "RegexPattern", "GlobPattern", "CreatedUnix", "UpdatedUnix")
}

func TestRuleAndOrderValues(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	for _, name := range []string{"x27-a", "x27-b"} {
		rule := &git_model.ProtectedBranch{RepoID: repo.ID, RuleName: name}
		require.NoError(t, ChangeRule(ctx, nil, repo, rule, func(ctx context.Context) error { return db.Insert(ctx, rule) }))
	}
	assert.Len(t, stored(t, audit_model.RepositoryBranchProtectionAdd), 2)
	require.NoError(t, ChangeRuleOrder(ctx, repo, func(ctx context.Context) error {
		_, err := db.GetEngine(ctx).Where("branch_name = ?", "x27-a").Cols("priority").Update(&git_model.ProtectedBranch{Priority: 99})
		return err
	}))
	assert.Len(t, stored(t, ActionBranchRuleOrderSet), 1)
	pt := &git_model.ProtectedTag{RepoID: repo.ID, NamePattern: "v*"}
	require.NoError(t, ChangeTagRule(ctx, repo, pt, git_model.InsertProtectedTag))
	require.NoError(t, ChangeTagRule(ctx, repo, pt, git_model.DeleteProtectedTag))
	assert.Len(t, stored(t, audit_model.RepositoryTagProtectionAdd), 1)
	assert.Len(t, stored(t, audit_model.RepositoryTagProtectionRemove), 1)
}

func TestOAuthAppAndOwnerActionsValues(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	org := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	app, err := ChangeOAuthApp(ctx, org, 0, func(ctx context.Context) (*auth_model.OAuth2Application, error) {
		return auth_model.CreateOAuth2Application(ctx, auth_model.CreateOAuth2ApplicationOptions{Name: "x27", UserID: org.ID, RedirectURIs: []string{"http://a.example.com/cb"}})
	})
	require.NoError(t, err)
	_, err = ChangeOAuthApp(ctx, org, app.ID, func(ctx context.Context) (*auth_model.OAuth2Application, error) {
		return auth_model.UpdateOAuth2Application(ctx, auth_model.UpdateOAuth2ApplicationOptions{ID: app.ID, Name: "x27", UserID: org.ID, RedirectURIs: []string{"http://b.example.com/cb"}})
	})
	require.NoError(t, err)
	es := stored(t, audit.OAuth2ApplicationUpdate.Org)
	require.Len(t, es, 1)
	md := audit_model.DecodeMetadata(es[0].Metadata)
	assert.Equal(t, []any{"http://a.example.com/cb"}, md["before"].(map[string]any)["redirect_uris"])
	assert.Equal(t, []any{"http://b.example.com/cb"}, md["after"].(map[string]any)["redirect_uris"])

	require.NoError(t, ChangeOwnerActions(ctx, org, func(ctx context.Context) error {
		return actions_model.SetOwnerActionsConfig(ctx, org.ID, actions_model.OwnerActionsConfig{TokenPermissionMode: repo_model.ActionsTokenPermissionModeRestricted})
	}))
	es = stored(t, ActionActionsPermissionsEdit)
	require.Len(t, es, 1)
	md = audit_model.DecodeMetadata(es[0].Metadata)
	assert.Equal(t, string(repo_model.ActionsTokenPermissionModeRestricted), md["after"].(map[string]any)["token_permission_mode"])
}
