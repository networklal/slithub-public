// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registrygate // slithub: BR-ORG-04-018

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/test"
	gitea_context "gitea.dev/services/context"
	"gitea.dev/services/contexttest"
	slithub_ssoenforce "gitea.dev/services/slithub/ssoenforce"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestMountSourceLookupFails (contract S47 4.11): one case per outcome; the failures are injected.
func TestMountSourceLookupFails(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 23})
	lookupErr := errors.New("lookup failed")

	run := func() (*Source, *SourceRefusal, error) {
		ctx, _ := contexttest.MockContext(t, "POST /v2/user5/dst/blobs/uploads")
		contexttest.LoadUser(t, ctx, 5)
		ctx.Package = &gitea_context.Package{Owner: ctx.Doer}
		return MountSource(ctx, "privated_org/team/app")
	}
	assertSource := func(msg string) {
		src, denied, err := run()
		require.NoError(t, err, msg)
		assert.Nil(t, denied, msg)
		require.NotNil(t, src, msg)
		assert.Equal(t, Source{OwnerID: owner.ID, Image: "team/app"}, *src, msg)
	}
	assertNone := func(msg string) {
		src, denied, err := run()
		assert.NoError(t, err, msg)
		assert.Nil(t, denied, msg)
		assert.Nil(t, src, msg)
	}
	assertDenied := func(msg string) {
		src, denied, err := run()
		assert.NoError(t, err, msg)
		assert.NotNil(t, denied, msg)
		assert.Nil(t, src, msg)
	}
	assertFailed := func(msg string) {
		src, denied, err := run()
		assert.Error(t, err, msg)
		assert.Nil(t, denied, msg)
		assert.Nil(t, src, msg)
	}
	assertSource("the control: a member reads the source")

	t.Run("owner does not exist", func(t *testing.T) {
		defer test.MockVariableValue(&ownerByName, func(context.Context, string) (*user_model.User, error) {
			return nil, user_model.ErrUserNotExist{}
		})()
		assertNone("typed absence")
	})
	t.Run("owner lookup fails", func(t *testing.T) {
		defer test.MockVariableValue(&ownerByName, func(context.Context, string) (*user_model.User, error) { return nil, lookupErr })()
		assertFailed("unexpected error")
	})
	t.Run("restriction lookup fails inside OwnerOutside", func(t *testing.T) {
		defer test.MockVariableValue(&ownerOutside, func(context.Context, map[string]any, int64, bool) bool { return true })()
		assertNone("folded into outside")
	})
	t.Run("disclosure lookup fails", func(t *testing.T) {
		defer test.MockVariableValue(&readDisclosed, func(*gitea_context.Base, *user_model.User, *user_model.User) (bool, error) {
			return false, lookupErr
		})()
		assertFailed("unexpected error")
	})
	t.Run("a lookup fails inside Refuse", func(t *testing.T) {
		defer test.MockVariableValue(&sourceRefuse, func(context.Context, slithub_ssoenforce.Request) *slithub_ssoenforce.Refusal {
			return &slithub_ssoenforce.Refusal{Code: http.StatusForbidden}
		})()
		assertDenied("the fail-closed refusal")
	})
	for code, check := range map[int]func(string){
		http.StatusForbidden:           assertDenied,
		http.StatusNotFound:            assertNone,
		http.StatusInternalServerError: assertFailed,
	} {
		t.Run(http.StatusText(code)+" of the OAuth rule", func(t *testing.T) {
			defer test.MockVariableValue(&SourceOAuthCheck, func(context.Context, map[string]any, *user_model.User, *user_model.User, bool) (int, string) {
				return code, http.StatusText(code)
			})()
			check("step 7")
		})
	}
}
