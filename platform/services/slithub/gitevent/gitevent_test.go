// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package gitevent

import (
	"strings"
	"testing"

	asymkey_model "gitea.dev/models/asymkey"
	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func prepare(t *testing.T, on bool) {
	require.NoError(t, unittest.PrepareTestDatabase())
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	var values []registry.Value
	if on {
		values = []registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyAuditGitEvents, Value: true}}
	}
	registry.Replace(values)
	t.Cleanup(func() { registry.Replace(nil) })
}

func gitEvents(t *testing.T) []*audit_model.Event {
	var evs []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).In("action", "git_fetch", "git_push").Asc("id").Find(&evs))
	return evs
}

func TestRecordServ(t *testing.T) {
	prepare(t, false)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	user := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	key := &asymkey_model.PublicKey{ID: 1, Type: asymkey_model.KeyTypeUser}
	RecordServ(t.Context(), user, key, repo, git.CmdVerbUploadPack)
	assert.Empty(t, gitEvents(t), "off by default: no event")

	prepare(t, true)
	RecordServ(t.Context(), user, key, repo, git.CmdVerbUploadPack)
	deployUser := user_model.NewDeployKeyUserWithKeyID(1)
	RecordServ(t.Context(), deployUser, &asymkey_model.PublicKey{ID: 2, Type: asymkey_model.KeyTypeDeploy}, repo, git.CmdVerbReceivePack)
	RecordServ(t.Context(), user, key, repo, git.CmdVerbUploadArchive)
	RecordServ(t.Context(), user, key, repo, git.CmdVerbLfsAuthenticate)
	evs := gitEvents(t)
	require.Len(t, evs, 2, "upload-archive and LFS record nothing")
	assert.Equal(t, audit_model.Action("git_fetch"), evs[0].Action)
	md := audit_model.DecodeMetadata(evs[0].Metadata)
	assert.Equal(t, "key", md["actor_type"])
	assert.Equal(t, "ssh", md["protocol"])
	assert.Equal(t, repo.FullName(), md["repository"])
	assert.Equal(t, user.ID, evs[0].ActorID)
	assert.Equal(t, audit_model.Action("git_push"), evs[1].Action)
	assert.Equal(t, "deploy_key", audit_model.DecodeMetadata(evs[1].Metadata)["actor_type"])
	assert.True(t, strings.HasPrefix(evs[1].ActorCredential, "deploy-key:"), evs[1].ActorCredential)
}

func TestRecordHTTP(t *testing.T) {
	prepare(t, true)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	user := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	RecordHTTP(t.Context(), user, repo, "upload-pack", "access-token:5")
	RecordHTTP(t.Context(), user, repo, "receive-pack", "")
	RecordHTTP(t.Context(), nil, repo, "upload-pack", "")
	evs := gitEvents(t)
	require.Len(t, evs, 2, "anonymous records nothing")
	assert.Equal(t, "token", audit_model.DecodeMetadata(evs[0].Metadata)["actor_type"])
	assert.Equal(t, "http", audit_model.DecodeMetadata(evs[0].Metadata)["protocol"])
	assert.Equal(t, "user", audit_model.DecodeMetadata(evs[1].Metadata)["actor_type"])
}
