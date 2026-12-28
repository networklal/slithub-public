// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package private // slithub: BR-REPO-01-029

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"

	asymkey_model "gitea.dev/models/asymkey"
	"gitea.dev/models/db"
	deploykey_model "gitea.dev/models/deploykey"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	slithub_ipallow_model "gitea.dev/models/slithub/ipallow"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/services/contexttest"
	slithub_ipallow "gitea.dev/services/slithub/ipallow"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// x25Key inserts a user key of ownerID, or with ownerID 0 a deploy key of repository 1.
func x25Key(t *testing.T, name string, ownerID int64) int64 {
	const content = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICV0MGX/W9IvLA4FXpIuUcdDcbj5KX4syHgsTy7soVgf" // a public key
	k := &asymkey_model.PublicKey{OwnerID: ownerID, Name: name, Fingerprint: "SHA256:" + name, Content: content, Mode: perm.AccessModeWrite, Type: asymkey_model.KeyTypeUser}
	if ownerID == 0 {
		k.Type = asymkey_model.KeyTypeDeploy
	}
	require.NoError(t, db.Insert(t.Context(), k))
	if ownerID == 0 {
		require.NoError(t, db.Insert(t.Context(), &deploykey_model.DeployKey{KeyID: k.ID, RepoID: 1, Name: name, Fingerprint: k.Fingerprint, Mode: perm.AccessModeWrite, KeyType: deploykey_model.KeyTypeSSH}))
	}
	return k.ID
}

// x25Serv runs ServCommand for path "owner/repo" and returns the status and the body with the asked names replaced.
func x25Serv(t *testing.T, keyID int64, path string, push bool, addr string) (int, string) {
	query := "/?mode=1&verb=git-upload-pack"
	if push {
		query = "/?mode=2&verb=git-receive-pack"
	}
	ctx, resp := contexttest.MockPrivateContext(t, query+"&slithub_addr="+addr)
	owner, repo, _ := strings.Cut(path, "/")
	ctx.SetPathParam("keyid", strconv.FormatInt(keyID, 10))
	ctx.SetPathParam("owner", owner)
	ctx.SetPathParam("repo", repo)
	ServCommand(ctx)
	return resp.Code, strings.ReplaceAll(resp.Body.String(), path, "OWNER/REPO")
}

func x25Redirects(t *testing.T) {
	require.NoError(t, db.Insert(t.Context(), &repo_model.Redirect{OwnerID: 2, LowerName: "x25oldname", RedirectRepoID: 2}))
	require.NoError(t, db.Insert(t.Context(), &user_model.Redirect{LowerName: "x25oldacct", RedirectUserID: 2}))
	// repositories of organisation 3 (visible) and 23 (private) that "moved" from user5
	require.NoError(t, db.Insert(t.Context(), &repo_model.Redirect{OwnerID: 5, LowerName: "x25moved", RedirectRepoID: 3}))
	private := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{OwnerID: 23, LowerName: "private_repo_on_private_org"})
	require.NoError(t, db.Insert(t.Context(), &repo_model.Redirect{OwnerID: 5, LowerName: "x25hidden", RedirectRepoID: private.ID}))
}

// TestX25ServNamesNoNewOwner: contract X25 item 6: no answer over an old name holds the new owner or name.
func TestX25ServNamesNoNewOwner(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	x25Redirects(t)
	for _, owner := range []int64{3, 23} {
		require.NoError(t, slithub_ipallow_model.Insert(t.Context(), &slithub_ipallow_model.Entry{OwnerID: owner, CIDR: "192.0.2.0/24", CreatedBy: 1}))
	}
	slithub_ipallow.ResetCache()
	t.Cleanup(func() {
		_, _ = db.GetEngine(context.Background()).Where("1=1").Delete(new(slithub_ipallow_model.Entry))
		slithub_ipallow.ResetCache()
	})
	const outside = "198.51.100.7"
	stranger, deploy := x25Key(t, "x25-stranger", 8), x25Key(t, "x25-deploy", 0)
	_, missing := x25Serv(t, stranger, "user2/x25none", false, outside)
	for path, secrets := range map[string][]string{
		"user2/x25oldname": {"repo2"},
		"x25oldacct/repo2": {"user2/"},
		"user5/x25moved":   {"org3", "repo3"},
		"user5/x25hidden":  {"privated_org", "private_repo_on"},
	} {
		for who, key := range map[string]int64{"user key": stranger, "deploy key": deploy} {
			for _, push := range []bool{false, true} {
				code, body := x25Serv(t, key, path, push, outside)
				assert.Equal(t, http.StatusNotFound, code, "%s %s push=%v: %s", who, path, push, body)
				for _, s := range secrets {
					assert.NotContains(t, body, s, "%s %s", who, path)
				}
				if who == "user key" && !push {
					assert.Equal(t, missing, body, path)
				}
			}
		}
	}
	// a reader still gets the refusal of the target
	for path, reader := range map[string]int64{"user5/x25moved": 2, "user5/x25hidden": 1} {
		code, body := x25Serv(t, x25Key(t, "x25-reader"+strconv.FormatInt(reader, 10), reader), path, false, outside)
		assert.Equal(t, http.StatusForbidden, code, path)
		assert.Contains(t, body, "ip_allow_list", path)
	}
}

// TestX25ServHiddenLikeMissing: contract X25 item 6 (R3): whatever the state of a repository, a caller who may not
// know it gets the answer of a missing one; a reader and a writer keep their refusals.
func TestX25ServHiddenLikeMissing(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	x25Redirects(t)
	set := func(id int64, col string, bean *repo_model.Repository) {
		_, err := db.GetEngine(t.Context()).ID(id).Cols(col).Update(bean)
		require.NoError(t, err)
	}
	set(16, "is_archived", &repo_model.Repository{IsArchived: true})
	set(31, "status", &repo_model.Repository{Status: repo_model.RepositoryBeingMigrated})
	stranger := x25Key(t, "x25-stranger", 8)
	writer := x25Key(t, "x25-writer", 2)
	check := func(paths []string) {
		for _, path := range paths {
			owner, _, _ := strings.Cut(path, "/")
			for _, push := range []bool{false, true} {
				wantCode, want := x25Serv(t, stranger, owner+"/x25none", push, "")
				require.Equal(t, http.StatusNotFound, wantCode, want)
				code, body := x25Serv(t, stranger, path, push, "")
				assert.Equal(t, wantCode, code, "%s push=%v", path, push)
				assert.Equal(t, want, body, "%s push=%v", path, push)
			}
		}
	}
	check([]string{"user2/repo2", "user2/repo16", "org3/repo5", "user2/repo20", "user2/x25oldname", "user5/x25moved"})

	for path, text := range map[string]string{
		"org3/repo5":   "Mirror Repository org3/repo5 is read-only",
		"user2/repo16": "is archived",
		"user2/repo20": "being created",
	} {
		ctx, resp := contexttest.MockPrivateContext(t, "/?mode=2&verb=git-receive-pack")
		owner, repo, _ := strings.Cut(path, "/")
		ctx.SetPathParam("keyid", strconv.FormatInt(writer, 10))
		ctx.SetPathParam("owner", owner)
		ctx.SetPathParam("repo", repo)
		ServCommand(ctx)
		assert.NotEqual(t, http.StatusOK, resp.Code, path)
		assert.Contains(t, resp.Body.String(), text, path)
	}

	_, err := db.GetEngine(t.Context()).ID(2).Cols("is_active").Update(&user_model.User{IsActive: false})
	require.NoError(t, err)
	check([]string{"user2/repo2"})
	code, body := x25Serv(t, x25Key(t, "x25-admin", 1), "user2/repo2", false, "")
	assert.Equal(t, http.StatusForbidden, code)
	assert.Contains(t, body, "the owner is inactive")
}
