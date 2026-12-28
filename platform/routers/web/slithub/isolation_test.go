// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/contenthost"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/storage"
	"gitea.dev/modules/system"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/test"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/web"
	"gitea.dev/routers/common"
	web_routers "gitea.dev/routers/web"
	"gitea.dev/routers/web/slithub"
	"gitea.dev/services/contexttest"
	slithub_cargoindex "gitea.dev/services/slithub/cargoindex"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestReleaseAndAttachmentRefusalsConcealed (contract S50 D19, D20) drives the real handlers behind the host rule:
// each refusal of a signed user answers like an unknown UUID.
func TestReleaseAndAttachmentRefusalsConcealed(t *testing.T) {
	unittest.PrepareTestEnv(t)
	key := setting.CfgProvider.Section("server").Key("SLITHUB_CONTENT_HOST")
	key.SetValue("content.example.test")
	t.Cleanup(func() { key.SetValue("") })
	t.Cleanup(test.MockVariableValue(&setting.AppDomain, "example.test"))
	t.Cleanup(test.MockVariableValue(&setting.AppURL, "http://example.test/"))
	t.Cleanup(test.MockVariableValue(&setting.SecretKey, "unit test key, not a secret"))
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeySecuritySubdomainIsolation, Value: true}})
	t.Cleanup(func() { registry.Replace(nil) })
	slithub_ssoenforce_model.ResetCache()

	const writer, reader = int64(2), int64(8)
	release := func(repoID int64, tag string, draft bool) *repo_model.Release {
		r := &repo_model.Release{RepoID: repoID, PublisherID: writer, TagName: tag, LowerTagName: tag, Title: tag, IsDraft: draft}
		require.NoError(t, db.Insert(t.Context(), r))
		return r
	}
	asset := func(n int, rel *repo_model.Release) *repo_model.Attachment {
		a := &repo_model.Attachment{
			UUID: fmt.Sprintf("50505050-0000-0000-0000-%012d", n), RepoID: rel.RepoID, ReleaseID: rel.ID,
			Name: "a.txt", UploaderID: writer, Size: 3,
		}
		require.NoError(t, db.Insert(t.Context(), a))
		_, err := storage.Attachments.Save(a.RelativePath(), strings.NewReader("s50"), 3)
		require.NoError(t, err)
		return a
	}
	asset(1, release(1, "s50-a", false))
	asset(2, release(1, "s50-draft", true))
	foreign := asset(3, release(3, "s50-org", false)) // repository 3 belongs to organisation 3

	r := web.NewRouter()
	r.BeforeRouting(common.ProtocolMiddlewares()...)
	r.Mount("/", web_routers.Routes())
	get := func(uid int64, path string) *httptest.ResponseRecorder {
		q := contenthost.Sign(path, uid, time.Now())
		resp := httptest.NewRecorder()
		r.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "http://content.example.test"+path+"?"+q.Encode(), nil))
		return resp
	}
	// every header but those that differ between two requests for reasons of the request
	headers := func(resp *httptest.ResponseRecorder) http.Header {
		h := resp.Header().Clone()
		h.Del("Date")
		h.Del("X-Request-ID")
		for name := range h {
			if strings.HasPrefix(name, "Ratelimit-") {
				delete(h, name)
			}
		}
		return h
	}
	unknown := get(reader, "/attachments/00000000-0000-0000-0000-000000000000")
	require.Equal(t, http.StatusNotFound, unknown.Code)
	require.Equal(t, "Not Found\n", unknown.Body.String())
	refused := func(uid int64, path, msg string) {
		resp := get(uid, path)
		assert.Equal(t, unknown.Code, resp.Code, msg)
		assert.Equal(t, unknown.Body.String(), resp.Body.String(), msg)
		assert.Equal(t, headers(unknown), headers(resp), msg)
	}
	ok := func(uid int64, path, msg string) {
		resp := get(uid, path)
		assert.Equal(t, http.StatusOK, resp.Code, msg)
		assert.Equal(t, "s50", resp.Body.String(), msg)
	}

	ok(reader, "/user2/repo1/releases/download/s50-a/a.txt", "an existing asset")
	refused(reader, "/user2/repo1/releases/download/s50-none/a.txt", "a missing tag")
	refused(reader, "/user2/repo1/releases/download/s50-a/none.txt", "a missing file")
	refused(reader, "/user2/repo1/releases/attachments/"+foreign.UUID, "a UUID of another repository")
	refused(reader, "/user2/repo1/releases/download/s50-draft/a.txt", "a draft release, reader")
	ok(writer, "/user2/repo1/releases/download/s50-draft/a.txt", "a draft release, writer")

	const orgAsset = "/org3/repo3/releases/download/s50-org/a.txt"
	ok(writer, orgAsset, "the organisation before the enforcement")
	_, err := db.GetEngine(t.Context()).Exec("INSERT INTO login_source (type, name, is_active, is_sync_enabled, cfg, created_unix, updated_unix) VALUES (?, ?, ?, ?, ?, 0, 0)",
		auth.SAML, "s50-sso", true, false, `{"OrgID":0}`)
	require.NoError(t, err)
	require.NoError(t, slithub_ssoenforce_model.InsertEnforcement(t.Context(), 3, 1))
	slithub_ssoenforce_model.ResetCache()
	t.Cleanup(func() {
		_ = slithub_ssoenforce_model.DeleteEnforcement(context.Background(), 3)
		slithub_ssoenforce_model.ResetCache()
	})
	refused(writer, orgAsset, "an organisation that refuses for SSO")

	// A direct issue attachment uses the linked repository's lifecycle even without a repository route (A-297).
	issueAttachment := &repo_model.Attachment{
		UUID: "50505050-0000-0000-0000-000000000004", RepoID: 1, IssueID: 1,
		Name: "a.txt", UploaderID: writer, Size: 3,
	}
	require.NoError(t, db.Insert(t.Context(), issueAttachment))
	_, err = storage.Attachments.Save(issueAttachment.RelativePath(), strings.NewReader("s50"), 3)
	require.NoError(t, err)
	issueAsset := "/attachments/" + issueAttachment.UUID
	ok(writer, issueAsset, "a direct issue attachment before repository deletion")
	require.NoError(t, slithub_repodeletion_model.Insert(t.Context(), &slithub_repodeletion_model.RepoDeletion{
		RepoID: 1, DeletedBy: writer, DeletedUnix: 1, DueUnix: 2,
	}))
	refused(writer, issueAsset, "a direct issue attachment of a repository pending deletion")
	stored, err := repo_model.GetAttachmentByUUID(t.Context(), issueAttachment.UUID)
	require.NoError(t, err)
	assert.EqualValues(t, 1, stored.DownloadCount, "only the available attachment was served")

	require.NoError(t, slithub_repodeletion_model.Delete(t.Context(), issueAttachment.RepoID))
	ok(writer, issueAsset, "a direct issue attachment after repository restore")
}

// TestIsolationSettingsPageRegistryAddress renders the real section (contract S50b 4.5).
func TestIsolationSettingsPageRegistryAddress(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, system.Init())
	key := setting.CfgProvider.Section("server").Key("SLITHUB_CONTENT_HOST")
	key.SetValue("content.example.test")
	t.Cleanup(func() { key.SetValue("") })
	t.Cleanup(test.MockVariableValue(&setting.AppDomain, "example.test"))
	t.Cleanup(test.MockVariableValue(&setting.AppURL, "https://example.test/"))
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeySecuritySubdomainIsolation, Value: true}})
	t.Cleanup(func() { registry.Replace(nil) })
	render := func() string {
		ctx, resp := contexttest.MockContext(t, "GET /-/admin/config/settings", contexttest.MockContextOption{Render: templates.PageRenderer()})
		slithub.IsolationSettingsData(ctx)
		ctx.HTML(http.StatusOK, "slithub/admin/isolation_settings")
		require.Equal(t, http.StatusOK, resp.Code)
		return resp.Body.String()
	}

	body := render()
	assert.Contains(t, body, "slithub.isolation.recommended")
	assert.Contains(t, body, "https://registry.example.test/")
	assert.NotContains(t, body, "slithub.isolation.cargo_done")

	require.NoError(t, system.AppState.Set(t.Context(), &slithub_cargoindex.State{
		At: timeutil.TimeStampNow(), Updated: 1, FailedCount: 1, Failed: []string{"user2/_cargo-index"},
	}))
	body = render()
	assert.Contains(t, body, "slithub.isolation.cargo_done:1")
	assert.Contains(t, body, "relative-time")
	assert.Contains(t, body, "slithub.isolation.cargo_failed:1")
	assert.Contains(t, body, "<li>user2/_cargo-index</li>")
	assert.Contains(t, body, "/-/admin/monitor/cron")

	key.SetValue("registry.example.test") // changed after the save (D4)
	body = render()
	assert.Contains(t, body, "slithub.isolation.registry_none")
	assert.NotContains(t, body, "slithub.isolation.registry:")
}
