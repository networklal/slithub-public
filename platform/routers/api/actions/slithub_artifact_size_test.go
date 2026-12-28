// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package actions // slithub: BR-PLANS-06-015

import (
	"bytes"
	"crypto/md5"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	actions_model "gitea.dev/models/actions"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/storage"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/web"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	x820TaskID = 47 // fixture: running, job 192 of run 791
	x820MiB    = 1024 * 1024
)

func maxArtifactOneMiB(t *testing.T) {
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsMaxArtifactMB, Value: int64(1)}})
}

// storedUnder lists the object paths under dir of the artifact storage.
func storedUnder(t *testing.T, dir string) []string {
	t.Helper()
	var paths []string
	require.NoError(t, storage.ActionsArtifacts.IterateObjects(dir, func(p string, _ storage.Object) error {
		paths = append(paths, p)
		return nil
	}))
	return paths
}

// v3Router serves the v3 upload and confirm routes for fixture task 47, without the token check of ArtifactContexter.
func v3Router(t *testing.T) (*web.Router, *actions_model.ActionTask) {
	t.Helper()
	task := unittest.AssertExistsAndLoadBean(t, &actions_model.ActionTask{ID: x820TaskID})
	require.NoError(t, task.LoadJob(t.Context()))
	m := web.NewRouter()
	m.AfterRouting(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(resp http.ResponseWriter, req *http.Request) {
			ctx := newArtifactContext(resp, req)
			ctx.ActionTask = task
			next.ServeHTTP(ctx.Resp, ctx.Req)
		})
	})
	r := artifactRoutes{prefix: "/", fs: storage.ActionsArtifacts}
	m.Group(artifactRouteBase, func() {
		m.Patch("", r.confirmUploadArtifact)
		m.Put("/{artifact_hash}/upload", r.uploadArtifact)
	})
	return m, task
}

func TestV3ArtifactContentRangeOverLimitRefused(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	maxArtifactOneMiB(t)
	m, task := v3Router(t)
	runID := task.Job.RunID
	base := strings.ReplaceAll(artifactRouteBase, "{run_id}", strconv.FormatInt(runID, 10))
	upload := func(name string, body []byte, hdr map[string]string, contentLength int64) *httptest.ResponseRecorder {
		u := fmt.Sprintf("%s/%x/upload?itemPath=%s", base, md5.Sum([]byte(name)), url.QueryEscape(name+"/file.txt"))
		req := httptest.NewRequest(http.MethodPut, u, bytes.NewReader(body))
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		req.ContentLength = contentLength
		resp := httptest.NewRecorder()
		m.ServeHTTP(resp, req.WithContext(reqctx.NewRequestContextForTest(t)))
		return resp
	}

	// a small x-tfs-filelength with a large Content-Range total: refused before a byte is stored
	resp := upload("x820-range", make([]byte, 1024), map[string]string{artifactXTfsFileLengthHeader: "1", "Content-Range": "bytes 0-1023/2097152"}, 1024)
	assert.Equal(t, http.StatusUnprocessableEntity, resp.Code)
	assert.Contains(t, resp.Body.String(), "rule actions.max_artifact_mb")
	assert.Empty(t, storedUnder(t, makeTmpPathNameV3(runID)))

	// no x-tfs-filelength and no declared length
	resp = upload("x820-nolen", make([]byte, 1024), map[string]string{"Content-Range": "bytes 0-1023/1024"}, -1)
	assert.Equal(t, http.StatusUnprocessableEntity, resp.Code)
	assert.Contains(t, resp.Body.String(), "artifact upload needs a declared length (rule actions.max_artifact_mb)")
	assert.Empty(t, storedUnder(t, makeTmpPathNameV3(runID)))

	// a confirm whose chunks merge to 2 MiB: refused, every chunk deleted, nothing confirmed
	art, err := actions_model.CreateArtifact(t.Context(), task, "x820-merge", "file.txt", optional.None[timeutil.TimeStamp]())
	require.NoError(t, err)
	art.FileSize, art.FileCompressedSize = 2*x820MiB, 2*x820MiB
	require.NoError(t, actions_model.UpdateArtifact(t.Context(), art, "file_size", "file_compressed_size"))
	half := int64(x820MiB - 1)
	end := int64(2*x820MiB - 1)
	for _, c := range [][2]int64{{0, half}, {half + 1, end}} {
		e := c[1]
		p := makeTmpPathNameV3(runID) + "/" + makeChunkFilenameV3(runID, art.ID, c[0], &e)
		_, err := storage.ActionsArtifacts.Save(p, bytes.NewReader(make([]byte, c[1]-c[0]+1)), c[1]-c[0]+1)
		require.NoError(t, err)
	}
	require.Len(t, storedUnder(t, makeTmpPathNameV3(runID)), 2)
	req := httptest.NewRequest(http.MethodPatch, base+"?artifactName=x820-merge", nil)
	resp = httptest.NewRecorder()
	m.ServeHTTP(resp, req.WithContext(reqctx.NewRequestContextForTest(t)))
	assert.Equal(t, http.StatusUnprocessableEntity, resp.Code)
	assert.Contains(t, resp.Body.String(), "rule actions.max_artifact_mb")
	assert.Empty(t, storedUnder(t, makeTmpPathNameV3(runID)))
	unittest.AssertNotExistsBean(t, &actions_model.ActionArtifact{ID: art.ID, Status: actions_model.ArtifactStatusUploadConfirmed})
}

func TestV4ChunkedBlockRefusedBeforeStorage(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	maxArtifactOneMiB(t)
	task := unittest.AssertExistsAndLoadBean(t, &actions_model.ActionTask{ID: x820TaskID})
	require.NoError(t, task.LoadJob(t.Context()))
	runID := task.Job.RunID
	art, err := actions_model.CreateArtifact(t.Context(), task, "x820-v4", "x820-v4.zip", optional.None[timeutil.TimeStamp]())
	require.NoError(t, err)
	art.ContentEncodingOrType = actions_model.ContentTypeZip // a v4 artifact, as createArtifact stores it
	require.NoError(t, actions_model.UpdateArtifact(t.Context(), art, "content_encoding"))

	r := &artifactV4Routes{prefix: "/", fs: storage.ActionsArtifacts}
	m := web.NewRouter()
	m.Group("", func() {
		m.Put("/UploadArtifact", r.uploadArtifact)
	}, ArtifactV4Contexter())
	send := func(query string) *httptest.ResponseRecorder {
		expires := time.Now().Add(time.Hour).Format("2006-01-02 15:04:05.999999999 -0700 MST")
		sig := base64.RawURLEncoding.EncodeToString(r.buildSignature("UploadArtifact", expires, art.ArtifactName, task.ID, art.ID))
		u := "/UploadArtifact?" + query + "&sig=" + sig + "&expires=" + url.QueryEscape(expires) +
			"&artifactName=" + url.QueryEscape(art.ArtifactName) + "&taskID=" + strconv.FormatInt(task.ID, 10) + "&artifactID=" + strconv.FormatInt(art.ID, 10)
		req := httptest.NewRequest(http.MethodPut, u, bytes.NewReader(make([]byte, 1024)))
		req.ContentLength = -1
		resp := httptest.NewRecorder()
		m.ServeHTTP(resp, req.WithContext(reqctx.NewRequestContextForTest(t)))
		return resp
	}
	for _, q := range []string{"comp=block&blockid=YmxvY2sx", "comp=appendBlock"} {
		resp := send(q)
		assert.Equal(t, http.StatusUnprocessableEntity, resp.Code, q)
		assert.Contains(t, resp.Body.String(), "artifact upload needs a declared length (rule actions.max_artifact_mb)", q)
	}
	assert.Empty(t, storedUnder(t, makeTmpPathNameV4(runID)))
	assert.Empty(t, storedUnder(t, makeTmpPathNameV3(runID)), "appendBlock writes v3-style chunks")
}

// TestV4BlockSumOverLimitRefused: BR-PLANS-06-015 #6 v4 blocks whose sum passes actions.max_artifact_mb are refused
// (the finalize drop is CheckArtifactOrDrop, tested in services/slithub/runner).
func TestV4BlockSumOverLimitRefused(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	maxArtifactOneMiB(t)
	task := unittest.AssertExistsAndLoadBean(t, &actions_model.ActionTask{ID: x820TaskID})
	require.NoError(t, task.LoadJob(t.Context()))
	runID := task.Job.RunID
	art, err := actions_model.CreateArtifact(t.Context(), task, "x10-v4", "x10-v4.zip", optional.None[timeutil.TimeStamp]())
	require.NoError(t, err)
	art.ContentEncodingOrType = actions_model.ContentTypeZip
	require.NoError(t, actions_model.UpdateArtifact(t.Context(), art, "content_encoding"))
	t.Cleanup(func() { _ = storage.ActionsArtifacts.Delete(makeTmpPathNameV4(runID)) })

	r := &artifactV4Routes{prefix: "/", fs: storage.ActionsArtifacts}
	m := web.NewRouter()
	m.Group("", func() {
		m.Put("/UploadArtifact", r.uploadArtifact)
	}, ArtifactV4Contexter())
	send := func(blockID string, size int) *httptest.ResponseRecorder {
		expires := time.Now().Add(time.Hour).Format("2006-01-02 15:04:05.999999999 -0700 MST")
		sig := base64.RawURLEncoding.EncodeToString(r.buildSignature("UploadArtifact", expires, art.ArtifactName, task.ID, art.ID))
		u := "/UploadArtifact?comp=block&blockid=" + base64.URLEncoding.EncodeToString([]byte(blockID)) + "&sig=" + sig + "&expires=" + url.QueryEscape(expires) +
			"&artifactName=" + url.QueryEscape(art.ArtifactName) + "&taskID=" + strconv.FormatInt(task.ID, 10) + "&artifactID=" + strconv.FormatInt(art.ID, 10)
		req := httptest.NewRequest(http.MethodPut, u, bytes.NewReader(make([]byte, size)))
		req.ContentLength = int64(size)
		resp := httptest.NewRecorder()
		m.ServeHTTP(resp, req.WithContext(reqctx.NewRequestContextForTest(t)))
		return resp
	}
	assert.Less(t, send("x10-b1", 600*1024).Code, http.StatusBadRequest)
	resp := send("x10-b2", 600*1024)
	assert.Equal(t, http.StatusUnprocessableEntity, resp.Code)
	assert.Contains(t, resp.Body.String(), "rule actions.max_artifact_mb")
	assert.Len(t, storedUnder(t, makeTmpPathNameV4(runID)), 1)
}

// TestV3ChunkSumOverLimitRefused: two different 600 KiB chunks of one artifact declaring 1 MiB: the second is refused.
func TestV3ChunkSumOverLimitRefused(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	maxArtifactOneMiB(t)
	m, task := v3Router(t)
	runID := task.Job.RunID
	t.Cleanup(func() { _ = storage.ActionsArtifacts.Delete(makeTmpPathNameV3(runID)) })
	base := strings.ReplaceAll(artifactRouteBase, "{run_id}", strconv.FormatInt(runID, 10))
	upload := func(start, end int64) *httptest.ResponseRecorder {
		name := "x10-v3"
		u := fmt.Sprintf("%s/%x/upload?itemPath=%s", base, md5.Sum([]byte(name)), url.QueryEscape(name+"/file.txt"))
		body := make([]byte, end-start+1)
		req := httptest.NewRequest(http.MethodPut, u, bytes.NewReader(body))
		req.Header.Set(artifactXTfsFileLengthHeader, strconv.Itoa(x820MiB))
		req.Header.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, x820MiB))
		sum := md5.Sum(body)
		req.Header.Set(artifactXActionsResultsMD5Header, base64.StdEncoding.EncodeToString(sum[:]))
		req.ContentLength = int64(len(body))
		resp := httptest.NewRecorder()
		m.ServeHTTP(resp, req.WithContext(reqctx.NewRequestContextForTest(t)))
		return resp
	}
	assert.Less(t, upload(0, 600*1024-1).Code, http.StatusBadRequest)
	resp := upload(400*1024, 1000*1024-1)
	assert.Equal(t, http.StatusUnprocessableEntity, resp.Code)
	assert.Contains(t, resp.Body.String(), "rule actions.max_artifact_mb")
}

// v4Sender serves UploadArtifact for a fresh v4 artifact of fixture task 47 and returns a sender of signed requests.
func v4Sender(t *testing.T, name string) (func(query string, body []byte) *httptest.ResponseRecorder, int64) {
	t.Helper()
	task := unittest.AssertExistsAndLoadBean(t, &actions_model.ActionTask{ID: x820TaskID})
	require.NoError(t, task.LoadJob(t.Context()))
	runID := task.Job.RunID
	art, err := actions_model.CreateArtifact(t.Context(), task, name, name+".zip", optional.None[timeutil.TimeStamp]())
	require.NoError(t, err)
	art.ContentEncodingOrType = actions_model.ContentTypeZip
	require.NoError(t, actions_model.UpdateArtifact(t.Context(), art, "content_encoding"))
	t.Cleanup(func() { _ = storage.ActionsArtifacts.Delete(makeTmpPathNameV4(runID)) })
	r := &artifactV4Routes{prefix: "/", fs: storage.ActionsArtifacts}
	m := web.NewRouter()
	m.Group("", func() {
		m.Put("/UploadArtifact", r.uploadArtifact)
	}, ArtifactV4Contexter())
	return func(query string, body []byte) *httptest.ResponseRecorder {
		expires := time.Now().Add(time.Hour).Format("2006-01-02 15:04:05.999999999 -0700 MST")
		sig := base64.RawURLEncoding.EncodeToString(r.buildSignature("UploadArtifact", expires, art.ArtifactName, task.ID, art.ID))
		u := "/UploadArtifact?" + query + "&sig=" + sig + "&expires=" + url.QueryEscape(expires) +
			"&artifactName=" + url.QueryEscape(art.ArtifactName) + "&taskID=" + strconv.FormatInt(task.ID, 10) + "&artifactID=" + strconv.FormatInt(art.ID, 10)
		req := httptest.NewRequest(http.MethodPut, u, bytes.NewReader(body))
		req.ContentLength = int64(len(body))
		resp := httptest.NewRecorder()
		m.ServeHTTP(resp, req.WithContext(reqctx.NewRequestContextForTest(t)))
		return resp
	}, runID
}

// storedSize sums the sizes of the objects under dir of the artifact storage that are not in skip (objects left by
// earlier tests of the same fixture run).
func storedSize(t *testing.T, dir string, skip []string) int64 {
	t.Helper()
	var n int64
	require.NoError(t, storage.ActionsArtifacts.IterateObjects(dir, func(p string, obj storage.Object) error {
		if slices.Contains(skip, p) {
			return nil
		}
		fi, err := obj.Stat()
		if err != nil {
			return err
		}
		n += fi.Size()
		return nil
	}))
	return n
}

// TestV4ParallelBlocksCannotPassLimit: BR-PLANS-06-015 #7 parallel v4 block uploads of one artifact cannot pass
// actions.max_artifact_mb.
func TestV4ParallelBlocksCannotPassLimit(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	maxArtifactOneMiB(t)
	send, runID := v4Sender(t, "x11c-v4-par")
	before := storedUnder(t, makeTmpPathNameV4(runID))
	codes := make([]int, 8)
	var wg sync.WaitGroup
	for i := range codes {
		wg.Go(func() {
			blockID := base64.URLEncoding.EncodeToString(fmt.Appendf(nil, "x11c-b%d", i))
			codes[i] = send("comp=block&blockid="+blockID, make([]byte, 300*1024)).Code
		})
	}
	wg.Wait()
	created := 0
	for _, c := range codes {
		if c == http.StatusCreated {
			created++
		} else {
			assert.Equal(t, http.StatusUnprocessableEntity, c)
		}
	}
	assert.LessOrEqual(t, created, 3, "at most three 300 KiB blocks fit 1 MiB")
	assert.LessOrEqual(t, storedSize(t, makeTmpPathNameV4(runID), before), int64(x820MiB))
}

// TestV3ParallelChunksCannotPassLimit: BR-PLANS-06-015 #8 parallel v3 chunk uploads of one artifact cannot pass
// actions.max_artifact_mb.
func TestV3ParallelChunksCannotPassLimit(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	maxArtifactOneMiB(t)
	m, task := v3Router(t)
	runID := task.Job.RunID
	t.Cleanup(func() { _ = storage.ActionsArtifacts.Delete(makeTmpPathNameV3(runID)) })
	base := strings.ReplaceAll(artifactRouteBase, "{run_id}", strconv.FormatInt(runID, 10))
	upload := func(start int64) int {
		name := "x11c-v3-par"
		end := start + 300*1024 - 1
		u := fmt.Sprintf("%s/%x/upload?itemPath=%s", base, md5.Sum([]byte(name)), url.QueryEscape(name+"/file.txt"))
		body := make([]byte, end-start+1)
		req := httptest.NewRequest(http.MethodPut, u, bytes.NewReader(body))
		req.Header.Set(artifactXTfsFileLengthHeader, strconv.Itoa(x820MiB))
		req.Header.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, x820MiB))
		sum := md5.Sum(body)
		req.Header.Set(artifactXActionsResultsMD5Header, base64.StdEncoding.EncodeToString(sum[:]))
		req.ContentLength = int64(len(body))
		resp := httptest.NewRecorder()
		m.ServeHTTP(resp, req.WithContext(reqctx.NewRequestContextForTest(t)))
		return resp.Code
	}
	before := storedUnder(t, makeTmpPathNameV3(runID))
	// the first chunk creates the artifact; seven more of distinct ranges follow at once
	ok := 0
	if upload(0) < http.StatusBadRequest {
		ok++
	}
	codes := make([]int, 7)
	var wg sync.WaitGroup
	for i := range codes {
		wg.Go(func() { codes[i] = upload(int64(i+1) * 90 * 1024) })
	}
	wg.Wait()
	for _, c := range codes {
		if c < http.StatusBadRequest {
			ok++
		}
	}
	assert.LessOrEqual(t, ok, 3, "at most three 300 KiB chunks fit 1 MiB")
	assert.LessOrEqual(t, storedSize(t, makeTmpPathNameV3(runID), before), int64(x820MiB))
}

// TestV4BlocklistCapped: BR-PLANS-06-015 #9 a blocklist body over 4 MiB is refused and not stored.
func TestV4BlocklistCapped(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	send, runID := v4Sender(t, "x11c-v4-bl")
	resp := send("comp=blocklist", make([]byte, 4<<20+1))
	assert.Equal(t, http.StatusUnprocessableEntity, resp.Code)
	assert.Contains(t, resp.Body.String(), "rule blocklist")
	blocklists := func() (n int) {
		for _, p := range storedUnder(t, makeTmpPathNameV4(runID)) {
			if strings.HasSuffix(p, "-blocklist") {
				n++
			}
		}
		return n
	}
	assert.Zero(t, blocklists(), "the refused blocklist is not stored")
	assert.Equal(t, http.StatusCreated, send("comp=blocklist", []byte("<BlockList></BlockList>")).Code, "a small blocklist is stored")
	assert.Equal(t, 1, blocklists())
}
