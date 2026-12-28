// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package backup

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	backup_model "gitea.dev/models/slithub/backup"
	slithub_setting_model "gitea.dev/models/slithub/setting"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/egress"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/storage"
	"gitea.dev/modules/test"
	slithub_setting "gitea.dev/services/slithub/setting"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	plantedAccess = "plantedaccesskey0"
	plantedSecret = "plantedsecretkey0"
)

func targetIni(endpoint string) string {
	return "[slithub_backup]\nSTORAGE_TYPE = minio\nMINIO_ENDPOINT = " + endpoint + "\nMINIO_BUCKET = b\nMINIO_ACCESS_KEY_ID = " + plantedAccess +
		"\nMINIO_SECRET_ACCESS_KEY = " + plantedSecret + "\nSLITHUB_SSE = s3\n"
}

func useConfig(t *testing.T, ini string) {
	cfg, err := setting.NewConfigProviderFromData(ini)
	require.NoError(t, err)
	t.Cleanup(test.MockVariableValue(&setting.CfgProvider, cfg))
}

func useRemote(t *testing.T, fn func(context.Context, *setting.Storage) (storage.ObjectStorage, error)) {
	t.Cleanup(test.MockVariableValue(&newRemote, fn))
}

// localRemote sets a target whose client is a local storage.
func localRemote(t *testing.T) storage.ObjectStorage {
	useConfig(t, targetIni("s3.example:9000"))
	obj, err := storage.NewLocalStorage(t.Context(), &setting.Storage{Type: setting.LocalStorageType, Path: t.TempDir()})
	require.NoError(t, err)
	useRemote(t, func(context.Context, *setting.Storage) (storage.ObjectStorage, error) { return obj, nil })
	return obj
}

func switchOn(t *testing.T) {
	require.NoError(t, slithub_setting.SetManyAs(t.Context(), reload(t, 1), slithub_setting.ScopeInstance(), map[string]any{egress.DestBackup.Key(): true}, nil))
	require.NoError(t, slithub_setting_model.Load(t.Context()))
	t.Cleanup(func() { registry.Replace(nil) })
}

// lastRun starts one run in volume and returns its stored row.
func lastRun(t *testing.T, volume string) *backup_model.Run {
	ctx := t.Context()
	setVolume(t, volume)
	r, err := begin(ctx, reload(t, 1), backup_model.TriggerConsole, time.Now())
	require.NoError(t, err)
	execute(ctx, r, reload(t, 1))
	list, err := backup_model.List(ctx, 1, 1)
	require.NoError(t, err)
	assert.Nil(t, list[0].RunningSlot)
	return list[0]
}

func names(t *testing.T, obj storage.ObjectStorage) []string {
	var all []string
	require.NoError(t, obj.IterateObjects("", func(p string, _ storage.Object) error {
		all = append(all, p)
		return nil
	}))
	return all
}

func TestCheckCase(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	admin := reload(t, 1)
	upper := func(dir string) string { return filepath.Join(dir, ".SLITHUB-PROBE") }
	lower := func(dir string) string { return filepath.Join(dir, ".slithub-probe") }
	isCase := func(err error) bool { e, ok := AsError(err); return ok && e.Rule == "case" }

	plain := t.TempDir()
	require.NoError(t, os.WriteFile(lower(plain), []byte("left over"), 0o600))
	setVolume(t, plain)
	assert.NoFileExists(t, lower(plain))
	require.NoError(t, os.WriteFile(upper(plain), []byte("another file"), 0o600))
	require.NoError(t, checkCase(plain))
	setVolume(t, "/proc/nonexistent/backup")

	// a link stands for a file system that ignores case
	folding := t.TempDir()
	require.NoError(t, os.Symlink(".slithub-probe", upper(folding)))
	before, events0 := Get().VolumePath, len(events(t, ActionConfigSet))
	err := SetConfig(ctx, admin, Input{VolumePath: ptr(folding)})
	require.True(t, isCase(err), "%v", err)
	assert.Equal(t, http.StatusUnprocessableEntity, status(t, err))
	assert.Equal(t, before, Get().VolumePath)
	assert.Len(t, events(t, ActionConfigSet), events0)
	assert.NoFileExists(t, lower(folding))

	probeMu.Lock()
	done := make(chan error, 1)
	go func() { done <- checkCase(folding) }()
	select {
	case <-done:
		t.Error("the probe did not wait for the lock")
	case <-time.After(200 * time.Millisecond):
	}
	assert.NoFileExists(t, lower(folding))
	probeMu.Unlock()
	assert.True(t, isCase(<-done))

	later := t.TempDir()
	setVolume(t, later)
	require.NoError(t, os.Symlink(".slithub-probe", upper(later)))
	row := lastRun(t, later)
	assert.Equal(t, backup_model.StatusFailed, row.Status)
	assert.Contains(t, row.Error, "does not tell upper case from lower case")

	unreadable := t.TempDir()
	require.NoError(t, os.Mkdir(upper(unreadable), 0o700))
	err = checkCase(unreadable)
	require.Error(t, err)
	assert.False(t, isCase(err))
	row = lastRun(t, unreadable) // lastRun saves the volume first: the save accepts it
	assert.Equal(t, backup_model.StatusFailed, row.Status)
}

func TestRemoteConfig(t *testing.T) {
	full := targetIni("s3.example:9000")
	without := func(key string) string {
		var out []string
		for _, l := range strings.Split(full, "\n") {
			if !strings.HasPrefix(l, key+" ") {
				out = append(out, l)
			}
		}
		return strings.Join(out, "\n")
	}
	storageIni := "[storage]\nSTORAGE_TYPE = minio\nMINIO_ENDPOINT = live:9000\nMINIO_BUCKET = live\nMINIO_ACCESS_KEY_ID = livekey0\nMINIO_SECRET_ACCESS_KEY = livekey1\n"
	for name, c := range map[string]struct{ ini, refused string }{
		"no section":        {"", ""},
		"empty section":     {storageIni + "[slithub_backup]\n", ""},
		"nothing inherited": {storageIni + "[slithub_backup]\nSTORAGE_TYPE = minio\n", "MINIO_ENDPOINT"},
		"endpoint":          {without("MINIO_ENDPOINT"), "MINIO_ENDPOINT"},
		"bucket":            {without("MINIO_BUCKET"), "MINIO_BUCKET"},
		"access key":        {without("MINIO_ACCESS_KEY_ID"), "MINIO_ACCESS_KEY_ID"},
		"secret key":        {without("MINIO_SECRET_ACCESS_KEY"), "MINIO_SECRET_ACCESS_KEY"},
		"no sse":            {without("SLITHUB_SSE"), "SLITHUB_SSE"},
		"unknown sse":       {without("SLITHUB_SSE") + "SLITHUB_SSE = kms\n", "SLITHUB_SSE"},
		"local":             {"[slithub_backup]\nSTORAGE_TYPE = local\n", "only minio"},
		"azure":             {"[slithub_backup]\nSTORAGE_TYPE = azureblob\n", "only minio"},
	} {
		useConfig(t, c.ini)
		st, err := remoteConfig()
		assert.Nil(t, st, name)
		if c.refused == "" {
			require.NoError(t, err, name)
			continue
		}
		e, ok := AsError(err)
		require.True(t, ok, "%s: %v", name, err)
		assert.Equal(t, "remote", e.Rule, name)
		assert.Contains(t, e.Message, c.refused, name)
		assert.NotContains(t, e.Message, plantedSecret, name)
		assert.NotContains(t, e.Message, plantedAccess, name)
	}

	useConfig(t, full+"MINIO_USE_SSL = false\nMINIO_INSECURE_SKIP_VERIFY = true\n")
	st, err := remoteConfig()
	require.NoError(t, err)
	assert.True(t, st.MinioConfig.UseSSL)
	assert.False(t, st.MinioConfig.InsecureSkipVerify)
	assert.True(t, st.MinioConfig.SlithubSSE)
	assert.Equal(t, "backup/", st.MinioConfig.BasePath)
	useConfig(t, without("SLITHUB_SSE")+"SLITHUB_SSE = none\nMINIO_BASE_PATH = a/b\n")
	info, err := Remote()
	require.NoError(t, err)
	assert.Equal(t, &RemoteInfo{"s3.example:9000", "b", "a/b", "none"}, info)
}

func TestRunSendsArchive(t *testing.T) {
	vol := prepare(t)
	obj := localRemote(t)
	switchOn(t)
	snap := run(t, vol, time.Now())
	name := filepath.Base(snap) + ".zip"
	assert.Equal(t, []string{name}, names(t, obj))
	f := filepath.Join(t.TempDir(), "a.zip")
	require.NoError(t, os.WriteFile(f, []byte(readObject(t, obj, name)), 0o600))
	dir := t.TempDir()
	m, err := extract(f, dir)
	require.NoError(t, err)
	require.NoError(t, check(m, dir))
	_, local := readManifest(t, snap)
	_, sent := readManifest(t, dir)
	assert.Equal(t, string(local), string(sent))
}

func TestRunFailsWhenNotSent(t *testing.T) {
	vol := prepare(t)
	obj := localRemote(t)
	saveObject(t, obj, "20200101-000000.zip", "old")
	useRemote(t, func(context.Context, *setting.Storage) (storage.ObjectStorage, error) { return nil, errors.New("target gone") })
	switchOn(t)
	row := lastRun(t, vol)
	assert.Equal(t, backup_model.StatusFailed, row.Status)
	assert.Equal(t, "the snapshot is complete on the backup volume but was not sent to the remote target: target gone", row.Error)
	assert.Positive(t, row.Size)
	assert.DirExists(t, filepath.Join(vol, row.Snapshot))
	assert.Equal(t, []string{"20200101-000000.zip"}, names(t, obj))
}

func TestRunRefusedWhileSwitchOff(t *testing.T) {
	vol := prepare(t)
	useConfig(t, targetIni("s3.example:9000"))
	called := false
	useRemote(t, func(context.Context, *setting.Storage) (storage.ObjectStorage, error) {
		called = true
		return nil, errors.New("opened")
	})
	row := lastRun(t, vol)
	assert.Equal(t, backup_model.StatusFailed, row.Status)
	assert.Contains(t, row.Error, "egress.backup_enabled")
	assert.False(t, called)
}

// switchOffStorage reads one byte of an upload, removes the switch and passes the rest on.
type switchOffStorage struct {
	storage.ObjectStorage
	readErr *error
}

type errReader struct {
	r   io.Reader
	err *error
}

func (e errReader) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if err != nil && err != io.EOF {
		*e.err = err
	}
	return n, err
}

func (s switchOffStorage) Save(path string, r io.Reader, size int64) (int64, error) {
	first := make([]byte, 1)
	if _, err := io.ReadFull(r, first); err != nil {
		return 0, err
	}
	registry.Replace(nil)
	return s.ObjectStorage.Save(path, io.MultiReader(bytes.NewReader(first), errReader{r, s.readErr}), size)
}

func TestRunStopsWhenSwitchedOff(t *testing.T) {
	vol := prepare(t)
	obj := localRemote(t)
	big := make([]byte, 64<<10) // incompressible, so that the archive is more than one write
	_, _ = rand.Read(big)
	require.NoError(t, os.WriteFile(filepath.Join(setting.AppDataPath, "ssh", "big"), big, 0o600))
	var readErr error
	useRemote(t, func(context.Context, *setting.Storage) (storage.ObjectStorage, error) { return switchOffStorage{obj, &readErr}, nil })
	switchOn(t)
	row := lastRun(t, vol)
	assert.Error(t, readErr)
	assert.Equal(t, backup_model.StatusFailed, row.Status)
	assert.Contains(t, row.Error, "egress.backup_enabled")
	assert.Empty(t, names(t, obj))
	assert.DirExists(t, filepath.Join(vol, row.Snapshot))

	// the only write of a small archive happens in Close
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "f"), []byte("ten bytes!"), 0o600))
	useRemote(t, func(context.Context, *setting.Storage) (storage.ObjectStorage, error) {
		registry.Replace(nil)
		return obj, nil
	})
	switchOn(t)
	err := sendRemote(t.Context(), reload(t, 1), "20260101-000000", dir)
	assert.ErrorContains(t, err, "egress.backup_enabled")
	assert.Empty(t, names(t, obj))
	useRemote(t, func(context.Context, *setting.Storage) (storage.ObjectStorage, error) { return obj, nil })
	switchOn(t)
	require.NoError(t, sendRemote(t.Context(), reload(t, 1), "20260101-000000", dir))
	assert.Equal(t, []string{"20260101-000000.zip"}, names(t, obj))
}

// cutStorage stores the first 10 bytes of an upload and reports success, as the S3 client does past its last part.
type cutStorage struct {
	storage.ObjectStorage
	stored func()
}

func (s cutStorage) Save(path string, r io.Reader, _ int64) (int64, error) {
	n, err := s.ObjectStorage.Save(path, io.LimitReader(r, 10), -1)
	s.stored()
	return n, err
}

func TestRunFailsWhenStoredCut(t *testing.T) {
	vol := prepare(t)
	obj := localRemote(t)
	saveObject(t, obj, "20200101-000000.zip", "old") // older than keep_time: it stays, because no retention runs
	stored := func() {}
	useRemote(t, func(context.Context, *setting.Storage) (storage.ObjectStorage, error) {
		return cutStorage{obj, stored}, nil
	})
	switchOn(t)
	row := lastRun(t, vol)
	assert.Equal(t, backup_model.StatusFailed, row.Status)
	assert.Contains(t, row.Error, "only a part of the archive")
	assert.Equal(t, []string{"20200101-000000.zip"}, names(t, obj))
	assert.DirExists(t, filepath.Join(vol, row.Snapshot))

	// switched off before the removal: no request is sent, and the run says what is left
	stored = func() { registry.Replace(nil) }
	time.Sleep(time.Second) // the next run needs another snapshot name
	row = lastRun(t, vol)
	assert.Equal(t, backup_model.StatusFailed, row.Status)
	assert.Contains(t, row.Error, "still at the target")
	assert.Contains(t, row.Error, "egress.backup_enabled")
	assert.ElementsMatch(t, []string{"20200101-000000.zip", row.Snapshot + ".zip"}, names(t, obj))
}

func TestRunBoundsTargetText(t *testing.T) {
	vol := prepare(t)
	useConfig(t, targetIni("s3.example:9000"))
	useRemote(t, func(context.Context, *setting.Storage) (storage.ObjectStorage, error) {
		return nil, errors.New("a\x00b\xff" + strings.Repeat("é", 2000))
	})
	switchOn(t)
	row := lastRun(t, vol)
	assert.Equal(t, backup_model.StatusFailed, row.Status)
	assert.Positive(t, row.Size) // the end of the run was stored whole
	assert.Equal(t, "the snapshot is complete on the backup volume but was not sent to the remote target: ab?"+strings.Repeat("é", maxRemoteError-3), row.Error)
}

type endlessStorage struct{ storage.ObjectStorage }

func (endlessStorage) IterateObjects(_ string, fn func(string, storage.Object) error) error {
	for {
		if err := fn("x", nil); err != nil {
			return err
		}
	}
}

func TestRemoteListingIsBounded(t *testing.T) {
	_, err := remoteArchives(endlessStorage{})
	assert.ErrorContains(t, err, "more than 100000 objects")
}

type deleteSwitchesOff struct{ storage.ObjectStorage }

func (s deleteSwitchesOff) Delete(p string) error {
	registry.Replace(nil)
	return s.ObjectStorage.Delete(p)
}

func TestPruneRemote(t *testing.T) {
	prepare(t)
	obj := localRemote(t)
	now := time.Now()
	old, older := snapshotName(now.Add(-30*24*time.Hour)), snapshotName(now.Add(-31*24*time.Hour))
	fresh, sent := snapshotName(now.Add(-time.Hour)), snapshotName(now.Add(-20*24*time.Hour))
	for _, n := range []string{old + ".zip", fresh + ".zip", sent + ".zip", "note.txt", "sub/20200101-000000.zip"} {
		saveObject(t, obj, n, "x")
	}
	admin := reload(t, 1)
	prune := func(o storage.ObjectStorage) error { return pruneRemote(t.Context(), admin, o, "s3.example", sent, now) }
	assert.ErrorContains(t, prune(obj), "egress.backup_enabled")
	assert.Len(t, names(t, obj), 5)
	switchOn(t)
	require.NoError(t, prune(obj))
	assert.ElementsMatch(t, []string{fresh + ".zip", sent + ".zip", "note.txt", "sub/20200101-000000.zip"}, names(t, obj))
	evs := events(t, ActionDelete)
	require.Len(t, evs, 1)
	assert.Contains(t, evs[0].Metadata, old)
	assert.Contains(t, evs[0].Metadata, "remote")

	saveObject(t, obj, old+".zip", "x")
	saveObject(t, obj, older+".zip", "x")
	assert.ErrorContains(t, prune(deleteSwitchesOff{obj}), "egress.backup_enabled")
	assert.Len(t, names(t, obj), 5) // one of the two old archives is gone
}

type brokenStorage struct{ storage.ObjectStorage }

type brokenObject struct{ storage.Object }

func (brokenObject) Read([]byte) (int, error) { return 0, errors.New("broken off") }

func (s brokenStorage) Open(p string) (storage.Object, error) {
	o, err := s.ObjectStorage.Open(p)
	return brokenObject{o}, err
}

func TestFetchRemote(t *testing.T) {
	obj := localRemote(t)
	ctx := t.Context()
	saveObject(t, obj, "20260101-000000.zip", "first")
	saveObject(t, obj, "20260102-000000.zip", "second")
	f := filepath.Join(t.TempDir(), "a.zip")
	out := &bytes.Buffer{}
	require.NoError(t, FetchRemote(ctx, "20260101-000000", f, out))
	data, err := os.ReadFile(f)
	require.NoError(t, err)
	assert.Equal(t, "first", string(data))
	assert.Contains(t, out.String(), "fetched 20260101-000000.zip to "+f)
	st, err := os.Stat(f)
	require.NoError(t, err)
	assert.EqualValues(t, 0o600, st.Mode().Perm())

	err = FetchRemote(ctx, "20000101-000000", f+".none", out)
	assert.ErrorContains(t, err, "it holds: 20260102-000000, 20260101-000000")
	assert.NoFileExists(t, f+".none")

	require.Error(t, FetchRemote(ctx, "20260102-000000", f, out))
	data, err = os.ReadFile(f)
	require.NoError(t, err)
	assert.Equal(t, "first", string(data))

	useRemote(t, func(context.Context, *setting.Storage) (storage.ObjectStorage, error) { return brokenStorage{obj}, nil })
	assert.ErrorContains(t, FetchRemote(ctx, "20260102-000000", f+".cut", out), "broken off")
	assert.NoFileExists(t, f+".cut")
}

// shortStorage opens objects that end at once, before the size of their Stat.
type shortStorage struct{ storage.ObjectStorage }

type shortObject struct{ storage.Object }

func (shortObject) Read([]byte) (int, error) { return 0, io.EOF }

func (s shortStorage) Open(p string) (storage.Object, error) {
	o, err := s.ObjectStorage.Open(p)
	return shortObject{o}, err
}

func TestFetchRemoteShortObject(t *testing.T) {
	obj := localRemote(t)
	saveObject(t, obj, "20260101-000000.zip", "first")
	useRemote(t, func(context.Context, *setting.Storage) (storage.ObjectStorage, error) { return shortStorage{obj}, nil })
	f := filepath.Join(t.TempDir(), "a.zip")
	assert.ErrorContains(t, FetchRemote(t.Context(), "20260101-000000", f, io.Discard), "fetched 0 of 5 bytes")
	assert.NoFileExists(t, f)
}

func TestRemoteTransport(t *testing.T) {
	vol := prepare(t)
	switchOn(t)
	var hits atomic.Int32
	handler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) })
	plain, selfSigned := httptest.NewServer(handler), httptest.NewTLSServer(handler)
	defer plain.Close()
	defer selfSigned.Close()
	var said strings.Builder
	for _, srv := range []*httptest.Server{plain, selfSigned} {
		useConfig(t, targetIni(srv.Listener.Addr().String()))
		row := lastRun(t, vol)
		assert.Equal(t, backup_model.StatusFailed, row.Status, srv.URL)
		assert.Contains(t, row.Error, "was not sent")
		info, err := Remote()
		require.NoError(t, err)
		out := &bytes.Buffer{}
		err = FetchRemote(t.Context(), "20260101-000000", filepath.Join(t.TempDir(), "a.zip"), out)
		require.Error(t, err)
		said.WriteString(row.Error + out.String() + err.Error() + info.Endpoint + info.Bucket + info.Prefix + info.Encryption)
		time.Sleep(time.Second) // the next run needs another snapshot name
	}
	var evs []*audit_model.Event
	require.NoError(t, db.GetEngine(t.Context()).Find(&evs))
	for _, e := range evs {
		said.WriteString(e.Metadata)
	}
	assert.Zero(t, hits.Load())
	assert.NotContains(t, said.String(), plantedAccess)
	assert.NotContains(t, said.String(), plantedSecret)
}
