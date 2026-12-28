// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	backup_model "gitea.dev/models/slithub/backup"
	"gitea.dev/models/slithub/migrations"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/json"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/storage"

	"gitea.com/go-chi/session"
)

// DataType is one manifest data_types row.
type DataType struct {
	Name  string `json:"name"`
	Path  string `json:"path"`
	State string `json:"state"`
}

// SecretSource names where one secret comes from, never its value (D6).
type SecretSource struct {
	Section string `json:"section"`
	Key     string `json:"key"`
	Source  string `json:"source"` // app.ini or file
	Path    string `json:"path"`   // inside the archive
	origin  string // the file read on this instance (command output only)
}

// FileEntry is one manifest files row.
type FileEntry struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Manifest is manifest.json (contract S38 4.5).
type Manifest struct {
	Format         int               `json:"format"`
	Created        string            `json:"created"`
	AppVersion     string            `json:"app_version"`
	SlithubSchema  int64             `json:"slithub_schema"`
	DatabaseType   string            `json:"database_type"`
	Trigger        string            `json:"trigger"`
	DataTypes      []DataType        `json:"data_types"`
	Storage        map[string]string `json:"storage"`
	SecretsSources []SecretSource    `json:"secrets_sources"`
	Files          []FileEntry       `json:"files"`
}

func (m *Manifest) size() (n int64) {
	for _, f := range m.Files {
		n += f.Size
	}
	return n
}

// store is one storage of 4.5.
type store struct {
	dir, dataType string
	obj           func() storage.ObjectStorage
	cfg           func() *setting.Storage
	enabled       func() bool
}

func always() bool { return true }

var stores = []store{
	{"lfs", "lfs", func() storage.ObjectStorage { return storage.LFS }, func() *setting.Storage { return setting.LFS.Storage }, func() bool { return setting.LFS.StartServer }},
	{"attachments", "attachments", func() storage.ObjectStorage { return storage.Attachments }, func() *setting.Storage { return setting.Attachment.Storage }, always},
	{"packages", "packages", func() storage.ObjectStorage { return storage.Packages }, func() *setting.Storage { return setting.Packages.Storage }, func() bool { return setting.Packages.Enabled }},
	{"artifacts", "artifacts", func() storage.ObjectStorage { return storage.ActionsArtifacts }, func() *setting.Storage { return setting.Actions.ArtifactStorage }, func() bool { return setting.Actions.Enabled }},
	{"actions_log", "actions_logs", func() storage.ObjectStorage { return storage.Actions }, func() *setting.Storage { return setting.Actions.LogStorage }, func() bool { return setting.Actions.Enabled }},
	{"avatars", "avatars", func() storage.ObjectStorage { return storage.Avatars }, func() *setting.Storage { return setting.Avatar.Storage }, always},
	{"repo-avatars", "avatars", func() storage.ObjectStorage { return storage.RepoAvatars }, func() *setting.Storage { return setting.RepoAvatar.Storage }, always},
}

// writer walks every data type into a sink and collects the manifest.
type writer struct {
	ctx    context.Context
	s      sink
	tmp    string
	files  []FileEntry
	counts map[string]int
	states map[string]string
}

// add copies r into the sink under name and records its size and SHA-256.
func (w *writer) add(dataType, name string, r io.Reader, info fs.FileInfo) error {
	h := sha256.New()
	cr := &countReader{r: io.TeeReader(r, h)}
	if err := w.s.File(name, cr, info); err != nil {
		return err
	}
	e := FileEntry{Path: name, Size: cr.n, SHA256: hex.EncodeToString(h.Sum(nil))}
	w.files = append(w.files, e)
	w.s.Written(e)
	w.counts[dataType]++
	return nil
}

type countReader struct {
	r io.Reader
	n int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// addPath adds the file at abs; a file that vanished while the walk ran is skipped.
func (w *writer) addPath(dataType, name, abs string) error {
	f, err := os.Open(abs)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	return w.add(dataType, name, f, info)
}

func samePath(a, b string) bool {
	return a != "" && b != "" && filepath.Clean(a) == filepath.Clean(b)
}

// tree adds every regular file below root as inside/<relative path>, skipping excluded paths.
func (w *writer) tree(dataType, inside, root string, excludes []string) error {
	if err := w.s.Dir(inside); err != nil {
		return err
	}
	if _, err := os.Stat(root); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		for _, ex := range excludes {
			if samePath(p, ex) {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		name := path.Join(inside, filepath.ToSlash(rel))
		if d.IsDir() {
			return w.s.Dir(name)
		}
		if !d.Type().IsRegular() {
			st, err := os.Stat(p) // a symlink to a regular file is added, as upstream dump does
			if err != nil || !st.Mode().IsRegular() {
				return nil
			}
		}
		return w.addPath(dataType, name, p)
	})
}

func (w *writer) database() error {
	f := filepath.Join(w.tmp, "gitea-db.sql")
	if err := backup_model.DumpAll(w.ctx, f); err != nil {
		return fmt.Errorf("dump database: %w", err)
	}
	if err := w.s.Dir("database"); err != nil {
		return err
	}
	return w.addPath("database", "database/gitea-db.sql", f)
}

// repositories writes one git bundle per repository and wiki (D5).
func (w *writer) repositories() error {
	if err := w.s.Dir("repos"); err != nil {
		return err
	}
	owners, err := os.ReadDir(setting.RepoRootPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, o := range owners {
		if !o.IsDir() {
			continue
		}
		repos, err := os.ReadDir(filepath.Join(setting.RepoRootPath, o.Name()))
		if errors.Is(err, fs.ErrNotExist) {
			log.Warn("slithub backup: repositories of %s vanished during the run and are not in this snapshot", o.Name())
			continue
		}
		if err != nil {
			return err
		}
		if err := w.s.Dir("repos/" + o.Name()); err != nil {
			return err
		}
		for _, r := range repos {
			if !r.IsDir() || !strings.HasSuffix(r.Name(), ".git") {
				continue
			}
			dataType := "repositories"
			if strings.HasSuffix(r.Name(), ".wiki.git") {
				dataType = "wikis"
			}
			if err := w.bundle(dataType, o.Name(), r.Name()); err != nil {
				return err
			}
		}
	}
	return nil
}

func (w *writer) bundle(dataType, owner, name string) error {
	repoPath := filepath.Join(setting.RepoRootPath, owner, name)
	refs, _, err := gitcmd.NewCommand("for-each-ref", "--count=1").WithDir(repoPath).RunStdString(w.ctx)
	if err != nil {
		return skipVanished(repoPath, fmt.Errorf("repository %s/%s: %w", owner, name, err))
	}
	inside := "repos/" + owner + "/" + name
	if strings.TrimSpace(refs) == "" {
		return w.add(dataType, inside+".empty", bytes.NewReader(nil), memInfo{name: name + ".empty"})
	}
	f := filepath.Join(w.tmp, "repo.bundle")
	defer os.Remove(f)
	if err := gitcmd.NewCommand("bundle", "create").AddDynamicArguments(f).AddArguments("--all").WithDir(repoPath).Run(w.ctx); err != nil {
		return skipVanished(repoPath, fmt.Errorf("bundle %s/%s: %w", owner, name, err))
	}
	return w.addPath(dataType, inside+".bundle", f)
}

// skipVanished drops the error of a repository that was renamed, transferred or purged after the listing.
func skipVanished(repoPath string, err error) error {
	if _, statErr := os.Stat(repoPath); errors.Is(statErr, fs.ErrNotExist) {
		log.Warn("slithub backup: repository %s vanished during the run and is not in this snapshot", repoPath)
		return nil
	}
	return err
}

// archiveName is the archive path of an object key; a key that leaves its storage directory is refused (X17b 4.3).
func archiveName(dir, key string) (string, error) {
	k := strings.ReplaceAll(key, "\\", "/")
	if c := path.Clean(k); path.IsAbs(k) || c == ".." || strings.HasPrefix(c, "../") {
		return "", fmt.Errorf("backup: rule object_key: an object key of storage %s leaves its layout directory", dir)
	}
	return path.Join(dir, k), nil
}

func storageType(c *setting.Storage) string {
	if c == nil || c.Type == "" {
		return string(setting.LocalStorageType)
	}
	return string(c.Type)
}

// storages adds the objects of every storage, local or external (4.5; contract S49a).
func (w *writer) storages(m *Manifest) error {
	for _, st := range stores {
		if err := w.s.Dir(st.dir); err != nil {
			return err
		}
		m.Storage[st.dir] = storageType(st.cfg())
		if !st.enabled() || st.cfg() == nil {
			continue
		}
		err := st.obj().IterateObjects("", func(objPath string, obj storage.Object) error {
			name, err := archiveName(st.dir, objPath)
			if err != nil {
				log.Error("slithub backup: storage %s: object key leaves its layout directory", st.dir)
				return err
			}
			info, err := obj.Stat()
			if err != nil {
				return err
			}
			return w.add(st.dataType, name, obj, info)
		})
		if err != nil {
			return fmt.Errorf("storage %s: %w", st.dir, err)
		}
	}
	return nil
}

// dataExcludes are the parts of the data directory that are written elsewhere or not at all (4.5).
func dataExcludes(volume string) []string {
	ex := []string{
		setting.RepoRootPath, setting.Log.RootPath, volume, setting.CustomConf, setting.Database.Path,
		setting.Indexer.IssuePath, setting.Indexer.RepoPath, filepath.Join(setting.AppDataPath, "indexers"),
		filepath.Join(setting.AppDataPath, "queues"), // shortcut: transient queue files of the running process are not restored
	}
	if setting.RepoArchive.Storage != nil {
		ex = append(ex, setting.RepoArchive.Storage.Path)
	}
	for _, st := range stores {
		if c := st.cfg(); c != nil && c.Path != "" {
			ex = append(ex, c.Path)
		}
	}
	if setting.SessionConfig.OriginalProvider == "file" {
		var opts session.Options
		if json.Unmarshal([]byte(setting.SessionConfig.ProviderConfig), &opts) == nil {
			ex = append(ex, opts.ProviderConfig)
		}
	}
	for i, p := range ex {
		if p != "" && !filepath.IsAbs(p) {
			ex[i] = filepath.Join(setting.AppDataPath, p)
		}
	}
	return ex
}

type secretKey struct{ section, key, uriKey string }

var secretKeys = []secretKey{
	{"security", "SECRET_KEY", "SECRET_KEY_URI"},
	{"security", "INTERNAL_TOKEN", "INTERNAL_TOKEN_URI"},
	{"server", "LFS_JWT_SECRET", "LFS_JWT_SECRET_URI"},
	{"oauth2", "JWT_SECRET", "JWT_SECRET_URI"},
	{"migrations", "SLITHUB_GITHUB_OAUTH_CLIENT_SECRET", "SLITHUB_GITHUB_OAUTH_CLIENT_SECRET_URI"}, // slithub: BR-MIG-01-007
}

// config adds app.ini and each secret read from a file (D6).
func (w *writer) config(m *Manifest) error {
	if err := w.s.Dir("config"); err != nil {
		return err
	}
	if err := w.addPath("config", "config/app.ini", setting.CustomConf); err != nil {
		return err
	}
	for _, k := range secretKeys {
		uri := ""
		if setting.CfgProvider != nil {
			uri = setting.CfgProvider.Section(k.section).Key(k.uriKey).String()
		}
		u, err := url.Parse(uri)
		if uri == "" || err != nil || u.Scheme != "file" {
			m.SecretsSources = append(m.SecretsSources, SecretSource{Section: k.section, Key: k.key, Source: "app.ini", Path: "config/app.ini"})
			continue
		}
		inside := "config/secrets/" + k.key
		if err := w.addPath("secrets", inside, u.Path); err != nil {
			return err
		}
		m.SecretsSources = append(m.SecretsSources, SecretSource{Section: k.section, Key: k.key, Source: "file", Path: inside, origin: u.Path})
	}
	if f := setting.OAuth2.JWTSigningPrivateKeyFile; f != "" {
		if !filepath.IsAbs(f) {
			f = filepath.Join(setting.AppDataPath, f)
		}
		if _, err := os.Stat(f); err == nil {
			inside := "config/secrets/JWT_SIGNING_PRIVATE_KEY_FILE"
			if registry.Within(setting.AppDataPath, f) {
				rel, _ := filepath.Rel(setting.AppDataPath, f)
				inside = path.Join("data", filepath.ToSlash(rel)) // written with data/
			} else if err := w.addPath("secrets", inside, f); err != nil {
				return err
			}
			m.SecretsSources = append(m.SecretsSources, SecretSource{Section: "oauth2", Key: "JWT_SIGNING_PRIVATE_KEY_FILE", Source: "file", Path: inside, origin: f})
		}
	}
	return nil
}

// Write writes a full snapshot into s in the order of D12 (database first) and returns the manifest and the
// SHA-256 of manifest.json, which is written last. volume is excluded from data/.
func Write(ctx context.Context, s sink, trigger, volume string) (*Manifest, string, error) {
	tmp, err := os.MkdirTemp("", "slithub-backup-")
	if err != nil {
		return nil, "", err
	}
	defer os.RemoveAll(tmp)
	w := &writer{ctx: ctx, s: s, tmp: tmp, counts: map[string]int{}, states: map[string]string{}}
	schema, err := migrations.CurrentVersion(ctx)
	if err != nil {
		return nil, "", err
	}
	m := &Manifest{
		Format: manifestFormat, Created: time.Now().UTC().Format(time.RFC3339), AppVersion: setting.AppVer,
		SlithubSchema: schema, DatabaseType: string(setting.Database.Type), Trigger: trigger, Storage: map[string]string{},
	}
	if err := w.database(); err != nil {
		return nil, "", err
	}
	if err := w.repositories(); err != nil {
		return nil, "", err
	}
	if err := w.storages(m); err != nil {
		return nil, "", err
	}
	if err := w.tree("data", "data", setting.AppDataPath, dataExcludes(volume)); err != nil {
		return nil, "", err
	}
	if st, err := os.Stat(setting.CustomPath); err == nil && st.IsDir() && !registry.Within(setting.AppDataPath, setting.CustomPath) {
		if err := w.tree("custom", "custom", setting.CustomPath, []string{setting.CustomConf, volume}); err != nil {
			return nil, "", err
		}
	}
	if err := w.config(m); err != nil {
		return nil, "", err
	}
	for _, n := range dataTypeOrder {
		state := StateEmpty
		switch {
		case n == "static_sites":
			state = StateNotPresent
		case n == "registry":
			state = w.stateOf("packages")
		case n == "secrets":
			state = StateIncluded // app.ini always holds or names them
		default:
			state = w.stateOf(n)
		}
		m.DataTypes = append(m.DataTypes, DataType{Name: n, Path: dataTypePath[n], State: state})
	}
	m.Files = w.files
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(data)
	if err := s.File("manifest.json", bytes.NewReader(data), memInfo{name: "manifest.json", size: int64(len(data))}); err != nil {
		return nil, "", err
	}
	return m, hex.EncodeToString(sum[:]), nil
}

func (w *writer) stateOf(dataType string) string {
	if s, ok := w.states[dataType]; ok {
		return s
	}
	if w.counts[dataType] > 0 {
		return StateIncluded
	}
	return StateEmpty
}

// previousManifest reads the manifest of the newest complete snapshot in volume (D13).
func previousManifest(volume string) (string, map[string]FileEntry) {
	entries, err := os.ReadDir(volume)
	if err != nil {
		return "", nil
	}
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		if !e.IsDir() || !nameRe.MatchString(e.Name()) {
			continue
		}
		dir := filepath.Join(volume, e.Name())
		data, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
		if err != nil {
			continue
		}
		var m Manifest
		if json.Unmarshal(data, &m) != nil {
			continue
		}
		files := make(map[string]FileEntry, len(m.Files))
		for _, f := range m.Files {
			files[f.Path] = f
		}
		return dir, files
	}
	return "", nil
}
