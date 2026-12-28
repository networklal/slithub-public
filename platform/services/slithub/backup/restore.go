// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package backup

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	adminmode_model "gitea.dev/models/slithub/adminmode"
	backup_model "gitea.dev/models/slithub/backup"
	"gitea.dev/models/slithub/migrations"
	slithub_setting_model "gitea.dev/models/slithub/setting"
	snippet_model "gitea.dev/models/slithub/snippet"
	ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/json"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/egress"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/storage"
	"gitea.dev/services/audit"
	repo_service "gitea.dev/services/repository"
	slithub_audit "gitea.dev/services/slithub/audit"
)

func refuse(rule, format string, args ...any) error {
	return fmt.Errorf("restore: rule %s: %s", rule, fmt.Sprintf(format, args...))
}

func parseManifest(data []byte) (*Manifest, error) {
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil || m.Format != manifestFormat {
		return nil, refuse("manifest", "not an archive of gitea backup")
	}
	return &m, nil
}

// extract unpacks the zip into dst after checking every entry name (SEC-S38c).
func extract(zipPath, dst string) (*Manifest, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, refuse("manifest", "not an archive of gitea backup")
	}
	defer zr.Close()
	var m *Manifest
	for _, f := range zr.File {
		if f.Name != "manifest.json" {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			return nil, err
		}
		m, _ = parseManifest(data)
	}
	listed := map[string]bool{"manifest.json": true}
	if m != nil {
		for _, f := range m.Files {
			listed[f.Path] = true
		}
	}
	for _, f := range zr.File {
		isDir := strings.HasSuffix(f.Name, "/")
		clean := path.Clean(strings.TrimSuffix(f.Name, "/"))
		if strings.HasPrefix(f.Name, "/") || strings.Contains(f.Name, `\`) || clean == ".." || strings.HasPrefix(clean, "../") ||
			(!isDir && m != nil && !listed[clean]) {
			return nil, refuse("archive", "entry %s is outside the archive layout", f.Name)
		}
		target := filepath.Join(dst, filepath.FromSlash(clean))
		if !registry.Within(dst, target) {
			return nil, refuse("archive", "entry %s is outside the archive layout", f.Name)
		}
		if isDir {
			if err := os.MkdirAll(target, dirMode); err != nil {
				return nil, err
			}
			continue
		}
		if err := extractFile(f, target); err != nil {
			return nil, err
		}
	}
	if m == nil {
		return nil, refuse("manifest", "not an archive of gitea backup")
	}
	return m, nil
}

func extractFile(f *zip.File, target string) error {
	if err := os.MkdirAll(filepath.Dir(target), dirMode); err != nil {
		return err
	}
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer rc.Close()
	out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, fileMode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, rc); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func fileSum(p string) (int64, string, error) {
	f, err := os.Open(p)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	return n, hex.EncodeToString(h.Sum(nil)), err
}

// check runs refusals 3 to 6 of 4.9 on the manifest and the unpacked files.
func check(m *Manifest, dir string) error {
	if m.AppVersion != setting.AppVer || m.SlithubSchema != migrations.ExpectedVersion() {
		return refuse("version", "the archive was made by version %s (slithub schema %d); this binary is version %s (slithub schema %d); restore only to the identical version",
			m.AppVersion, m.SlithubSchema, setting.AppVer, migrations.ExpectedVersion())
	}
	if m.DatabaseType != string(setting.Database.Type) {
		return refuse("database", "the archive holds a %s database; this instance uses %s", m.DatabaseType, setting.Database.Type)
	}
	for _, d := range m.DataTypes {
		if d.State == StateExternal {
			return refuse("storage", "the %s blobs of this archive were not copied into it (stored on %s by a build before contract S49a); this build backs up externally stored blobs: make a new backup of the source with gitea backup", d.Name, externalType(m, d.Name))
		}
	}
	for _, f := range m.Files {
		n, sum, err := fileSum(filepath.Join(dir, filepath.FromSlash(f.Path)))
		if err != nil || n != f.Size || sum != f.SHA256 {
			return refuse("checksum", "%s does not match the manifest", f.Path)
		}
	}
	return nil
}

func externalType(m *Manifest, dataType string) string {
	for _, st := range stores {
		if st.dataType == dataType || (dataType == "registry" && st.dataType == "packages") {
			if t := m.Storage[st.dir]; t != "" {
				return t
			}
		}
	}
	return "external"
}

// hasFile reports whether a regular file lies below root outside skip.
func hasFile(root string, skip ...string) bool {
	found := false
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || found {
			return filepath.SkipDir
		}
		for _, s := range skip {
			if samePath(p, s) {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
		}
		if !d.IsDir() {
			found = true
			return filepath.SkipAll
		}
		return nil
	})
	return found
}

func localStorePaths() []string {
	var ps []string
	for _, st := range stores {
		if c := st.cfg(); c != nil && storageType(c) == string(setting.LocalStorageType) && c.Path != "" {
			ps = append(ps, c.Path)
		}
	}
	return ps
}

var errStopIterate = errors.New("stop")

// externalContent names the first external store of the target that already holds an object, "" when none does
// (contract S49a 4.2, D49a-1, D49a-2). The decision is taken on the flag, because minio wraps callback errors.
func externalContent() (string, error) {
	for _, st := range stores {
		c := st.cfg()
		t := storageType(c)
		if c == nil || t == string(setting.LocalStorageType) || !st.enabled() {
			continue
		}
		found := false
		err := st.obj().IterateObjects("", func(string, storage.Object) error {
			found = true
			return errStopIterate
		})
		if found {
			kind, name := "bucket", c.MinioConfig.Bucket
			if t == string(setting.AzureBlobStorageType) {
				kind, name = "container", c.AzureBlobConfig.Container
			}
			return fmt.Sprintf("the %s store of the target (%s, %s %s) already holds objects", st.dir, t, kind, name), nil
		}
		if err != nil {
			return "", err
		}
	}
	return "", nil
}

// targetContent names what makes the target non-empty, "" when it is empty (refusal 7); files in vol do not count.
func targetContent(ctx context.Context, vol string) (string, error) {
	names, err := backup_model.TableNames(ctx)
	if err != nil {
		return "", err
	}
	if len(names) > 0 {
		return fmt.Sprintf("the database holds %d tables", len(names)), nil
	}
	for _, p := range localStorePaths() {
		if hasFile(p) {
			return "storage " + p + " holds files", nil
		}
	}
	if hasFile(setting.RepoRootPath) {
		return "the repository root holds files", nil
	}
	if hasFile(setting.AppDataPath, filepath.Dir(setting.CustomConf), setting.Log.RootPath, vol) {
		return "the data directory holds files", nil
	}
	return "", nil
}

// emptyDir removes the entries of root, keeping each path in keep and its parents.
func emptyDir(root string, keep ...string) error {
	entries, err := os.ReadDir(root)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		p := filepath.Join(root, e.Name())
		kept := false
		for _, k := range keep {
			if k != "" && registry.Within(p, k) {
				kept = true
			}
		}
		if !kept {
			if err := os.RemoveAll(p); err != nil {
				return err
			}
		}
	}
	return nil
}

// copyTree copies the files below src to dst, never writing over setting.CustomConf.
func copyTree(src, dst string) error {
	if _, err := os.Stat(src); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, os.ModePerm)
		}
		if !d.Type().IsRegular() {
			return nil // only directories and regular files are copied (X16f 4.4)
		}
		if samePath(target, setting.CustomConf) {
			return nil
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, fileMode)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			_ = out.Close()
			return err
		}
		return out.Close()
	})
}

// checkDirLayout applies the zip rule of extract to a snapshot directory: only manifest.json and listed files,
// and no entry that is neither a directory nor a regular file (X16f 4.4).
func checkDirLayout(src string, m *Manifest) error {
	listed := map[string]bool{"manifest.json": true}
	for _, f := range m.Files {
		listed[f.Path] = true
	}
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() || !listed[rel] {
			return refuse("archive", "entry %s is outside the archive layout", rel)
		}
		return nil
	})
}

// clearRestored removes the backup volume, schedule and outbound switch of the archive and ends its SSO and administrator
// sessions in the restored database; it returns the cleared keys (X16f 4.5).
func clearRestored(ctx context.Context, out io.Writer) ([]string, error) {
	cleared := []string{}
	// the outbound switch too: a restored copy must not send into the prefix of its source (BR-ADMIN-06-008)
	for _, key := range []string{registry.KeyBackupVolumePath, registry.KeyBackupSchedule, egress.DestBackup.Key()} {
		row, has, err := slithub_setting_model.Get(ctx, registry.ScopeInstance, 0, key)
		if err != nil {
			return nil, err
		}
		if !has {
			continue
		}
		if err := slithub_setting_model.Delete(ctx, registry.ScopeInstance, 0, key); err != nil {
			return nil, err
		}
		was := any(row.Value)
		if v, ok := row.Decode(); ok {
			was = v
		}
		cleared = append(cleared, key)
		_, _ = fmt.Fprintf(out, "restore: cleared %s (was %v); set it again on this server through the console\n", key, was)
	}
	if err := db.TruncateBeans(ctx, new(ssoenforce_model.Session), new(adminmode_model.AdminSession)); err != nil {
		return nil, err
	}
	_, _ = fmt.Fprintln(out, "restore: SSO sessions and administrator sessions of the archive ended; repeat revocations made after the snapshot (see README.md)")
	return cleared, nil
}

// restoreRepos turns every bundle into a bare repository (4.9).
func restoreRepos(ctx context.Context, dir string) error {
	root := filepath.Join(dir, "repos")
	if _, err := os.Stat(root); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		owner := filepath.Base(filepath.Dir(p))
		base := filepath.Base(p)
		name, isBundle := strings.CutSuffix(base, ".bundle")
		if !isBundle {
			var isEmpty bool
			if name, isEmpty = strings.CutSuffix(base, ".empty"); !isEmpty {
				return nil
			}
		}
		repoName := strings.TrimSuffix(name, ".git")
		wikiOf, isWiki := strings.CutSuffix(repoName, ".wiki")
		format, head := "sha1", ""
		lookup := repoName
		if isWiki {
			lookup = wikiOf
		}
		// read the table directly: GetRepositoryByOwnerAndName hides repositories that are pending deletion
		var r struct{ ObjectFormatName, DefaultBranch, DefaultWikiBranch string }
		has, err := db.GetEngine(ctx).Table("repository").Join("INNER", "`user`", "`user`.id = repository.owner_id").
			Where("`user`.lower_name = ? AND repository.lower_name = ?", strings.ToLower(owner), strings.ToLower(lookup)).
			Select("repository.object_format_name, repository.default_branch, repository.default_wiki_branch").Get(&r)
		if err != nil {
			return fmt.Errorf("repository row of %s/%s: %w", owner, name, err)
		}
		if has {
			format, head = r.ObjectFormatName, r.DefaultBranch
			if isWiki {
				head = r.DefaultWikiBranch
			}
		}
		if owner == snippet_model.Dir { // no repository row: the branch is fixed (W18-COLLAB03b 4.6, BR-COLLAB-03-023)
			head = snippet_model.Branch
		}
		target := filepath.Join(setting.RepoRootPath, owner, name)
		if err := git.InitRepositoryLocal(ctx, target, true, format); err != nil {
			return fmt.Errorf("init %s/%s: %w", owner, name, err)
		}
		if isBundle {
			if err := gitcmd.NewCommand("fetch", "--quiet").AddDynamicArguments(p, "+refs/*:refs/*").WithDir(target).Run(ctx); err != nil {
				return fmt.Errorf("fetch %s/%s: %w", owner, name, err)
			}
		}
		if head != "" {
			if err := gitcmd.NewCommand("symbolic-ref", "HEAD").AddDynamicArguments("refs/heads/" + head).WithDir(target).Run(ctx); err != nil {
				return fmt.Errorf("HEAD of %s/%s: %w", owner, name, err)
			}
		}
		if owner == snippet_model.Dir { // a bundle carries no configuration (RS-31)
			for _, key := range []string{"receive.denyDeletes", "receive.denyNonFastForwards"} {
				if err := gitcmd.NewCommand("config").AddDynamicArguments(key, "true").WithDir(target).Run(ctx); err != nil {
					return fmt.Errorf("config of %s/%s: %w", owner, name, err)
				}
			}
		}
		return nil
	})
}

// restoreStorages saves the files of each storage directory through its storage (4.9).
func restoreStorages(dir string) error {
	for _, st := range stores {
		root := filepath.Join(dir, st.dir)
		if _, err := os.Stat(root); errors.Is(err, fs.ErrNotExist) || !st.enabled() || st.cfg() == nil {
			continue
		}
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			defer f.Close()
			info, err := f.Stat()
			if err != nil {
				return err
			}
			_, err = st.obj().Save(filepath.ToSlash(rel), f, info.Size())
			return err
		})
		if err != nil {
			return fmt.Errorf("storage %s: %w", st.dir, err)
		}
	}
	return nil
}

// Restore restores an archive (zip) or a snapshot directory of gitea backup into this instance (contract S38 4.9).
// Every refusal comes before any write; config/ is never written over the target configuration.
func Restore(ctx context.Context, src string, force bool, out io.Writer) error {
	vol, err := filepath.Abs(VolumePath())
	if err != nil {
		return err
	}
	srcAbs, err := filepath.Abs(src)
	if err != nil {
		return err
	}
	st, err := os.Stat(src)
	if err != nil {
		return err
	}
	dir := src
	var m *Manifest
	if st.IsDir() {
		data, err := os.ReadFile(filepath.Join(src, "manifest.json"))
		if err != nil {
			return refuse("manifest", "not an archive of gitea backup")
		}
		if m, err = parseManifest(data); err != nil {
			return err
		}
		if err := checkDirLayout(src, m); err != nil {
			return err
		}
	} else {
		tmp, err := os.MkdirTemp("", "slithub-restore-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmp)
		if m, err = extract(src, tmp); err != nil {
			return err
		}
		dir = tmp
	}
	if err := check(m, dir); err != nil {
		return err
	}
	if what, err := externalContent(); err != nil {
		return err
	} else if what != "" {
		return refuse("target", "%s; restore with externally stored blobs needs an empty object store, also with --force; empty the store with its own tool or point the target at a new bucket", what)
	}
	what, err := targetContent(ctx, vol)
	if err != nil {
		return err
	}
	if what != "" && !force {
		return refuse("target", "the target instance is not empty (%s); restore into an empty instance or pass --force", what)
	}
	if force {
		for _, d := range append(localStorePaths(), setting.RepoRootPath) {
			if d == "" {
				continue
			}
			if registry.Within(d, srcAbs) {
				return refuse("source", "the source %s lies in %s, which --force empties; copy it elsewhere first", srcAbs, d)
			}
			if registry.Within(d, vol) {
				return refuse("volume", "the backup volume %s lies in %s, which --force empties; move the volume first", vol, d)
			}
		}
		if err := backup_model.DropAllTables(ctx); err != nil {
			return err
		}
		for _, p := range append(localStorePaths(), setting.RepoRootPath) {
			if err := emptyDir(p); err != nil {
				return err
			}
		}
		if err := emptyDir(setting.AppDataPath, filepath.Dir(setting.CustomConf), setting.Log.RootPath, vol, srcAbs); err != nil {
			return err
		}
	}
	if err := backup_model.ImportFile(ctx, filepath.Join(dir, "database", "gitea-db.sql")); err != nil {
		return err
	}
	if err := db.FixBadSequences(ctx); err != nil {
		return err
	}
	cleared, err := clearRestored(ctx, out)
	if err != nil {
		return err
	}
	if err := restoreRepos(ctx, dir); err != nil {
		return err
	}
	if err := restoreStorages(dir); err != nil {
		return err
	}
	if err := copyTree(filepath.Join(dir, "data"), setting.AppDataPath); err != nil {
		return err
	}
	if err := copyTree(filepath.Join(dir, "custom"), setting.CustomPath); err != nil {
		return err
	}
	if err := repo_service.SyncRepositoryHooks(ctx); err != nil {
		return err
	}
	ctx = audit.WithOrigin(ctx, audit_model.OriginCLI)
	if err := db.WithTx(ctx, func(ctx context.Context) error {
		return slithub_audit.RecordTx(ctx, user_model.NewCliUser(), ActionRestore, audit.ScopeSystem(), nil,
			map[string]any{"archive": filepath.Base(src), "created": m.Created, "app_version": m.AppVersion, "cleared": cleared, "sessions_ended": true})
	}); err != nil {
		return err
	}
	for _, d := range m.DataTypes {
		if d.State == StateIncluded {
			_, _ = fmt.Fprintf(out, "restored data type %s\n", d.Name)
		}
	}
	for _, s := range m.SecretsSources {
		_, _ = fmt.Fprintln(out, secretLine(s))
	}
	_, _ = fmt.Fprintln(out, "config/app.ini and the secrets sources of the archive are not installed; install them before starting when the target is a new server (see README.md)")
	return nil
}
