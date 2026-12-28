// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package mailcred keeps the outgoing mail credentials in mail-credentials.enc next to app.ini,
// encrypted with [security] SECRET_KEY (C1 4.5, BR-ADMIN-02-040, BR-ADMIN-08-017).
package mailcred

import (
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"gitea.dev/modules/json"
	"gitea.dev/modules/log"
	"gitea.dev/modules/secret"
	"gitea.dev/modules/setting"
)

// FileName is the credentials file's name in the directory of app.ini.
const FileName = "mail-credentials.enc"

type creds struct {
	User   string `json:"user"`
	Passwd string `json:"passwd"`
}

// Path is the credentials file of the given app.ini.
func Path(confFile string) string {
	return filepath.Join(filepath.Dir(confFile), FileName)
}

// Read decrypts the file with key (AES-CFB via upstream EncryptSecret, unauthenticated); a wrong key returns an error and no values.
func Read(path, key string) (user, passwd string, err error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", "", err
	}
	if key == "" {
		return "", "", errors.New("mail credentials: no key")
	}
	plain, err := secret.DecryptSecret(key, strings.TrimSpace(string(raw)))
	if err != nil {
		return "", "", errors.New("mail credentials: cannot decrypt the file")
	}
	var c creds
	if err := json.Unmarshal([]byte(plain), &c); err != nil {
		return "", "", errors.New("mail credentials: malformed content")
	}
	return c.User, c.Passwd, nil
}

// Write stores the credentials in Path(setting.CustomConf) with setting.SecretKey.
func Write(user, passwd string) error {
	return write(Path(setting.CustomConf), setting.SecretKey, user, passwd)
}

// WriteFile stores the credentials in path with setting.SecretKey (X4-20: written beside the file, renamed after
// the audit commit).
func WriteFile(path, user, passwd string) error {
	return write(path, setting.SecretKey, user, passwd)
}

// write encrypts into a 0600 temporary file in the same directory and renames it over path.
func write(path, key, user, passwd string) error {
	if key == "" {
		return errors.New("mail credentials: [security] SECRET_KEY is missing")
	}
	plain, err := json.Marshal(creds{User: user, Passwd: passwd})
	if err != nil {
		return err
	}
	enc, err := secret.EncryptSecret(key, string(plain))
	if err != nil {
		return errors.New("mail credentials: encryption failed")
	}
	f, err := os.CreateTemp(filepath.Dir(path), FileName+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // no-op after the rename
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.WriteString(enc); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// configKey reads [security] SECRET_KEY, else the file named by SECRET_KEY_URI (file: scheme), as setting.loadSecret does.
func configKey(cfg setting.ConfigProvider) string {
	sec, err := cfg.GetSection("security")
	if err != nil {
		return ""
	}
	if k := value(sec, "SECRET_KEY"); k != "" {
		return k
	}
	uri := value(sec, "SECRET_KEY_URI")
	if uri == "" {
		return ""
	}
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "file" {
		return ""
	}
	buf, err := os.ReadFile(u.RequestURI())
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(buf))
}

// value reads a key without creating it.
func value(sec setting.ConfigSection, key string) string {
	if !sec.HasKey(key) {
		return ""
	}
	return sec.Key(key).String()
}

// MoveFromConfig moves [mailer] USER and PASSWD out of cfg into the credentials file when it does not exist yet (D7, D11, D12).
// moved is true whenever a key was removed, so the caller rewrites app.ini.
func MoveFromConfig(cfg setting.ConfigProvider, confFile string) (moved bool, err error) {
	sec, err := cfg.GetSection("mailer")
	if err != nil {
		return false, nil
	}
	user, passwd := value(sec, "USER"), value(sec, "PASSWD")
	if user == "" && passwd == "" {
		return false, nil
	}
	sec.DeleteKey("USER")
	sec.DeleteKey("PASSWD")

	path := Path(confFile)
	if _, err := os.Stat(path); err == nil {
		log.Warn("slithub mail-credentials: file exists, environment credentials ignored")
		return true, nil
	}
	key := configKey(cfg)
	if key == "" {
		log.Error("slithub mail-credentials: [security] SECRET_KEY is missing, environment credentials dropped")
		return true, nil
	}
	if err := write(path, key, user, passwd); err != nil {
		return true, errors.New("slithub mail-credentials: writing the file failed")
	}
	if err := chownLike(path, confFile); err != nil {
		_ = os.Remove(path)
		return true, errors.New("slithub mail-credentials: setting the file owner failed")
	}
	log.Info("slithub mail-credentials: moved from configuration to %s", path)
	return true, nil
}

var cache struct {
	sync.Mutex
	path   string
	mtime  time.Time
	size   int64
	user   string
	passwd string
	ok     bool
}

// WithCredentials returns opts, or a copy with User and Passwd from the file when it exists; re-read when its mtime changes.
// A file that cannot be decrypted is logged and the copy carries no credentials (D6).
func WithCredentials(opts *setting.Mailer) *setting.Mailer {
	if opts == nil {
		return nil
	}
	path := Path(setting.CustomConf)
	fi, err := os.Stat(path)
	if err != nil {
		return opts
	}
	cache.Lock()
	defer cache.Unlock()
	if !cache.ok || cache.path != path || !cache.mtime.Equal(fi.ModTime()) || cache.size != fi.Size() {
		user, passwd, err := Read(path, setting.SecretKey)
		if err != nil {
			log.Error("slithub mail-credentials: %v; sending without credentials", err)
			user, passwd = "", ""
		}
		cache.path, cache.mtime, cache.size, cache.user, cache.passwd, cache.ok = path, fi.ModTime(), fi.Size(), user, passwd, true
	}
	c := *opts
	c.User, c.Passwd = cache.user, cache.passwd
	return &c
}
