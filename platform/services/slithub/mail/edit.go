// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package mail

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/mailcred"
)

// Edit decrypts into a 0600 temporary file in the configuration directory, runs the editor on it and stores a
// changed content as the CLI user (C1 4.6, BR-ADMIN-02-040, X4-20). Status lines never carry the values.
func Edit(ctx context.Context, editor string, stdin io.Reader, stdout, stderr io.Writer) error {
	oldUser, oldPasswd, err := mailcred.Read(mailcred.Path(setting.CustomConf), setting.SecretKey)
	if err != nil && !os.IsNotExist(err) {
		_, _ = fmt.Fprintln(stderr, "mail-credentials: the existing file cannot be decrypted with the current SECRET_KEY; starting from empty values")
	}
	if err != nil {
		oldUser, oldPasswd = "", ""
	}

	f, err := os.CreateTemp(filepath.Dir(setting.CustomConf), "mail-credentials-*.txt")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := fmt.Fprintf(f, "USER=%s\nPASSWD=%s\n", oldUser, oldPasswd); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}

	cmd := exec.Command("/bin/sh", "-c", editor+` "$1"`, "sh", tmp)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	if err := cmd.Run(); err != nil {
		return errors.New("mail-credentials: editor failed, nothing changed")
	}

	raw, err := os.ReadFile(tmp)
	if err != nil {
		return err
	}
	user, passwd := "", ""
	for i, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		switch {
		case strings.TrimSpace(line) == "":
		case strings.HasPrefix(line, "USER="):
			user = strings.TrimPrefix(line, "USER=")
		case strings.HasPrefix(line, "PASSWD="):
			passwd = strings.TrimPrefix(line, "PASSWD=")
		default:
			return fmt.Errorf("mail-credentials: line %d: expected USER= or PASSWD=", i+1)
		}
	}
	if user == oldUser && passwd == oldPasswd {
		_, _ = fmt.Fprintln(stdout, "mail-credentials: unchanged")
		return nil
	}
	if err := SetCredentials(ctx, user_model.NewCliUser(), user, passwd); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(stdout, "mail-credentials: saved")
	return nil
}
