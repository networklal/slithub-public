// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package obs

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"

	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/logfmt"
)

// tailReadBytes is the most bytes read from the end of one file for the logs page (internal robustness constant,
// A-50; the page shows logs.view_lines lines of it).
const tailReadBytes = 4 * 1024 * 1024

// ViewFiles are the current files the logs page shows: the streams of C5 4.1 except audit.log, then app and exceptions.
var ViewFiles = []string{"web.log", "api.log", "git.log", "jobs.log", "webhooks.log", "importexport.log", "app.log", "exceptions.log"}

// TailFile is the last lines of one log file.
type TailFile struct {
	Name  string
	Lines []string
}

// Tail returns the last n lines of each current file, redacted, newest last, each line starting with its time
// (D24); a caller who is not a site administrator gets ErrNotFound.
func Tail(_ context.Context, doer *user_model.User, n int) ([]TailFile, error) {
	if doer == nil || !doer.IsAdmin {
		return nil, ErrNotFound
	}
	out := make([]TailFile, 0, len(ViewFiles))
	for _, name := range ViewFiles {
		lines, err := lastLines(filepath.Join(setting.Log.RootPath, name), n)
		if err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		for i, l := range lines {
			lines[i] = withTime(logfmt.Redact(l))
		}
		out = append(out, TailFile{Name: name, Lines: lines})
	}
	return out, nil
}

func lastLines(path string, n int) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	off := max(st.Size()-tailReadBytes, 0)
	b, err := io.ReadAll(io.NewSectionReader(f, off, st.Size()-off))
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if off > 0 && len(lines) > 0 {
		lines = lines[1:] // the first line may be cut
	}
	if len(lines) == 1 && lines[0] == "" {
		return nil, nil
	}
	return lines[max(len(lines)-n, 0):], nil
}

// withTime puts the time of a JSON line in front of it.
func withTime(line string) string {
	var o struct {
		Time string `json:"time"`
	}
	if json.Unmarshal([]byte(line), &o) == nil && o.Time != "" {
		return o.Time + " " + line
	}
	return line
}
