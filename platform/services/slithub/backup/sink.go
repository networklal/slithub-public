// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package backup

import (
	"context"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"gitea.dev/modules/dump"
)

// sink receives every directory and file of a snapshot (contract S38 4.5).
type sink interface {
	Dir(name string) error
	File(name string, r io.Reader, info fs.FileInfo) error
	Written(e FileEntry) // called after File with the size and SHA-256 the walker computed
	Close() error
}

// dirSink writes a snapshot directory: files 0600, directories 0700; a file equal to the previous snapshot's is
// hard-linked to it (D13).
type dirSink struct {
	root     string
	prevRoot string
	prev     map[string]FileEntry
}

func (s *dirSink) Dir(name string) error {
	return os.MkdirAll(filepath.Join(s.root, filepath.FromSlash(name)), dirMode)
}

func (s *dirSink) File(name string, r io.Reader, _ fs.FileInfo) error {
	dst := filepath.Join(s.root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(dst), dirMode); err != nil {
		return err
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, fileMode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, r); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func (s *dirSink) Written(e FileEntry) {
	p, ok := s.prev[e.Path]
	if !ok || p.Size != e.Size || p.SHA256 != e.SHA256 {
		return
	}
	dst := filepath.Join(s.root, filepath.FromSlash(e.Path))
	tmp := dst + ".link"
	if os.Link(filepath.Join(s.prevRoot, filepath.FromSlash(e.Path)), tmp) != nil {
		return // the copy stays
	}
	if os.Rename(tmp, dst) != nil {
		_ = os.Remove(tmp)
	}
}

func (s *dirSink) Close() error { return nil }

// zipSink writes the archive of gitea backup through modules/dump.
type zipSink struct {
	d      *dump.Dumper
	dirSrc string // an existing directory whose stat gives the directory entries
}

func newZipSink(ctx context.Context, w io.Writer) (*zipSink, error) {
	d, err := dump.NewDumper(ctx, "zip", w)
	if err != nil {
		return nil, err
	}
	return &zipSink{d: d, dirSrc: os.TempDir()}, nil
}

func (s *zipSink) Dir(name string) error { return s.d.AddFileByPath(name, s.dirSrc) }

func (s *zipSink) File(name string, r io.Reader, info fs.FileInfo) error {
	return s.d.AddFileByReader(r, info, name)
}

func (s *zipSink) Written(FileEntry) {}

func (s *zipSink) Close() error { return s.d.Close() }

// memInfo is the FileInfo of a file built in memory (manifest.json).
type memInfo struct {
	name string
	size int64
}

func (m memInfo) Name() string       { return m.name }
func (m memInfo) Size() int64        { return m.size }
func (m memInfo) Mode() fs.FileMode  { return fileMode }
func (m memInfo) ModTime() time.Time { return time.Now() }
func (m memInfo) IsDir() bool        { return false }
func (m memInfo) Sys() any           { return nil }
