// Copyright 2026 The slithub Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package wikipage

import (
	"context"
	"maps"
	"slices"
	"strings"
	"unicode"

	"gitea.dev/modules/git"
	"gitea.dev/modules/json"
	"gitea.dev/modules/log"
	"gitea.dev/modules/util"
)

// redirectsPath is the redirect record of the wiki repository: old page path without extension to new one (RW-12).
const redirectsPath = ".slithub/redirects.json"

// maxRedirectBytes bounds the record, which users can push; a larger one is ignored.
const maxRedirectBytes = 1 << 20

// ParseRedirects reads the record; a file that is too large or no JSON object of strings is ignored.
func ParseRedirects(data []byte) map[string]string {
	m := map[string]string{}
	if len(data) > maxRedirectBytes {
		log.Warn("wiki redirect record is larger than %d bytes, ignored", maxRedirectBytes)
		return m
	}
	if err := json.Unmarshal(data, &m); err != nil || m == nil {
		log.Warn("wiki redirect record is no JSON object of strings, ignored")
		return map[string]string{}
	}
	return m
}

// ApplyMove records that the page at from is now at to; chains collapse.
func ApplyMove(m map[string]string, from, to string) {
	for k, v := range m {
		if v == from {
			m[k] = to
		}
	}
	m[from] = to
	delete(m, to) // a page exists there
}

// ApplyCreate drops the redirect of a name that now has a page.
func ApplyCreate(m map[string]string, name string) { delete(m, name) }

// ValidTarget accepts a clean relative path only, so a redirect never leaves the wiki.
func ValidTarget(target string) bool {
	if strings.ContainsAny(target, `\:`) || strings.ContainsFunc(target, unicode.IsControl) {
		return false
	}
	return !slices.ContainsFunc(strings.Split(target, "/"), func(s string) bool { return s == "" || s == "." || s == ".." })
}

// readRecord returns the content of the record file, cut after maxRedirectBytes+1 bytes.
func readRecord(ctx context.Context, gitRepo *git.Repository, blob *git.Blob) ([]byte, error) {
	reader, err := blob.DataAsync(ctx)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	return util.ReadWithLimit(reader, maxRedirectBytes+1)
}

// record stages the record after a creation (from empty) or a move.
func (s *stage) record(ctx context.Context, from, to string) error {
	m := map[string]string{}
	// a submodule or a link pushed there is a bad record, which is ignored (D9)
	if e, ok := s.index[redirectsPath]; ok && (e.mode == "100644" || e.mode == "100755") {
		blob, err := s.gitRepo.GetBlob(e.object)
		if err != nil {
			return err
		}
		data, err := readRecord(ctx, s.gitRepo, blob)
		if err != nil {
			return err
		}
		m = ParseRedirects(data)
	}
	before := maps.Clone(m)
	if from == "" {
		ApplyCreate(m, to)
	} else {
		ApplyMove(m, from, to)
	}
	if maps.Equal(before, m) {
		return nil
	}
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	object, err := s.gitRepo.HashObjectBytes(ctx, data)
	if err != nil {
		return err
	}
	return s.add(ctx, "100644", object, redirectsPath, false)
}

// RedirectTarget returns the web path a missing page moved to: one step, and only to a page of this commit.
func RedirectTarget(ctx context.Context, gitRepo *git.Repository, commit *git.Commit, webPath string) (string, bool) {
	entry, err := fileAt(ctx, gitRepo, commit, redirectsPath)
	if err != nil || entry == nil {
		return "", false
	}
	data, err := readRecord(ctx, gitRepo, entry.Blob(gitRepo))
	if err != nil {
		log.Error("read wiki redirect record: %v", err)
		return "", false
	}
	m := ParseRedirects(data)
	tried := map[string]bool{} // candidates share keys, and a target may be very long
	for _, candidate := range candidates(webPath) {
		key := TrimExt(candidate)
		if tried[key] {
			continue
		}
		tried[key] = true
		target, ok := m[key]
		if !ok || !ValidTarget(target) {
			continue
		}
		// the address must open a page, else it redirects to itself for ever ("a b.md" has the address of "a-b.md")
		to, ok := webPathOf(target + ".md") // the address is the same for every page extension
		if !ok {
			continue
		}
		if found, _, err := FindPage(ctx, gitRepo, commit, to); err == nil && found != nil {
			return to, true
		}
	}
	return "", false
}
