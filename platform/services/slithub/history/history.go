// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package history holds the read helpers of the file history and blame views: the text check of the blame page,
// the date range of the file history and its day headings (BR-REPO-02-010, BR-REPO-02-040).
package history // slithub: BR-REPO-02-010

import (
	"context"
	"fmt"
	"time"

	"gitea.dev/modules/git"
	"gitea.dev/modules/lfs"
	"gitea.dev/modules/typesniffer"
	"gitea.dev/modules/util"
)

// IsText reports whether the blame page may show a blob: the same sniff as the file viewer (the first
// lfs.MetaFileMaxSize bytes, representable as text). An unreadable blob counts as not text.
func IsText(ctx context.Context, blob *git.Blob) bool {
	rc, err := blob.DataAsync(ctx)
	if err != nil {
		return false
	}
	defer rc.Close()
	buf := make([]byte, lfs.MetaFileMaxSize)
	n, _ := util.ReadAtMost(rc, buf)
	return IsTextBytes(buf[:n])
}

// IsTextBytes applies the representable-as-text check to a sniff buffer.
func IsTextBytes(buf []byte) bool {
	return typesniffer.DetectContentType(buf).IsRepresentableAsText()
}

// ErrBadDate names the query parameter whose value is not a calendar date YYYY-MM-DD.
type ErrBadDate struct{ Param string }

func (e ErrBadDate) Error() string {
	return fmt.Sprintf("%s must be a date in the form YYYY-MM-DD (UTC)", e.Param)
}

const dayLayout = "2006-01-02"

func parseDay(param, v string) (time.Time, error) {
	t, err := time.Parse(dayLayout, v) // rejects 2020-13-45, 2020-02-30 and any time of day
	if err != nil {
		return t, ErrBadDate{Param: param}
	}
	return t, nil
}

// ParseRange turns the committed-after and committed-before values into the strings of git's --since and
// --until: inclusive UTC days, each usable alone. Empty values give empty strings. after later than before
// is not an error (the list is empty).
func ParseRange(after, before string) (since, until string, err error) {
	if after != "" {
		t, err := parseDay("committed-after", after)
		if err != nil {
			return "", "", err
		}
		since = t.Format(dayLayout) + "T00:00:00Z"
	}
	if before != "" {
		t, err := parseDay("committed-before", before)
		if err != nil {
			return "", "", err
		}
		until = t.Format(dayLayout) + "T23:59:59Z"
	}
	return since, until, nil
}

// Day is what the file history prints for one commit: Start is the UTC day on the first commit of a day in list
// order and empty on the others; Datetime is the committer time in RFC 3339 and Clock its UTC time of day.
type Day struct {
	Start    string
	Datetime string
	Clock    string
}

// Days groups the commits of one page by committer day in UTC, keyed by commit ID. The first commit of a page
// always starts a day, so a day continued from the previous page repeats its heading.
func Days(commits []*git.Commit) map[string]Day {
	out := make(map[string]Day, len(commits))
	prev := ""
	for _, c := range commits {
		when := c.Committer.When.UTC()
		d := Day{Datetime: when.Format(time.RFC3339), Clock: when.Format("15:04") + " UTC"}
		if day := when.Format(dayLayout); day != prev {
			d.Start, prev = day, day
		}
		out[c.ID.String()] = d
	}
	return out
}

// FileCommitsCount counts the commits of a file, limited to the date range when one is given (empty since and until
// mean no range, the base count).
func FileCommitsCount(ctx context.Context, repo git.RepositoryFacade, revision, file, since, until string) (int64, error) {
	if since == "" && until == "" {
		return git.FileCommitsCount(ctx, repo, revision, file)
	}
	return git.CommitsCount(ctx, repo, git.CommitsCountOptions{Revision: []string{revision}, RelPath: []string{file}, Since: since, Until: until})
}
