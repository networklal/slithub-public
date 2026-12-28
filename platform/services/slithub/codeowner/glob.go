// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package codeowner

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	issues_model "gitea.dev/models/issues"
)

// Glob syntax of a CODEOWNERS file (BR-REPO-06-015 Rule 2), opted into by its first line.

var globMarker = regexp.MustCompile(`(?i)^\s*#\s*syntax\s*:\s*glob\s*$`)

func isGlob(content string) bool {
	first, _, _ := strings.Cut(content, "\n")
	return globMarker.MatchString(strings.TrimPrefix(strings.TrimSuffix(first, "\r"), "\ufeff"))
}

// globToRegexp translates one pattern (its "!" removed). A leading "/" anchors at the root, else any depth; a
// trailing "/" is a directory; a matched directory owns what is below it. The result needs regexp2.Singleline,
// because a path may hold a line feed.
func globToRegexp(p string) (string, error) {
	rest, anchored := strings.CutPrefix(p, "/")
	rest, dir := strings.CutSuffix(rest, "/")
	if rest == "" {
		return "", errors.New("empty pattern")
	}
	// repeated "**" segments and "*" runs collapse: nested optional groups backtrack exponentially
	segs := slices.CompactFunc(strings.Split(rest, "/"), func(a, b string) bool { return a == "**" && b == "**" })
	var out strings.Builder
	out.WriteString("^")
	if !anchored {
		out.WriteString("(?:.*/)?")
	}
	for i, seg := range segs {
		last := i == len(segs)-1
		if seg == "**" {
			if last {
				out.WriteString(".*")
			} else {
				out.WriteString("(?:.*/)?")
			}
			continue
		}
		star := false
		for _, r := range seg {
			switch r {
			case '*':
				if !star {
					out.WriteString("[^/]*")
				}
			case '?':
				out.WriteString("[^/]")
			default:
				out.WriteString(regexp.QuoteMeta(string(r)))
			}
			star = r == '*'
		}
		if !last {
			out.WriteString("/")
		}
	}
	if dir {
		out.WriteString(`/.*\z`)
	} else {
		out.WriteString(`(?:/.*)?\z`)
	}
	return out.String(), nil
}

// Lint warns about patterns and files that own nothing. It tokenizes without a budget: call it only after Parse
// accepted the content.
func Lint(content string) []string {
	glob := isGlob(content)
	var warnings []string
	rules, negated := 0, 0
	for i, line := range strings.Split(content, "\n") {
		if glob && i == 0 {
			continue
		}
		tokens := issues_model.TokenizeCodeOwnersLine(line)
		if len(tokens) < 2 {
			continue
		}
		rules++
		if strings.HasPrefix(tokens[0], "!") {
			negated++
		}
		if !glob && strings.HasSuffix(tokens[0], "/") {
			warnings = append(warnings, fmt.Sprintf(`Line: %d: pattern ends in "/" and owns no file in regular-expression syntax; write %s.* or put "# syntax: glob" on the first line`, i+1, tokens[0]))
		}
	}
	if rules > 0 && negated == rules {
		warnings = append(warnings, `CODEOWNERS has only "!" lines and owns no path`)
	}
	return warnings
}
