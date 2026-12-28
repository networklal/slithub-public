// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package reviewer

import (
	"context"
	"sort"
	"strconv"
	"strings"
	"time"

	issues_model "gitea.dev/models/issues"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/log"
)

// Internal robustness bounds (A-50, R9): no BRD row or operator sets them.
const (
	maxSuggestFiles  = 20              // files of the diff read for blame
	maxSuggestRanges = 50              // touched line ranges blamed per file
	maxSuggested     = 5               // users suggested
	suggestTimeout   = 3 * time.Second // all git work of one suggestion
)

type lineRange struct{ start, n int }

// Suggest names the candidates who last changed the lines the change request touches (D4, R-2), best first.
// Suggestions are advice, not a gate: a timeout or git error returns none.
func Suggest(ctx context.Context, gitRepo *git.Repository, pr *issues_model.PullRequest, candidates []*user_model.User) ([]int64, error) {
	if gitRepo == nil || pr == nil || pr.MergeBase == "" || len(candidates) == 0 {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, suggestTimeout)
	defer cancel()
	if ctx.Err() != nil {
		return nil, nil
	}
	ids, err := suggest(ctx, gitRepo, pr, candidates)
	if err != nil {
		log.Warn("reviewer suggestions for PR %d: %v", pr.ID, err)
		return nil, nil
	}
	return ids, nil
}

func suggest(ctx context.Context, gitRepo *git.Repository, pr *issues_model.PullRequest, candidates []*user_model.User) ([]int64, error) {
	// Names first, so the -U0 output read into memory covers at most maxSuggestFiles files.
	names, _, runErr := gitcmd.NewCommand("diff", "--name-only", "-z", "--no-renames", "--no-ext-diff").
		AddDynamicArguments(pr.MergeBase, pr.GetGitHeadRefName()).WithRepo(gitRepo).RunStdString(ctx)
	if runErr != nil {
		return nil, runErr
	}
	if names == "" {
		return nil, nil // nothing changed: git refuses an empty pathspec
	}
	paths := strings.Split(strings.TrimRight(names, "\x00"), "\x00")
	if len(paths) > maxSuggestFiles {
		paths = paths[:maxSuggestFiles]
	}
	for i, p := range paths {
		paths[i] = ":(literal)" + p // a file named "*" or ":(glob)x" is a path, not a pattern
	}
	out, _, runErr := gitcmd.NewCommand("diff", "-U0", "--no-renames", "--no-color", "--no-ext-diff").
		AddDynamicArguments(pr.MergeBase, pr.GetGitHeadRefName()).AddDashesAndList(paths...).WithRepo(gitRepo).RunStdString(ctx)
	if runErr != nil {
		return nil, runErr
	}
	files, order := parseTouched(out)
	byMail := map[string]*mailStat{}
	for _, path := range order {
		if len(files[path]) == 0 {
			continue
		}
		cmd := gitcmd.NewCommand("blame", "--porcelain")
		for _, r := range files[path] {
			cmd.AddOptionFormat("-L%d,+%d", r.start, r.n)
		}
		blame, _, blameErr := cmd.AddDynamicArguments(pr.MergeBase).AddDashesAndList(path).WithRepo(gitRepo).RunStdString(ctx)
		if blameErr != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue // one unreadable file does not hide the others
		}
		parseBlame(blame, byMail)
	}
	if len(byMail) == 0 {
		return nil, nil
	}
	mails := make([]string, 0, len(byMail))
	for m := range byMail {
		mails = append(mails, m)
	}
	userMap, err := user_model.GetUsersByEmails(ctx, mails)
	if err != nil {
		return nil, err
	}
	allowed := make(map[int64]bool, len(candidates))
	for _, c := range candidates {
		allowed[c.ID] = true
	}
	perUser := map[int64]*mailStat{}
	for m, st := range byMail {
		u := userMap.GetByEmail(m)
		if u == nil || !allowed[u.ID] {
			continue
		}
		p := perUser[u.ID]
		if p == nil {
			p = &mailStat{}
			perUser[u.ID] = p
		}
		p.lines += st.lines
		p.last = max(p.last, st.last)
	}
	ids := make([]int64, 0, len(perUser))
	for id := range perUser {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		a, b := perUser[ids[i]], perUser[ids[j]]
		if a.lines != b.lines {
			return a.lines > b.lines
		}
		if a.last != b.last {
			return a.last > b.last
		}
		return ids[i] < ids[j]
	})
	if len(ids) > maxSuggested {
		ids = ids[:maxSuggested]
	}
	return ids, nil
}

type mailStat struct {
	lines int
	last  int64
}

// parseBlame adds the lines of a git blame --porcelain output to byMail, per author e-mail.
func parseBlame(out string, byMail map[string]*mailStat) {
	type info struct {
		mail string
		time int64
	}
	commits := map[string]*info{}
	counts := map[string]int{}
	cur := ""
	for _, line := range strings.Split(out, "\n") {
		switch {
		case strings.HasPrefix(line, "\t"):
			counts[cur]++
		case strings.HasPrefix(line, "author-mail "):
			commits[cur].mail = strings.Trim(strings.TrimPrefix(line, "author-mail "), "<>")
		case strings.HasPrefix(line, "author-time "):
			commits[cur].time, _ = strconv.ParseInt(strings.TrimPrefix(line, "author-time "), 10, 64)
		default:
			if f := strings.Fields(line); len(f) >= 3 && len(f[0]) >= 40 {
				if _, err := strconv.Atoi(f[1]); err == nil {
					cur = f[0]
					if commits[cur] == nil {
						commits[cur] = &info{}
					}
				}
			}
		}
	}
	for sha, n := range counts {
		c := commits[sha]
		if c == nil || c.mail == "" {
			continue
		}
		st := byMail[c.mail]
		if st == nil {
			st = &mailStat{}
			byMail[c.mail] = st
		}
		st.lines += n
		st.last = max(st.last, c.time)
	}
}

// parseTouched reads the old-side line ranges per old file path from a -U0 diff; files with no old side are skipped.
// shortcut: quoted paths (special characters) are skipped, upgrade with -z name lists if they matter.
func parseTouched(diff string) (map[string][]lineRange, []string) {
	res := map[string][]lineRange{}
	var order []string
	cur := ""
	inHeader := false // a "--- " line is a file header only between "diff --git" and the first hunk
	for _, line := range strings.Split(diff, "\n") {
		switch {
		case strings.HasPrefix(line, "diff --git "):
			inHeader, cur = true, ""
		case inHeader && strings.HasPrefix(line, "--- "):
			p := strings.TrimSuffix(strings.TrimPrefix(line, "--- "), "\t")
			cur = ""
			if strings.HasPrefix(p, "a/") {
				cur = strings.TrimPrefix(p, "a/")
				if _, ok := res[cur]; !ok {
					if len(order) >= maxSuggestFiles {
						cur = ""
						continue
					}
					res[cur] = nil
					order = append(order, cur)
				}
			}
		case strings.HasPrefix(line, "@@ "):
			inHeader = false
			a, b, ok := parseHunkOld(line)
			if cur == "" || !ok || len(res[cur]) >= maxSuggestRanges {
				continue
			}
			switch {
			case b > 0:
				res[cur] = append(res[cur], lineRange{a, b})
			case a > 0:
				res[cur] = append(res[cur], lineRange{a, 1}) // pure insertion: the line it follows
			}
		}
	}
	return res, order
}

func parseHunkOld(line string) (a, b int, ok bool) {
	f := strings.Fields(line) // @@ -a,b +c,d @@
	if len(f) < 3 || !strings.HasPrefix(f[1], "-") {
		return 0, 0, false
	}
	s, c, hasCount := strings.Cut(f[1][1:], ",")
	a, err := strconv.Atoi(s)
	if err != nil {
		return 0, 0, false
	}
	b = 1
	if hasCount {
		if b, err = strconv.Atoi(c); err != nil {
			return 0, 0, false
		}
	}
	return a, b, true
}
