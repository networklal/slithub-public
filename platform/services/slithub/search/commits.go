// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package search

import (
	"bufio"
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unit"
	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/log"
)

// CommitQuery is a commit search text: message words (SA-20), scope tokens (SA-23) and qualifiers (SA-19).
type CommitQuery struct {
	Words         []string
	Tokens        ScopeTokens
	After, Before string // as the base search passes them to git
	filters       commitFilters
}

// ParseCommitQuery reads a commit search text.
func ParseCommitQuery(text string) (q CommitQuery) {
	for _, w := range strings.Fields(text) {
		key, value, ok := strings.Cut(w, ":")
		key = strings.ToLower(key)
		if ok && value != "" {
			switch {
			case key == "after":
				q.After = value
				continue
			case key == "before":
				q.Before = value
				continue
			case q.filters.add(key, value):
				continue
			}
		}
		var into *[]string
		switch key {
		case "repo":
			into = &q.Tokens.Repos
		case "user":
			into = &q.Tokens.Users
		case "org":
			into = &q.Tokens.Orgs
		}
		if ok && value != "" && into != nil {
			*into = append(*into, value)
		} else {
			q.Words = append(q.Words, strings.ToLower(w))
		}
	}
	return q
}

// commit is one record of the log.
type commit struct {
	id, title, author string
	when              int64
}

func (q CommitQuery) match(f []string) bool {
	message := strings.ToLower(f[9])
	for _, w := range q.Words {
		isID := len(w) >= 7 && strings.HasPrefix(f[0], w) // a commit ID among the words still finds the commit
		if !strings.Contains(message, w) && !isID {
			return false
		}
	}
	return q.filters.matchFields(f)
}

func parseUnix(s string) int64 {
	n, _ := strconv.ParseInt(s, 10, 64)
	return n
}

// logFields are the record fields of the log, NUL separated; a message cannot hold a NUL (-z ends each record).
const logFields = "%H%x00%P%x00%T%x00%an%x00%ae%x00%at%x00%cn%x00%ce%x00%ct%x00%B"

const fieldCount = 10

// maxCommitField bounds a log field held in memory (A-50, R9): a word behind the first 1 MiB of a message is not found.
const maxCommitField = 1 << 20

// maxCommitKept bounds the title and the author name kept of each match (A-50, R9).
const maxCommitKept = 1024

// readField returns the next NUL-terminated field without the NUL, cut at maxCommitField; the rest is read and dropped.
func readField(rd *bufio.Reader) (string, error) {
	var field strings.Builder
	for {
		chunk, err := rd.ReadSlice(0)
		if err == nil {
			chunk = chunk[:len(chunk)-1]
		}
		field.Write(chunk[:min(len(chunk), maxCommitField-field.Len())])
		if !errors.Is(err, bufio.ErrBufferFull) {
			return field.String(), err
		}
	}
}

// keptText cuts s at maxCommitKept bytes and full UTF-8 characters; the copy frees the long field.
func keptText(s string) string {
	return strings.Clone(strings.ToValidUTF8(s[:min(len(s), maxCommitKept)], ""))
}

// commitLog builds the git log of one ref. No query value is on the command line (SEC-31).
func commitLog(ref string, allRefs bool, scan int, q CommitQuery) *gitcmd.Command {
	cmd := gitcmd.NewCommand("log", "-z").AddOptionFormat("--format=%s", logFields)
	if scan > 0 {
		cmd.AddOptionFormat("--max-count=%s", strconv.Itoa(scan+1))
	}
	// the only query values on the command line, each joined to its option (A-414 16)
	if q.After != "" {
		cmd.AddOptionFormat("--after=%s", q.After)
	}
	if q.Before != "" {
		cmd.AddOptionFormat("--before=%s", q.Before)
	}
	if allRefs {
		return cmd.AddArguments("--all")
	}
	return cmd.AddDynamicArguments(ref).AddDashesAndList()
}

// scanCommits reads the log until limit matches, or scan commits when scan is above 0; partial tells that scan or the
// deadline cut the history.
func scanCommits(ctx context.Context, repo git.RepositoryFacade, ref string, allRefs bool, q CommitQuery, limit, scan int) (found []commit, partial bool, err error) {
	cmd := commitLog(ref, allRefs, scan, q)
	stdout, closeStdout := cmd.MakeStdoutPipe()
	defer closeStdout()
	runErr := cmd.WithRepo(repo).WithPipelineFunc(func(c gitcmd.Context) error {
		rd := bufio.NewReader(stdout)
		var f [fieldCount]string
		for read := 0; ; read++ {
			for i := range f {
				s, err := readField(rd)
				if err != nil {
					return nil // the end of the log
				}
				f[i] = s
			}
			if scan > 0 && read == scan {
				partial = true
				return c.CancelPipeline(nil)
			}
			if !q.match(f[:]) {
				continue
			}
			title, _, _ := strings.Cut(f[9], "\n") // only the first line is shown
			found = append(found, commit{id: f[0], title: keptText(title), author: keptText(f[3]), when: parseUnix(f[8])})
			if len(found) >= limit {
				return c.CancelPipeline(nil)
			}
		}
	}).RunWithStderr(ctx)
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return found, true, nil
	case runErr == nil, errors.Is(runErr, context.Canceled), gitcmd.IsErrorExitCode(runErr, -1) && runErr.Stderr() == "":
		return found, partial, nil
	}
	return nil, false, runErr
}

func commits(ctx context.Context, r *Request, page int) (result, error) {
	var out result
	q := ParseCommitQuery(r.Text)
	cond := RepoCond(r.Scope, r.Doer, unit.TypeCode)
	if r.Scope.Kind == Instance && q.Tokens.empty() {
		return result{refused: true, notices: []Notice{{NoticeNeedScope, 0}}}, nil
	}
	narrow, err := q.Tokens.cond(ctx)
	if err != nil {
		return out, err
	}
	if narrow != nil {
		cond = cond.And(narrow)
	}
	if err := q.filters.resolveLogins(ctx); err != nil {
		return out, err
	}
	var repos repo_model.RepositoryList
	if err := db.GetEngine(ctx).Where(cond).OrderBy("`repository`.updated_unix DESC, `repository`.id DESC").
		Limit(maxCommitRepos + 1).Find(&repos); err != nil {
		return out, err
	}
	if len(repos) > maxCommitRepos {
		repos = repos[:maxCommitRepos]
		out.notices = append(out.notices, Notice{NoticeCapped, int64(maxCommitRepos)})
	}

	deadline, cancel := context.WithTimeout(ctx, commitScanTimeout)
	defer cancel()
	type hit struct {
		commit
		repo *repo_model.Repository
	}
	var hits []hit
	partial := false
	for _, repo := range repos {
		if deadline.Err() != nil {
			partial = true
			break
		}
		if ok, err := q.filters.visible(ctx, repo); err != nil {
			return out, err
		} else if !ok {
			continue
		}
		gitRepo, head, err := openBranch(deadline, repo.CodeStorageRepo(), repo.DefaultBranch, repo.IsEmpty)
		if err != nil {
			if r.Scope.Kind == Repo {
				return out, err
			}
			log.Error("slithub search: the commits of repository %d: %v", repo.ID, err)
			continue // one broken repository does not break the fan-out
		} else if head == nil {
			continue
		}
		gitRepo.Close()
		found, cut, err := scanCommits(deadline, repo.CodeStorageRepo(), head.ID.String(), false, q, maxCommitResults, maxCommitScan)
		if err != nil {
			return out, err
		}
		partial = partial || cut
		for _, c := range found {
			hits = append(hits, hit{c, repo})
		}
	}
	if partial {
		out.notices = append(out.notices, Notice{NoticePartial, 0})
	}
	slices.SortStableFunc(hits, func(a, b hit) int { return time.Unix(b.when, 0).Compare(time.Unix(a.when, 0)) })
	hits = hits[:min(len(hits), maxCommitResults)]
	out.total = int64(len(hits))
	for _, h := range pageOf(hits, page) {
		meta := h.id[:10] + " " + h.author
		if r.Scope.Kind != Repo {
			meta = h.repo.OwnerName + "/" + h.repo.Name + " " + meta
		}
		out.items = append(out.items, Item{Title: snippet(h.title), URL: h.repo.Link() + "/commit/" + h.id, Meta: meta})
	}
	return out, nil
}

// SearchRepoCommits is the qualifier search of one repository's commit page (hook 2): the whole history of the page
// ref, or every ref, as the base search reads it.
func SearchRepoCommits(ctx context.Context, repo *repo_model.Repository, gitRepo *git.Repository, ref string, allRefs bool, text string) ([]*git.Commit, error) {
	q := ParseCommitQuery(text)
	// one repository: a scope token is a message word here, so it never widens the search
	for key, values := range map[string][]string{"repo:": q.Tokens.Repos, "user:": q.Tokens.Users, "org:": q.Tokens.Orgs} {
		for _, v := range values {
			q.Words = append(q.Words, key+strings.ToLower(v))
		}
	}
	if ok, err := q.filters.visible(ctx, repo); err != nil || !ok {
		return nil, err
	}
	if err := q.filters.resolveLogins(ctx); err != nil {
		return nil, err
	}
	found, _, err := scanCommits(ctx, repo.CodeStorageRepo(), ref, allRefs, q, maxCommitResults, 0)
	if err != nil {
		return nil, err
	}
	commits := make([]*git.Commit, 0, len(found))
	for _, c := range found {
		commit, err := gitRepo.GetCommit(ctx, c.id)
		if err != nil {
			return nil, err
		}
		commits = append(commits, commit)
	}
	return commits, nil
}
