// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package snippet

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	snippet_model "gitea.dev/models/slithub/snippet"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/git/gitrepo"
	"gitea.dev/modules/setting"
)

// Robustness caps of the pages (R9, A-50), not reference values: a snippet repository is pushed by its user.
const (
	maxShownFiles = 100     // blobs shown on the snippet page
	maxShownBytes = 1 << 20 // the largest blob read for the page
	maxDiffBytes  = 4 << 20 // the largest patch shown for one commit

	maxDiffBlobBytes = 32 << 20 // git show loads an added or deleted file whole: no diff beside a larger one
	// rev-list keeps the parent list of every commit it walks past, and a commit may name one parent any number of times
	maxCommitBytes = 256 << 20 // the sum of all commit objects above which there is no history

	maxCountedEntries = 10000 // tree entries read for one page; a few objects can name billions of files
	maxPathBytes      = 4096  // the longest path kept; a longer file is only counted
	maxFieldBytes     = 800   // the most kept of a commit's author or subject
	maxDiffParents    = 8     // parents of a merge whose diff is still shown
	treeMetaBytes     = 128   // "mode type id size<TAB>" before the path of a tree record

	// snippetGitTimeout bounds one Git read of a pushed repository (as grepSearchTimeout of modules/git).
	snippetGitTimeout = 30 * time.Second
	// snippetForkTimeout bounds the history copy of a fork, which runs inside the database transaction.
	snippetForkTimeout = 5 * time.Minute
)

const (
	allocLimit = "64m" // must stay above maxDiffBlobBytes, or show refuses a diffed file
	// log keeps every parent it parses, message included: a lower limit bounds the sum for one history page
	logAllocLimit = "4m"

	mainRef        = "refs/heads/" + snippet_model.Branch
	diffTruncated  = "\nDiff truncated"
	binarySniffLen = 8000
)

var commitIDRe = regexp.MustCompile(`^[0-9a-f]{7,64}$`)

// initRepo makes the bare repository of a snippet: HEAD on main, and main can be neither deleted nor rewritten
// (RS-31).
func initRepo(ctx context.Context, repo gitrepo.RepositoryFacade) error {
	if err := git.InitRepositoryLocal(ctx, gitrepo.RepoLocalPath(repo), true, "sha1"); err != nil {
		return err
	}
	for _, cmd := range []*gitcmd.Command{
		gitcmd.NewCommand("symbolic-ref", "HEAD").AddDynamicArguments(mainRef),
		gitcmd.NewCommand("config", "receive.denyDeletes", "true"),
		gitcmd.NewCommand("config", "receive.denyNonFastForwards", "true"),
	} {
		if _, _, err := cmd.WithRepo(repo).RunStdString(ctx); err != nil {
			return err
		}
	}
	return nil
}

// firstCommit writes content as the single file of the first commit, with plumbing only, and returns its ID.
func firstCommit(ctx context.Context, repo gitrepo.RepositoryFacade, sig *git.Signature, name, content string) (string, error) {
	blob, _, err := gitcmd.NewCommand("hash-object", "-w", "--stdin").WithRepo(repo).WithStdinBytes([]byte(content)).RunStdString(ctx)
	if err != nil {
		return "", err
	}
	// name matched fileNameRe: it holds no tab, newline or slash
	tree, _, err := gitcmd.NewCommand("mktree").WithRepo(repo).
		WithStdinBytes([]byte("100644 blob " + strings.TrimSpace(blob) + "\t" + name + "\n")).RunStdString(ctx)
	if err != nil {
		return "", err
	}
	env := append(os.Environ(),
		"GIT_AUTHOR_NAME="+sig.Name, "GIT_AUTHOR_EMAIL="+sig.Email,
		"GIT_COMMITTER_NAME="+sig.Name, "GIT_COMMITTER_EMAIL="+sig.Email)
	commit, _, err := gitcmd.NewCommand("commit-tree", "-m", "Create snippet").AddDynamicArguments(strings.TrimSpace(tree)).
		WithRepo(repo).WithEnv(env).RunStdString(ctx)
	if err != nil {
		return "", err
	}
	commit = strings.TrimSpace(commit)
	_, _, err = gitcmd.NewCommand("update-ref").AddDynamicArguments(mainRef, commit).WithRepo(repo).RunStdString(ctx)
	if err != nil {
		return "", err
	}
	return commit, nil
}

// fetchBranch copies the branch of src, with its history and nothing else, into repo.
func fetchBranch(ctx context.Context, repo, src gitrepo.RepositoryFacade) error {
	_, _, err := gitcmd.NewCommand("fetch", "--quiet", "--no-tags").AddDynamicArguments(gitrepo.RepoLocalPath(src), "+"+mainRef+":"+mainRef).
		WithRepo(repo).WithTimeout(snippetForkTimeout).RunStdString(ctx)
	return err
}

// gitAllocEnv caps one allocation of Git, which loads a pushed commit, and the base of a pushed delta, whole.
// GIT_ALLOC_LIMIT is not in Git's manual (TestHugeCommitAndMailmap proves it).
func gitAllocEnv(limit string) []string {
	return append(os.Environ(), "GIT_ALLOC_LIMIT="+limit)
}

// readGit runs cmd in repo within snippetGitTimeout and hands its output to read; stop kills Git, which is not an
// error.
func readGit(ctx context.Context, repo gitrepo.RepositoryFacade, limit string, cmd *gitcmd.Command, read func(io.Reader) (stop bool, err error)) error {
	stdout, closeStdout := cmd.MakeStdoutPipe()
	defer closeStdout()
	return cmd.WithRepo(repo).WithEnv(gitAllocEnv(limit)).WithTimeout(snippetGitTimeout).WithPipelineFunc(func(c gitcmd.Context) error {
		stop, err := read(stdout)
		if stop || err != nil {
			return c.CancelPipeline(err)
		}
		return nil
	}).RunWithStderr(ctx)
}

// readRecord returns the next NUL-terminated record, cut at the buffer size of rd; the rest of a longer one is
// read and dropped.
func readRecord(rd *bufio.Reader) (string, error) {
	chunk, err := rd.ReadSlice(0)
	record := string(bytes.TrimSuffix(chunk, []byte{0}))
	for errors.Is(err, bufio.ErrBufferFull) {
		_, err = rd.ReadSlice(0)
	}
	return record, err
}

// File is one file of the branch as the page shows it: Content, or the reason it is not shown.
type File struct {
	Path     string
	Content  string
	Binary   bool
	TooLarge bool
}

type treeEntry struct {
	id, path string
	size     int64
}

// listTree reads the tree of rev, which a user pushed, up to maxCountedEntries records: the first maxShownFiles
// blobs are kept and the other blobs counted in more. capped means the tree holds further records; huge that a blob
// of the records read is over maxDiffBlobBytes.
func listTree(ctx context.Context, repo gitrepo.RepositoryFacade, rev string) (list []treeEntry, more int, capped, huge bool, err error) {
	cmd := gitcmd.NewCommand("ls-tree", "-r", "-l", "-z").AddDynamicArguments(rev)
	err = readGit(ctx, repo, allocLimit, cmd, func(out io.Reader) (bool, error) {
		rd := bufio.NewReaderSize(out, maxPathBytes+treeMetaBytes)
		for range maxCountedEntries {
			record, err := readRecord(rd)
			if errors.Is(err, io.EOF) {
				return false, nil
			} else if err != nil {
				return false, err
			}
			meta, path, _ := strings.Cut(record, "\t")
			fields := strings.Fields(meta) // mode type id size
			if len(fields) != 4 || fields[1] != "blob" {
				continue
			}
			size, err := strconv.ParseInt(fields[3], 10, 64)
			if err != nil {
				return false, err
			}
			huge = huge || size > maxDiffBlobBytes
			if len(list) == maxShownFiles || len(path) > maxPathBytes {
				more++
				continue
			}
			list = append(list, treeEntry{id: fields[2], path: path, size: size})
		}
		if _, err := rd.Peek(1); !errors.Is(err, io.EOF) {
			capped = true
			return true, err
		}
		return false, nil
	})
	return list, more, capped, huge, err
}

// Files returns the files of the branch, the number of files left out and whether the tree holds records past the
// ones counted. The tree is untrusted: blobs only.
func Files(ctx context.Context, doer *user_model.User, s *snippet_model.Snippet) ([]*File, int, bool, error) {
	if _, err := authorize(ctx, doer, s); err != nil {
		return nil, 0, false, err
	}
	ctx, cancel := context.WithTimeout(ctx, snippetGitTimeout) // one bound for every Git read of the page
	defer cancel()
	repo := snippet_model.StorageRepo(s.ID)
	list, more, capped, _, err := listTree(ctx, repo, mainRef)
	if err != nil {
		return nil, 0, false, err
	}
	files := make([]*File, 0, len(list))
	for _, e := range list {
		f := &File{Path: e.path, TooLarge: e.size > maxShownBytes}
		if !f.TooLarge {
			content, _, err := gitcmd.NewCommand("cat-file", "blob").AddDynamicArguments(e.id).
				WithRepo(repo).WithEnv(gitAllocEnv(allocLimit)).RunStdBytes(ctx)
			if err != nil {
				return nil, 0, false, err
			}
			if f.Binary = bytes.IndexByte(content[:min(len(content), binarySniffLen)], 0) >= 0; !f.Binary {
				f.Content = string(content)
			}
		}
		files = append(files, f)
	}
	return files, more, capped, nil
}

// Commit is one history entry.
type Commit struct {
	ID      string
	Author  string
	Date    time.Time
	Subject string
}

// checkCommitBytes fails when the commit objects of repo sum above maxCommitBytes; only object headers are read.
func checkCommitBytes(ctx context.Context, repo gitrepo.RepositoryFacade) error {
	var total int64
	cmd := gitcmd.NewCommand("cat-file", "--batch-all-objects", "--unordered", "--batch-check=%(objecttype) %(objectsize)")
	return readGit(ctx, repo, allocLimit, cmd, func(out io.Reader) (bool, error) {
		lines := bufio.NewScanner(out)
		for lines.Scan() {
			kind, size, _ := strings.Cut(lines.Text(), " ")
			if kind != "commit" {
				continue
			}
			n, err := strconv.ParseInt(size, 10, 64)
			if err != nil {
				return false, err
			}
			if total += n; total > maxCommitBytes {
				return true, errors.New("snippet commit objects are too large")
			}
		}
		return false, lines.Err()
	})
}

// History returns one page of the commits of the branch, newest first, and their total (D8).
func History(ctx context.Context, doer *user_model.User, s *snippet_model.Snippet, page int) ([]*Commit, int64, error) {
	if _, err := authorize(ctx, doer, s); err != nil {
		return nil, 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, snippetGitTimeout) // one bound for every Git read of the page
	defer cancel()
	repo := snippet_model.StorageRepo(s.ID)
	if err := checkCommitBytes(ctx, repo); err != nil {
		return nil, 0, err
	}
	out, _, runErr := gitcmd.NewCommand("rev-list", "--count").AddDynamicArguments(mainRef).WithRepo(repo).WithEnv(gitAllocEnv(allocLimit)).WithTimeout(snippetGitTimeout).RunStdString(ctx)
	if runErr != nil {
		return nil, 0, runErr
	}
	total, err := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
	if err != nil {
		return nil, 0, err
	}
	size := setting.Git.CommitsRangeSize
	// one log from the branch would hold every commit it walks past: rev-list, which keeps no message, names the page
	ids, _, runErr := gitcmd.NewCommand("rev-list").
		AddOptionFormat("--skip=%d", (max(page, 1)-1)*size).AddOptionFormat("--max-count=%d", size).
		AddDynamicArguments(mainRef).WithRepo(repo).WithEnv(gitAllocEnv(allocLimit)).WithTimeout(snippetGitTimeout).RunStdString(ctx)
	if runErr != nil {
		return nil, 0, runErr
	}
	if ids == "" {
		return nil, total, nil // log without a revision lists HEAD
	}
	// the fields of a pushed commit have no length limit, so the output is read field by field
	cmd := gitcmd.NewCommand("log", "--no-walk=unsorted", "--no-mailmap", "-z", "--format=%H%x00%an%x00%aI%x00%s").
		AddDynamicArguments(strings.Fields(ids)...)
	var commits []*Commit
	err = readGit(ctx, repo, logAllocLimit, cmd, func(out io.Reader) (bool, error) {
		rd := bufio.NewReaderSize(out, maxFieldBytes)
		var fields []string
		for {
			field, err := readRecord(rd)
			if errors.Is(err, io.EOF) {
				return false, nil
			} else if err != nil {
				return false, err
			}
			if fields = append(fields, strings.ToValidUTF8(field, "")); len(fields) < 4 {
				continue
			}
			date, err := time.Parse(time.RFC3339, fields[2])
			if err != nil {
				date = time.Time{} // a pushed commit may carry any date
			}
			commits = append(commits, &Commit{ID: fields[0], Author: fields[1], Date: date, Subject: fields[3]})
			fields = fields[:0]
		}
	})
	if err != nil {
		return nil, 0, err
	}
	return commits, total, nil
}

// resolveCommit returns the full ID of the object sha names, and Git's stderr. --quiet matters: for an ambiguous ID
// Git otherwise loads every candidate and prints its subject, which the server would buffer whole.
func resolveCommit(ctx context.Context, repo gitrepo.RepositoryFacade, sha string) (string, string, error) {
	full, stderr, err := gitcmd.NewCommand("rev-parse", "--verify", "--quiet").AddDynamicArguments(sha).
		WithRepo(repo).WithEnv(gitAllocEnv(allocLimit)).RunStdString(ctx)
	if err != nil {
		return "", stderr, ErrNotFound
	}
	return strings.TrimSpace(full), stderr, nil
}

// CommitDiff returns the patch of one commit; an ID that names no commit is ErrNotFound (D8).
func CommitDiff(ctx context.Context, doer *user_model.User, s *snippet_model.Snippet, sha string) (string, error) {
	if _, err := authorize(ctx, doer, s); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, snippetGitTimeout) // one bound for every Git read of the page
	defer cancel()
	if !commitIDRe.MatchString(sha) {
		return "", ErrNotFound
	}
	repo := snippet_model.StorageRepo(s.ID)
	sha, _, err := resolveCommit(ctx, repo, sha)
	if err != nil {
		return "", err
	}
	kind, _, err := gitcmd.NewCommand("cat-file", "-t").AddDynamicArguments(sha).WithRepo(repo).WithEnv(gitAllocEnv(allocLimit)).RunStdString(ctx)
	if err != nil || strings.TrimSpace(kind) != "commit" {
		return "", ErrNotFound
	}
	// git show queues every changed file before its first byte, so a commit over a tree past the cap is not diffed
	// Git keeps repeated parents and a pushed commit may name any number of them: the list is read up to a limit
	const parentBytes = (maxDiffParents + 2) * 65
	var out []byte
	if err := readGit(ctx, repo, allocLimit, gitcmd.NewCommand("rev-list", "--parents", "--no-walk").AddDynamicArguments(sha), func(r io.Reader) (stop bool, err error) {
		out, err = io.ReadAll(io.LimitReader(r, parentBytes))
		return len(out) == parentBytes, err
	}); err != nil {
		return "", err
	}
	if len(out) == parentBytes {
		return diffTruncated, nil
	}
	revs := strings.Fields(string(out)) // the commit and its parents
	if len(revs) > 1+maxDiffParents {
		return diffTruncated, nil
	}
	for i, rev := range revs {
		// --first-parent compares the commit with revs[1] only, so a huge file of a later parent is never loaded
		if _, _, capped, huge, err := listTree(ctx, repo, rev); err != nil {
			return "", err
		} else if capped || huge && i < 2 {
			return diffTruncated, nil
		}
	}
	// No text, rename or combined diff of a file over maxShownBytes. The threshold spares the load only when both sides
	// are regular files over it; an added, deleted or symlinked one is bounded by maxDiffBlobBytes above.
	cmd := gitcmd.NewCommand("show", "--no-mailmap", "-m", "--first-parent", "--no-renames", "--no-color", "--no-ext-diff", "--no-textconv", "--format=", "--patch").
		AddConfig("core.bigFileThreshold", "1m").AddDynamicArguments(sha)
	var patch []byte
	if err := readGit(ctx, repo, allocLimit, cmd, func(r io.Reader) (stop bool, err error) {
		patch, err = io.ReadAll(io.LimitReader(r, maxDiffBytes+1))
		return len(patch) > maxDiffBytes, err
	}); err != nil {
		return "", err
	}
	if len(patch) > maxDiffBytes {
		return string(patch[:maxDiffBytes]) + diffTruncated, nil
	}
	return string(patch), nil
}
