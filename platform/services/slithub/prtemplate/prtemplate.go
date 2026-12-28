// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package prtemplate reads the change request description templates and fills their variables
// (BR-CR-01-007, W18-CR01b D2, D3).
package prtemplate

import (
	"context"
	"errors"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	issue_template "gitea.dev/modules/issue/template"
	"gitea.dev/modules/references"
	"gitea.dev/modules/slithub/registry"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
)

// maxTemplatesPerDir bounds the files listed per template folder (SEC-05, A-50: no operator sets it).
const maxTemplatesPerDir = 50

// maxFilledText bounds the text that substitution may grow to (SEC-05, A-50).
const maxFilledText = 1 << 20

// maxScannedMessage is the longest commit message read for closing references (SEC-05, A-50).
const maxScannedMessage = 16 << 10

// BaseCandidates are the single default template files, in the order they are tried.
var BaseCandidates = []string{
	"PULL_REQUEST_TEMPLATE.md",
	"PULL_REQUEST_TEMPLATE.yaml",
	"PULL_REQUEST_TEMPLATE.yml",
	"pull_request_template.md",
	"pull_request_template.yaml",
	"pull_request_template.yml",
	".gitea/PULL_REQUEST_TEMPLATE.md",
	".gitea/PULL_REQUEST_TEMPLATE.yaml",
	".gitea/PULL_REQUEST_TEMPLATE.yml",
	".gitea/pull_request_template.md",
	".gitea/pull_request_template.yaml",
	".gitea/pull_request_template.yml",
	".github/PULL_REQUEST_TEMPLATE.md",
	".github/PULL_REQUEST_TEMPLATE.yaml",
	".github/PULL_REQUEST_TEMPLATE.yml",
	".github/pull_request_template.md",
	".github/pull_request_template.yaml",
	".github/pull_request_template.yml",
}

var folders = []string{
	".gitea/PULL_REQUEST_TEMPLATE", ".gitea/pull_request_template",
	".github/PULL_REQUEST_TEMPLATE", ".github/pull_request_template",
	"PULL_REQUEST_TEMPLATE", "pull_request_template",
}

// Entry is one Markdown file of a template folder; Name has no extension.
type Entry struct{ Name, Path string }

// List returns the Markdown files of the template folders of commit, sorted by name. A name of an earlier folder
// hides the same name of a later one.
func List(ctx context.Context, gitRepo *git.Repository, commit *git.Commit) ([]Entry, error) {
	var out []Entry
	seen := map[string]bool{}
	for _, dir := range folders {
		tree, err := commit.SubTree(ctx, gitRepo, dir)
		if errors.Is(err, util.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		entries, err := tree.ListEntries(ctx, gitRepo)
		if err != nil {
			return nil, err
		}
		count := 0
		for _, e := range entries {
			ext := path.Ext(e.Name())
			if count == maxTemplatesPerDir || !strings.EqualFold(ext, ".md") || !(e.IsRegular() || e.IsExecutable()) {
				continue
			}
			count++
			if name := strings.TrimSuffix(e.Name(), ext); name != "" && !seen[name] {
				seen[name] = true
				out = append(out, Entry{Name: name, Path: path.Join(dir, e.Name())})
			}
		}
	}
	slices.SortFunc(out, func(a, b Entry) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// Candidates are the files that apply without a choice: the single default files, then the only folder file.
func Candidates(base []string, list []Entry) []string {
	if len(list) != 1 {
		return base
	}
	return append(slices.Clone(base), list[0].Path)
}

// AutoContent is the text of the automatically applied Markdown template of commit, empty when there is none
// or the applied template is a form.
func AutoContent(ctx context.Context, gitRepo *git.Repository, commit *git.Commit) (string, error) {
	list, err := List(ctx, gitRepo, commit)
	if err != nil {
		return "", err
	}
	for _, name := range Candidates(BaseCandidates, list) {
		t, err := issue_template.UnmarshalFromCommit(ctx, gitRepo, commit, name)
		if err != nil {
			continue // as the new change request page: a missing or unreadable file gives way to the next
		}
		if t.Type() == api.IssueTemplateTypeYaml {
			return "", nil
		}
		return t.Content, nil
	}
	return "", nil
}

// Vars are the values of the template variables. commits are the change request's commits, newest first.
func Vars(ctx context.Context, doer *user_model.User, sourceBranch, targetBranch string, commits []*git.Commit, defaultTitle string) (map[string]string, error) {
	own := map[string]bool{strings.ToLower(doer.GetPlaceholderEmail()): true}
	emails, err := user_model.GetEmailAddresses(ctx, doer.ID)
	if err != nil {
		return nil, err
	}
	for _, e := range emails {
		own[strings.ToLower(e.Email)] = true
	}
	limit := registry.Int(registry.KeyPullsTemplateCommitLimit, registry.Scope{Kind: registry.ScopeInstance})

	var list []*git.Commit // merge commits dropped, the newest `limit`, then oldest first
	for _, c := range commits {
		if c.ParentCount() < 2 && int64(len(list)) < limit {
			list = append(list, c)
		}
	}
	slices.Reverse(list)

	var all, coAuthors, closes []string
	first, multiline := "", ""
	seenIssue := map[int64]bool{}
	scanned := 0
	for i, c := range list {
		msg := strings.TrimSpace(strings.ReplaceAll(c.MessageUTF8(), "\r\n", "\n"))
		all = append(all, "* "+msg)
		if i == 0 {
			first = msg
		}
		if multiline == "" && c.MessageBody() != "" {
			multiline = msg
		}
		if key := strings.ToLower(c.Author.Email); !own[key] {
			own[key] = true
			coAuthors = append(coAuthors, "Co-authored-by: "+c.Author.Name+" <"+c.Author.Email+">")
		}
		// the reference scan is quadratic: a long message is skipped, never cut (a cut can name another issue)
		if len(msg) <= maxScannedMessage && scanned+len(msg) <= maxFilledText {
			scanned += len(msg)
			for _, ref := range references.FindAllIssueReferences(msg) {
				if ref.Action == references.XRefActionCloses && !ref.IsPull && ref.Owner == "" && ref.Name == "" && !seenIssue[ref.Index] {
					seenIssue[ref.Index] = true
					closes = append(closes, "Closes #"+strconv.FormatInt(ref.Index, 10))
				}
			}
		}
	}
	if multiline == "" {
		multiline = defaultTitle
	}
	return map[string]string{
		"source_branch":          sourceBranch,
		"target_branch":          targetBranch,
		"all_commits":            strings.Join(all, "\n\n"),
		"first_commit":           first,
		"first_multiline_commit": multiline,
		"co_authored_by":         strings.Join(coAuthors, "\n"),
		"closes_issue":           strings.Join(closes, "\n"),
	}, nil
}

var variable = regexp.MustCompile(`%\{[a-z_]+\}`)

// Substitute replaces the known %{name} variables of text in one pass: inserted text is not read again. A
// variable whose value would grow the text past maxFilledText stays as written.
func Substitute(text string, vars map[string]string) string {
	size := len(text)
	return variable.ReplaceAllStringFunc(text, func(m string) string {
		v, ok := vars[m[2:len(m)-1]]
		if !ok || size+len(v)-len(m) > maxFilledText {
			return m
		}
		size += len(v) - len(m)
		return v
	})
}
