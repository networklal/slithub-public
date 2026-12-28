// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package history // slithub: BR-REPO-02-052

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"strings"
	"time"
	"unicode/utf8"

	"gitea.dev/models/gituser"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unit"
	"gitea.dev/modules/git"
	"gitea.dev/modules/setting"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
)

// Blame bounds (A-50: robustness constants, no BRD row sets them; SEC-05).
const (
	MaxBlameLines         = 10000 // lines one blame may cover
	MaxBlameMessageBytes  = 4096  // bytes of one range message and of one row title
	MaxBlameIdentityBytes = 255   // bytes of one author name or address in a blame (A-50 robustness constant, LR-110)
)

// getCommit loads one commit (a variable so a test can stall it).
var getCommit = func(ctx context.Context, r *git.Repository, sha string) (*git.Commit, error) {
	return r.GetCommit(ctx, sha)
}

// blameTimeout is a variable so a test can spend it.
var blameTimeout = 10 * time.Second

// ErrTooManyLines is returned for a file of more than MaxBlameLines lines.
var ErrTooManyLines = fmt.Errorf("blame applies to files of at most %d lines", MaxBlameLines)

// ErrBlameTimeout is returned when the blame did not finish within blameTimeout.
var ErrBlameTimeout = errors.New("blame did not finish within the time limit")

// TruncateUTF8 cuts s to at most n bytes on a rune boundary.
func TruncateUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// RenderBlock is the per-block render of the web blame page (a variable so a test can count its calls): the avatar
// stack, the subject link and the title of a block, the subject being the first message line capped at MaxBlameMessageBytes.
var RenderBlock = renderBlock

func renderBlock(ru *templates.RenderUtils, avatar *gituser.AvatarStackData, msg, commitURL string, repo *repo_model.Repository) (avatarHTML, subjectHTML template.HTML, title string) {
	subject, _, _ := strings.Cut(strings.TrimSpace(msg), "\n")
	subject = TruncateUTF8(strings.TrimSpace(subject), MaxBlameMessageBytes)
	if avatar != nil {
		avatarHTML = ru.AvatarStack(avatar)
	}
	return avatarHTML, ru.RenderCommitMessageLinkSubject(subject, commitURL, repo), subject
}

// ErrNotText is returned when a file is not representable as text (BR-REPO-02-010 Rule 1).
var ErrNotText = errors.New("blame applies to text files")

// ErrTooLarge is returned when a file is at or above UI.MaxDisplayFileSize, as the web blame shows no lines for it.
var ErrTooLarge = errors.New("file too large for blame")

// Blame returns the blame of the file at the commit as one range per blame block, in line order.
// shortcut: .git-blame-ignore-revs is not applied (raw git blame); add it if the API must match the web page.
func Blame(ctx context.Context, perm access_model.Permission, repo git.RepositoryFacade, gitRepo *git.Repository, commit *git.Commit, objectFormat git.ObjectFormat, entry *git.TreeEntry, path string) (*api.SlithubBlame, error) {
	if !perm.CanRead(unit.TypeCode) {
		return nil, util.ErrNotExist
	}
	blob := entry.Blob(gitRepo)
	if blob.Size(ctx) >= setting.UI.MaxDisplayFileSize {
		return nil, ErrTooLarge
	}
	if !IsText(ctx, blob) {
		return nil, ErrNotText
	}
	if _, lines, err := blob.GetBlobLineCount(ctx, nil); err != nil {
		return nil, err
	} else if lines > MaxBlameLines {
		return nil, ErrTooManyLines
	}
	bctx, cancel := context.WithTimeout(ctx, blameTimeout)
	defer cancel()
	rd, err := git.CreateBlameReader(bctx, objectFormat, repo, gitRepo, commit, path, true)
	if err != nil {
		if bctx.Err() != nil {
			return nil, ErrBlameTimeout
		}
		return nil, err
	}
	parts := make([]*git.BlamePart, 0, 5)
	prev := map[string]*git.BlamePart{}
	for {
		part, err := rd.NextPart()
		if err != nil {
			_ = rd.Close()
			if bctx.Err() != nil {
				return nil, ErrBlameTimeout
			}
			return nil, fmt.Errorf("BlameReader.NextPart: %w", err)
		}
		if part == nil {
			break
		}
		if p, ok := prev[part.Sha]; !ok {
			prev[part.Sha] = part
		} else if part.PreviousSha == "" {
			part.PreviousSha = p.PreviousSha
		}
		parts = append(parts, part)
	}
	err = rd.Close()
	if bctx.Err() != nil { // a reader killed by the deadline may still end in a clean EOF
		return nil, ErrBlameTimeout
	}
	if err != nil {
		return nil, err
	}
	res := &api.SlithubBlame{Ref: commit.ID.String(), Path: path, Ranges: make([]*api.SlithubBlameRange, 0, len(parts))}
	commits := map[string]api.SlithubBlameRange{} // per commit, only what a range shows (LR-110)
	line := 1
	for _, part := range parts {
		if bctx.Err() != nil { // the commit loads are not cut by bctx itself (repository-level batch context)
			return nil, ErrBlameTimeout
		}
		info, ok := commits[part.Sha]
		if !ok {
			c, err := getCommit(bctx, gitRepo, part.Sha)
			if err != nil {
				if bctx.Err() != nil {
					return nil, ErrBlameTimeout
				}
				return nil, err
			}
			info = api.SlithubBlameRange{SHA: part.Sha, Message: strings.Clone(TruncateUTF8(c.MessageUTF8(), MaxBlameMessageBytes))}
			if c.Author != nil {
				info.AuthorName = strings.Clone(TruncateUTF8(c.Author.Name, MaxBlameIdentityBytes))
				info.AuthorEmail = strings.Clone(TruncateUTF8(c.Author.Email, MaxBlameIdentityBytes))
				info.AuthoredDate = c.Author.When.UTC().Format(time.RFC3339)
			}
			commits[part.Sha] = info
		}
		r := &info
		r.StartLine, r.Lines, r.PreviousSHA = line, len(part.Lines), part.PreviousSha
		res.Ranges = append(res.Ranges, r)
		line += len(part.Lines)
	}
	if bctx.Err() != nil {
		return nil, ErrBlameTimeout
	}
	return res, nil
}
