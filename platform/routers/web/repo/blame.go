// Copyright 2019 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo

import (
	"bytes"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"path"
	"strconv"

	"gitea.dev/models/gituser"
	"gitea.dev/modules/charset"
	"gitea.dev/modules/git"
	"gitea.dev/modules/git/languagestats"
	"gitea.dev/modules/highlight"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	slithub_history "gitea.dev/services/slithub/history" // slithub: BR-REPO-02-010
)

type blameRow struct {
	RowNumber int

	PreviousSha    string
	PreviousShaURL string
	CommitURL      string
	CommitMessage  string
	CommitSince    template.HTML

	SlithubBlockStart  bool          // slithub: BR-REPO-02-010
	SlithubAvatarHTML  template.HTML // slithub: BR-REPO-02-010
	SlithubSubjectHTML template.HTML // slithub: BR-REPO-02-010
	SlithubTitle       string        // slithub: BR-REPO-02-010

	AvatarStackData *gituser.AvatarStackData

	Code         template.HTML
	EscapeStatus *charset.EscapeStatus
}

// RefBlame render blame page
func RefBlame(ctx *context.Context) {
	ctx.Data["IsBlame"] = true
	prepareRepoViewContent(ctx, ctx.Repo.RefTypeNameSubURL())

	// Get current entry user currently looking at.
	if ctx.Repo.TreePath == "" {
		ctx.NotFound(nil)
		return
	}
	entry, err := ctx.Repo.Commit.GetTreeEntryByPath(ctx, ctx.Repo.GitRepo, ctx.Repo.TreePath)
	if err != nil {
		HandleGitError(ctx, "Repo.Commit.GetTreeEntryByPath", err)
		return
	}

	blob := entry.Blob(ctx.Repo.GitRepo)
	fileSize := blob.Size(ctx)
	ctx.Data["FileSize"] = fileSize
	ctx.Data["FileTreePath"] = ctx.Repo.TreePath

	tplName := tplRepoViewContent
	if !ctx.FormBool("only_content") {
		prepareHomeTreeSideBarSwitch(ctx)
		tplName = tplRepoView
	}

	if fileSize >= setting.UI.MaxDisplayFileSize {
		ctx.Data["IsFileTooLarge"] = true
		ctx.HTML(http.StatusOK, tplName)
		return
	}

	if !slithub_history.IsText(ctx, blob) { // slithub: BR-REPO-02-010
		ctx.Data["SlithubBlameNotText"] = true // slithub: BR-REPO-02-010
		ctx.HTML(http.StatusOK, tplName)       // slithub: BR-REPO-02-010
		return                                 // slithub: BR-REPO-02-010
	} // slithub: BR-REPO-02-010

	_, ctx.Data["NumLines"], err = blob.GetBlobLineCount(ctx, nil)
	if err != nil {
		ctx.NotFound(err)
		return
	}

	if n, _ := ctx.Data["NumLines"].(int); n > slithub_history.MaxBlameLines { // slithub: BR-REPO-02-010
		ctx.Data["SlithubBlameTooManyLines"] = slithub_history.MaxBlameLines // slithub: BR-REPO-02-010
		ctx.HTML(http.StatusOK, tplName)                                     // slithub: BR-REPO-02-010
		return                                                               // slithub: BR-REPO-02-010
	} // slithub: BR-REPO-02-010
	bypassBlameIgnore, _ := strconv.ParseBool(ctx.FormString("bypass-blame-ignore"))
	result, err := performBlame(ctx, bypassBlameIgnore)
	if err != nil {
		ctx.NotFound(err)
		return
	}

	ctx.Data["UsesIgnoreRevs"] = result.UsesIgnoreRevs
	ctx.Data["FaultyIgnoreRevsFile"] = result.FaultyIgnoreRevsFile

	commitNames := processBlameParts(ctx, result.Parts)
	if ctx.Written() {
		return
	}

	renderBlame(ctx, result.Parts, commitNames)
	SetEditorconfigIfExists(ctx)

	ctx.HTML(http.StatusOK, tplName)
}

type blameResult struct {
	Parts                []*git.BlamePart
	UsesIgnoreRevs       bool
	FaultyIgnoreRevsFile bool
}

func performBlame(ctx *context.Context, bypassBlameIgnore bool) (*blameResult, error) {
	repo := ctx.Repo.Repository
	gitRepo := ctx.Repo.GitRepo
	commit := ctx.Repo.Commit
	file := ctx.Repo.TreePath
	objectFormat := ctx.Repo.GetObjectFormat()

	blameReader, err := git.CreateBlameReader(ctx, objectFormat, repo, gitRepo, commit, file, bypassBlameIgnore)
	if err != nil {
		return nil, err
	}

	r := &blameResult{}
	if err := fillBlameResult(blameReader, r); err != nil {
		_ = blameReader.Close()
		return nil, err
	}

	err = blameReader.Close()
	if err != nil {
		if len(r.Parts) == 0 && r.UsesIgnoreRevs {
			// try again without ignored revs

			blameReader, err = git.CreateBlameReader(ctx, objectFormat, repo, gitRepo, commit, file, true)
			if err != nil {
				return nil, err
			}

			r := &blameResult{
				FaultyIgnoreRevsFile: true,
			}
			if err := fillBlameResult(blameReader, r); err != nil {
				_ = blameReader.Close()
				return nil, err
			}

			return r, blameReader.Close()
		}
		return nil, err
	}
	return r, nil
}

func fillBlameResult(br *git.BlameReader, r *blameResult) error {
	r.UsesIgnoreRevs = br.UsesIgnoreRevs()

	previousHelper := make(map[string]*git.BlamePart)

	r.Parts = make([]*git.BlamePart, 0, 5)
	for {
		blamePart, err := br.NextPart()
		if err != nil {
			return fmt.Errorf("BlameReader.NextPart failed: %w", err)
		}
		if blamePart == nil {
			break
		}

		if prev, ok := previousHelper[blamePart.Sha]; ok {
			if blamePart.PreviousSha == "" {
				blamePart.PreviousSha = prev.PreviousSha
				blamePart.PreviousPath = prev.PreviousPath
			}
		} else {
			previousHelper[blamePart.Sha] = blamePart
		}

		r.Parts = append(r.Parts, blamePart)
	}

	return nil
}

func processBlameParts(ctx *context.Context, blameParts []*git.BlamePart) map[string]*gituser.UserCommit {
	// store commit data by SHA to look up avatar info etc
	commitNames := make(map[string]*gituser.UserCommit)
	// and as blameParts can reference the same commits multiple
	// times, we cache the lookup work locally
	commits := make([]*git.Commit, 0, len(blameParts))
	commitCache := map[string]*git.Commit{}

	for _, part := range blameParts {
		sha := part.Sha
		if _, ok := commitNames[sha]; ok {
			continue
		}

		// find the blamePart commit, to look up parent & email address for avatars
		commit, ok := commitCache[sha]
		var err error
		if !ok {
			commit, err = ctx.Repo.GitRepo.GetCommit(ctx, sha)
			if err != nil {
				if git.IsErrNotExist(err) {
					ctx.NotFound(err)
				} else {
					ctx.ServerError("Repo.GitRepo.GetCommit", err)
				}
				return nil
			}
			commit = commit.SlithubCut(slithub_history.TruncateUTF8(commit.MessageUTF8(), slithub_history.MaxBlameMessageBytes), slithub_history.MaxBlameIdentityBytes) // slithub: BR-REPO-02-010
			commitCache[sha] = commit
		}

		commits = append(commits, commit)
	}

	// populate commit email addresses to later look up avatars.
	userCommits, err := gituser.GetUserCommitsByGitCommits(ctx, commits, ctx.Repo.RepoLink, ctx.Repo.RefFullName)
	if err != nil {
		ctx.ServerError("GetUserCommitsByGitCommits", err)
		return nil
	}
	for _, c := range userCommits {
		commitNames[c.GitCommit.ID.String()] = c
	}

	return commitNames
}

func renderBlameFillFirstBlameRow(ctx *context.Context, repoLink string, part *git.BlamePart, commit *gituser.UserCommit, br *blameRow) {
	br.AvatarStackData = gituser.BuildAvatarStackData(ctx, commit.GitCommit.AllAuthorIdentities(), nil)
	br.PreviousSha = part.PreviousSha
	br.PreviousShaURL = fmt.Sprintf("%s/blame/commit/%s/%s", repoLink, url.PathEscape(part.PreviousSha), util.PathEscapeSegments(part.PreviousPath))
	br.CommitURL = fmt.Sprintf("%s/commit/%s", repoLink, url.PathEscape(part.Sha))
	br.CommitMessage = commit.GitCommit.MessageUTF8()
	br.CommitSince = templates.TimeSince(commit.GitCommit.Author.When)
}

func renderBlame(ctx *context.Context, blameParts []*git.BlamePart, commitNames map[string]*gituser.UserCommit) {
	language, err := languagestats.GetFileLanguage(ctx, ctx.Repo.GitRepo, ctx.Repo.CommitID, ctx.Repo.TreePath)
	if err != nil {
		log.Error("Unable to get file language for %-v:%s. Error: %v", ctx.Repo.Repository, ctx.Repo.TreePath, err)
	}

	buf := &bytes.Buffer{}
	rows := make([]*blameRow, 0)
	rowNumber := 0 // will be 1-based
	for _, part := range blameParts {
		var first *blameRow // slithub: BR-REPO-02-010
		for partLineIdx, line := range part.Lines {
			rowNumber++

			br := &blameRow{RowNumber: rowNumber}
			rows = append(rows, br)

			if int64(buf.Len()) < setting.UI.MaxDisplayFileSize {
				buf.WriteString(line)
				buf.WriteByte('\n')
			}

			if partLineIdx == 0 {
				renderBlameFillFirstBlameRow(ctx, ctx.Repo.RepoLink, part, commitNames[part.Sha], br)
				br.SlithubBlockStart = true                                                                                                                                                                        // slithub: BR-REPO-02-010
				first = br                                                                                                                                                                                         // slithub: BR-REPO-02-010
				br.SlithubAvatarHTML, br.SlithubSubjectHTML, br.SlithubTitle = slithub_history.RenderBlock(templates.NewRenderUtils(ctx), br.AvatarStackData, br.CommitMessage, br.CommitURL, ctx.Repo.Repository) // slithub: BR-REPO-02-010
			} else { // slithub: BR-REPO-02-010
				br.AvatarStackData, br.PreviousSha, br.PreviousShaURL = first.AvatarStackData, first.PreviousSha, first.PreviousShaURL               // slithub: BR-REPO-02-010
				br.CommitURL, br.CommitMessage, br.CommitSince = first.CommitURL, first.CommitMessage, first.CommitSince                             // slithub: BR-REPO-02-010
				br.SlithubAvatarHTML, br.SlithubSubjectHTML, br.SlithubTitle = first.SlithubAvatarHTML, first.SlithubSubjectHTML, first.SlithubTitle // slithub: BR-REPO-02-010
			} // slithub: BR-REPO-02-010
		}
	}

	escapeStatus := &charset.EscapeStatus{}

	bufContent := buf.Bytes()
	bufContent = charset.ToUTF8(bufContent, charset.ConvertOpts{})
	highlighted, _, lexerDisplayName := highlight.RenderCodeSlowGuess(path.Base(ctx.Repo.TreePath), language, util.UnsafeBytesToString(bufContent))
	unsafeLines := highlight.UnsafeSplitHighlightedLines(highlighted)
	for i, br := range rows {
		var line template.HTML
		if i < len(unsafeLines) {
			line = template.HTML(util.UnsafeBytesToString(unsafeLines[i]))
		}
		br.EscapeStatus, br.Code = charset.EscapeControlHTML(line, ctx.Locale)
		escapeStatus.Combine(br.EscapeStatus)
	}

	ctx.Data["EscapeStatus"] = escapeStatus
	ctx.Data["BlameRows"] = rows
	ctx.Data["LexerName"] = lexerDisplayName
}
