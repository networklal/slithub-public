// Copyright 2026 The slithub Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package wiki holds the doer-checked wiki operations of BR-COLLAB-03-005, -006, -010 and -011.
package wiki

import (
	"context"
	"errors"
	"io"
	"path"
	"strings"

	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/markup"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/lightmarkup"
	"gitea.dev/modules/slithub/wikipage"
	"gitea.dev/modules/util"
	"gitea.dev/services/context/upload"
	wiki_service "gitea.dev/services/wiki"
)

var (
	// ErrNotFound is the answer to a caller who may not write the wiki, and to a missing page or version.
	ErrNotFound = util.NewNotExistErrorf("wiki page does not exist")
	// ErrFormat refuses a content format that the page cannot take.
	ErrFormat = errors.New("wiki: rule format")
)

// ErrAttachment names the rule an attachment broke: file_name, allowed_types, max_size, max_files, enabled,
// conflict or refused.
type ErrAttachment struct {
	Rule, Name string
	Limit      int64
}

func (e ErrAttachment) Error() string { return "wiki attachment: rule " + e.Rule + ": " + e.Name }

// Upload is one attached file of a save.
type Upload struct {
	Name string
	Size int64
	Open func() (io.ReadCloser, error)
}

// SaveOptions is one web save of a page. Old is empty on creation.
type SaveOptions struct {
	Old, New         wiki_service.WebPath
	IsNew            bool
	Format           string // "" keeps the page's format, or takes Markdown for a new page
	Content, Message string
	Attachments      []Upload
}

// TitleToWebPath is the web path of a typed title, or the upstream reserved-name error.
func TitleToWebPath(title string) (wiki_service.WebPath, error) {
	webPath, err := wikipage.TitleToWebPath(title)
	if err != nil {
		return "", repo_model.ErrWikiReservedName{Title: title}
	}
	return wiki_service.WebPath(webPath), nil
}

// PageRenderer returns the renderer of a page file, or nil for Markdown (which keeps the upstream call) and for
// a file without one. A renderer an administrator configured wins, unless it renders into a frame.
func PageRenderer(name string) markup.Renderer {
	ext := strings.ToLower(path.Ext(name))
	if ext == ".md" {
		return nil
	}
	if r := markup.DetectRendererTypeByFilename(name); r != nil {
		if opts, ok := markup.GetExternalRendererOptions(r); !ok || !opts.DisplayInIframe {
			return r
		}
	}
	return lightmarkup.ForExt(ext)
}

func checkWrite(ctx context.Context, doer *user_model.User, repo *repo_model.Repository) error {
	perm, err := access_model.GetDoerRepoPermission(ctx, repo, doer)
	if err != nil {
		return err
	}
	if !perm.CanWrite(unit.TypeWiki) || repo.IsArchived {
		return ErrNotFound
	}
	return nil
}

// headPage finds a page on the head of the wiki; a wiki without commits has none.
func headPage(ctx context.Context, repo *repo_model.Repository, webPath wiki_service.WebPath) (string, error) {
	if exist, err := git.IsRepositoryExist(ctx, repo.WikiStorageRepo()); err != nil || !exist {
		return "", err
	}
	gitRepo, err := git.OpenRepository(ctx, repo.WikiStorageRepo())
	if err != nil {
		return "", err
	}
	defer gitRepo.Close()
	_, gitPath, err := wikipage.FindInIndex(ctx, gitRepo, repo.DefaultWikiBranch, string(webPath))
	return gitPath, err
}

// extFor returns the extension a save asks for; "" keeps the page's own.
func extFor(ctx context.Context, repo *repo_model.Repository, opts SaveOptions) (string, error) {
	if opts.Format == "" {
		return "", nil
	}
	if ext := wikipage.ExtOfFormat(opts.Format); ext != "" {
		return ext, nil
	}
	if opts.IsNew {
		return "", ErrFormat
	}
	// a page in another format, for example one pushed as .rst, keeps it when the form sends it back
	gitPath, err := headPage(ctx, repo, opts.Old)
	if err != nil {
		return "", err
	}
	if gitPath == "" || wikipage.FormatOfExt(path.Ext(gitPath)).Name != opts.Format {
		return "", ErrFormat
	}
	return "", nil
}

// sniffBytes is what the content type detection reads.
const sniffBytes = 1024

func checkAttachments(uploads []Upload) ([]wikipage.AttachmentBlob, error) {
	if len(uploads) == 0 {
		return nil, nil
	}
	if !setting.Attachment.Enabled {
		return nil, ErrAttachment{Rule: "enabled"}
	}
	if len(uploads) > setting.Attachment.MaxFiles {
		return nil, ErrAttachment{Rule: "max_files", Limit: int64(setting.Attachment.MaxFiles)}
	}
	blobs := make([]wikipage.AttachmentBlob, 0, len(uploads))
	for _, u := range uploads {
		if !wikipage.CheckAttachmentName(u.Name) {
			return nil, ErrAttachment{Rule: "file_name", Name: u.Name}
		}
		if u.Size > setting.Attachment.MaxSize<<20 {
			return nil, ErrAttachment{Rule: "max_size", Name: u.Name, Limit: setting.Attachment.MaxSize}
		}
		r, err := u.Open()
		if err != nil {
			return nil, err
		}
		head, err := util.ReadWithLimit(r, sniffBytes)
		r.Close()
		if err != nil {
			return nil, err
		}
		if upload.Verify(head, u.Name, setting.Attachment.AllowedTypes) != nil {
			return nil, ErrAttachment{Rule: "allowed_types", Name: u.Name}
		}
		blobs = append(blobs, wikipage.AttachmentBlob{Path: u.Name, Open: u.Open})
	}
	return blobs, nil
}

// checkMissingPage refuses the reserved names when an edit names no page: it then creates one, although the
// handler checked no title because the title is unchanged.
func checkMissingPage(ctx context.Context, repo *repo_model.Repository, opts SaveOptions) error {
	if opts.IsNew || opts.Old != opts.New {
		return nil
	}
	gitPath, err := headPage(ctx, repo, opts.Old)
	if err != nil || gitPath != "" {
		return err
	}
	_, err = TitleToWebPath(wikipage.DisplayPath(string(opts.New)))
	return err
}

// SavePage creates or edits a page for doer. Everything is checked before anything is written.
func SavePage(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, opts SaveOptions) error {
	if err := checkWrite(ctx, doer, repo); err != nil {
		return err
	}
	if err := checkMissingPage(ctx, repo, opts); err != nil {
		return err
	}
	ext, err := extFor(ctx, repo, opts)
	if err != nil {
		return err
	}
	blobs, err := checkAttachments(opts.Attachments)
	if err != nil {
		return err
	}
	err = wiki_service.SaveWikiPage(ctx, doer, repo, opts.Old, opts.New, opts.Content, opts.Message, opts.IsNew,
		wikipage.SaveExtras{Ext: ext, Attachments: blobs})
	var conflict wikipage.ErrPathConflict
	var refused wikipage.ErrPathRefused
	switch {
	case errors.As(err, &conflict) && conflict.Attachment:
		return ErrAttachment{Rule: "conflict", Name: path.Base(conflict.Path)}
	case errors.As(err, &refused) && refused.Attachment:
		return ErrAttachment{Rule: "refused", Name: path.Base(refused.Path)}
	}
	return err
}

// Attachment is one stored file of a page; URLPath is relative to the raw route.
type Attachment struct {
	Name, URLPath string
}

// Attachments lists the files stored for the page file gitPath in commit.
func Attachments(ctx context.Context, gitRepo *git.Repository, commit *git.Commit, gitPath string) ([]Attachment, error) {
	dir := wikipage.UploadDir(gitPath)
	tree, err := commit.SubTree(ctx, gitRepo, dir)
	if git.IsErrNotExist(err) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	entries, err := tree.ListEntries(ctx, gitRepo)
	if err != nil {
		return nil, err
	}
	var files []Attachment
	for _, e := range entries {
		if e.IsRegular() || e.IsExecutable() {
			files = append(files, Attachment{Name: e.Name(), URLPath: util.PathEscapeSegments(dir + "/" + e.Name())})
		}
	}
	return files, nil
}
