// Copyright 2026 The slithub Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package wiki

import (
	"io"
	"strings"
	"testing"

	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/markup"
	"gitea.dev/modules/markup/external"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	wiki_service "gitea.dev/services/wiki"

	_ "gitea.dev/models/actions"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

func attach(name, data string) Upload {
	return Upload{Name: name, Size: int64(len(data)), Open: func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(data)), nil }}
}

func head(t *testing.T, repo *repo_model.Repository) string {
	gitRepo, err := git.OpenRepository(t.Context(), repo.WikiStorageRepo())
	require.NoError(t, err)
	defer gitRepo.Close()
	id, err := gitRepo.GetRefCommitID(t.Context(), git.BranchPrefix+repo.DefaultWikiBranch)
	require.NoError(t, err)
	return id
}

func setup(t *testing.T) (*repo_model.Repository, *user_model.User, *user_model.User) {
	unittest.PrepareTestEnv(t)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1}) // public, owned by user2
	return repo, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}), unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
}

func TestSavePagePermission(t *testing.T) {
	repo, owner, reader := setup(t)
	before := head(t, repo)
	opts := SaveOptions{New: "Perm", IsNew: true, Content: "x", Message: "m"}
	assert.ErrorIs(t, SavePage(t.Context(), reader, repo, opts), ErrNotFound)
	assert.ErrorIs(t, SavePage(t.Context(), nil, repo, opts), ErrNotFound)
	assert.Equal(t, before, head(t, repo), "nothing written")
	require.NoError(t, SavePage(t.Context(), owner, repo, opts))
	assert.NotEqual(t, before, head(t, repo))
	repo.IsArchived = true
	opts.New = "Perm2"
	assert.ErrorIs(t, SavePage(t.Context(), owner, repo, opts), ErrNotFound)
}

func TestAttachmentLimits(t *testing.T) {
	repo, owner, _ := setup(t)
	defer test.MockVariableValue(&setting.Attachment.MaxSize, 1)()
	defer test.MockVariableValue(&setting.Attachment.MaxFiles, 2)()
	defer test.MockVariableValue(&setting.Attachment.AllowedTypes, ".txt")()
	before := head(t, repo)
	save := func(files ...Upload) error {
		return SavePage(t.Context(), owner, repo, SaveOptions{New: "Att", IsNew: true, Content: "x", Message: "m", Attachments: files})
	}
	rule := func(want string, err error) {
		var a ErrAttachment
		require.ErrorAs(t, err, &a)
		assert.Equal(t, want, a.Rule)
	}
	rule("file_name", save(attach(".h.txt", "h")))
	rule("allowed_types", save(attach("x.exe", "MZ\x00\x00")))
	rule("max_size", save(attach("big.txt", strings.Repeat("a", 1<<20+1))))
	rule("max_files", save(attach("1.txt", "1"), attach("2.txt", "2"), attach("3.txt", "3")))
	defer test.MockVariableValue(&setting.Attachment.Enabled, false)()
	rule("enabled", save(attach("ok.txt", "ok")))
	assert.Equal(t, before, head(t, repo), "nothing written on any refusal")
	require.NoError(t, save())
}

func TestPageRenderer(t *testing.T) {
	assert.Nil(t, PageRenderer("A.md"))
	assert.Nil(t, PageRenderer("a.txt"))
	assert.Equal(t, "slithub-rdoc", PageRenderer("d/A.rdoc").Name())
}

func TestPageRendererConfigured(t *testing.T) {
	for _, r := range []*setting.MarkupRenderer{
		{MarkupName: "w18-frame", FilePatterns: []string{"*.rst"}, Command: "true", RenderContentMode: setting.RenderContentModeIframe},
		{MarkupName: "w18-clean", FilePatterns: []string{"*.w18tex"}, Command: "true", RenderContentMode: setting.RenderContentModeSanitized},
	} {
		defer test.MockVariableValue(&setting.ExternalMarkupRenderers, []*setting.MarkupRenderer{r})()
		markup.RegisterRenderer(&external.Renderer{MarkupRenderer: r})
	}
	markup.RefreshFileNamePatterns()
	assert.Equal(t, "slithub-rst", PageRenderer("A.rst").Name(), "a frame renderer does not count for the wiki")
	assert.Equal(t, "w18-clean", PageRenderer("A.w18tex").Name())
}

func TestAttachmentPathRefusals(t *testing.T) {
	repo, owner, _ := setup(t)
	defer test.MockVariableValue(&setting.Attachment.AllowedTypes, "")()
	save := func(page wiki_service.WebPath, file string) error {
		return SavePage(t.Context(), owner, repo, SaveOptions{New: page, IsNew: true, Content: "x", Message: "m", Attachments: []Upload{attach(file, "a")}})
	}
	require.NoError(t, save("A", "B"))
	before := head(t, repo)
	for rule, err := range map[string]error{
		"conflict": save("A/B", "two.txt"), // uploads/A/B is a file
		"refused":  save("C", "git~1"),
	} {
		var a ErrAttachment
		require.ErrorAs(t, err, &a, rule)
		assert.Equal(t, rule, a.Rule)
	}
	assert.Equal(t, before, head(t, repo), "nothing written on any refusal")
}
