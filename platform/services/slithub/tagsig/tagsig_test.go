// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package tagsig

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	asymkey_model "gitea.dev/models/asymkey"
	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	asymkey_service "gitea.dev/services/asymkey"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

func TestAsCommit(t *testing.T) {
	tag := &git.Tag{ID: git.Sha1ObjectFormat.EmptyObjectID(), Tagger: &git.Signature{Name: "n", Email: "e@x"}}
	c := AsCommit(tag)
	assert.Equal(t, tag.ID, c.ID)
	assert.Same(t, tag.Tagger, c.Author)
	assert.Same(t, tag.Tagger, c.Committer)
	assert.Nil(t, c.Signature, "nil signature stays nil")

	tag.MessageRaw = "m"
	tag.Signature = &git.CommitSignature{Signature: "S", Payload: "P"}
	c = AsCommit(tag)
	assert.Equal(t, "S", c.Signature.Signature)
	assert.Equal(t, "P\n", c.Signature.Payload)
	assert.Equal(t, "P", tag.Signature.Payload, "the tag is not changed")

	tag.MessageRaw = ""
	assert.Equal(t, "P", AsCommit(tag).Signature.Payload)
}

func readTag(t *testing.T, dir, id string) *git.Tag {
	t.Helper()
	run(t, dir, "", "git", "update-ref", "refs/tags/t-"+id[:12], id) // GetAnnotatedTag needs a ref that names the tag
	repo, err := git.OpenRepositoryLocal(t.Context(), filepath.Join(dir, ".git"))
	require.NoError(t, err)
	defer repo.Close()
	tag, err := repo.GetAnnotatedTag(t.Context(), id)
	require.NoError(t, err)
	return tag
}

func run(t *testing.T, dir string, stdin string, name string, args ...string) string {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+filepath.Join(dir, "nogit"), "GIT_CONFIG_SYSTEM="+os.DevNull)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s %v: %s", name, args, out)
	return string(out)
}

// fixtureCommit is the ID of the commit made below with fixed names and dates; testdata/*.sig were signed once on the
// host with "ssh-keygen -Y sign -n git" (throw-away key, only fixture.pub kept) over the tag payloads of that commit.
const fixtureCommit = "0367255bdda27256b020951d02daefd718f8edbc"

// TestAsCommitPayload builds three tag objects from the signed fixtures (git hash-object -t tag -w) and checks that the
// restored payload is the signed one and verifies, and that the unrestored one does not.
func TestAsCommitPayload(t *testing.T) {
	_, err := exec.LookPath("git")
	require.NoError(t, err, "git is required: the payload-restore proof must not be skipped")
	dir := t.TempDir()
	for k, v := range map[string]string{"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com",
		"GIT_AUTHOR_DATE": "2023-11-14T22:13:20+0000", "GIT_COMMITTER_DATE": "2023-11-14T22:13:20+0000"} {
		t.Setenv(k, v)
	}
	run(t, dir, "", "git", "init", "-q", ".")
	run(t, dir, "", "git", "commit", "-q", "--allow-empty", "-m", "c")
	commit := strings.TrimSpace(run(t, dir, "", "git", "rev-parse", "HEAD"))
	require.Equal(t, fixtureCommit, commit, "the fixture signatures cover this commit ID")
	authorized, err := os.ReadFile(filepath.Join("testdata", "fixture.pub"))
	require.NoError(t, err)
	// the fixture key belongs to user2, whose activated address is the tagger's
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, db.Insert(t.Context(), &user_model.EmailAddress{UID: 2, Email: "t@example.com", LowerEmail: "t@example.com", IsActivated: true}))
	_, err = asymkey_model.AddPublicKey(t.Context(), 2, "fixture", string(authorized), 0, true)
	require.NoError(t, err)

	for _, c := range []struct {
		name, message string
		mustRefuse    bool
	}{
		{"ordinary", "ordinary message\n", true},
		{"empty", "", false},
		{"blankline", "message\n\n", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			head := "object " + commit + "\ntype commit\ntag " + c.name + "\ntagger t <t@example.com> 1700000000 +0000\n\n" + c.message
			sig, err := os.ReadFile(filepath.Join("testdata", c.name+".sig"))
			require.NoError(t, err)
			sig = []byte(strings.ReplaceAll(string(sig), "\r\n", "\n"))
			objFile := filepath.Join(dir, c.name+".obj")
			require.NoError(t, os.WriteFile(objFile, []byte(head+string(sig)), 0o600))
			id := strings.TrimSpace(run(t, dir, "", "git", "hash-object", "-t", "tag", "-w", objFile))
			cat := run(t, dir, "", "git", "cat-file", "tag", id)
			signedBytes := cat[:strings.Index(cat, "-----BEGIN SSH SIGNATURE-----")]
			assert.Equal(t, head, signedBytes)

			tag := readTag(t, dir, id)
			require.NotNil(t, tag.Signature)

			restored := AsCommit(tag).Signature.Payload
			assert.Equal(t, signedBytes, restored)
			v := asymkey_service.ParseCommitWithSignature(t.Context(), AsCommit(tag))
			assert.True(t, v.Verified, "the restored payload verifies: %s", v.Reason)
			if c.mustRefuse {
				v = asymkey_service.ParseCommitWithSignature(t.Context(), &git.Commit{ID: tag.ID, Author: tag.Tagger, Committer: tag.Tagger, Signature: tag.Signature})
				assert.False(t, v.Verified, "the unrestored payload is refused")
			}
		})
	}
}

// TestX509TagSignature reads tag objects written with git hash-object and checks the block is split from the message.
func TestX509TagSignature(t *testing.T) {
	_, err := exec.LookPath("git")
	require.NoError(t, err)
	dir := t.TempDir()
	run(t, dir, "", "git", "init", "-q", ".")
	run(t, dir, "", "git", "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "--allow-empty", "-m", "c")
	commit := strings.TrimSpace(run(t, dir, "", "git", "rev-parse", "HEAD"))
	head := "object " + commit + "\ntype commit\ntag x\ntagger t <t@example.com> 1700000000 +0000\n\nsigned tag\n"
	read := func(raw string) *git.Tag {
		f := filepath.Join(dir, "obj")
		require.NoError(t, os.WriteFile(f, []byte(raw), 0o600))
		id := strings.TrimSpace(run(t, dir, "", "git", "hash-object", "-t", "tag", "-w", f))
		return readTag(t, dir, id)
	}

	block := "-----BEGIN SIGNED MESSAGE-----\nAAAA\nBBBB\n-----END SIGNED MESSAGE-----"
	tag := read(head + block + "\n")
	require.NotNil(t, tag.Signature)
	assert.Equal(t, block, tag.Signature.Signature)
	assert.Equal(t, head[:len(head)-1], tag.Signature.Payload)
	assert.Equal(t, "signed tag", tag.MessageRaw)
	assert.NotContains(t, tag.MessageRaw, "SIGNED MESSAGE")

	pgp := "-----BEGIN PGP SIGNATURE-----\n\nAAAA\n-----END PGP SIGNATURE-----"
	tag = read(head + pgp + "\n")
	require.NotNil(t, tag.Signature)
	assert.Equal(t, pgp, tag.Signature.Signature)

	tag = read(head)
	assert.Nil(t, tag.Signature)
}
