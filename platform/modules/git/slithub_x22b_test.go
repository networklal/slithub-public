// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package git // slithub: LR-82

import (
	"bytes"
	"math/rand/v2"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// refPayloadSignature is the quadratic parse X22b replaced, kept as the oracle of its results.
func refPayloadSignature(data []byte) (payload, msg, sign string) {
	pos, signStart, signEnd := 0, -1, -1
	for {
		eol := bytes.IndexByte(data[pos:], '\n')
		if eol < 0 {
			break
		}
		line := data[pos : pos+eol]
		signType, hasPrefix := bytes.CutPrefix(line, []byte("-----BEGIN "))
		signType, hasSuffix := bytes.CutSuffix(signType, []byte(" SIGNATURE-----"))
		if hasPrefix && hasSuffix {
			end := []byte("\n-----END " + string(signType) + " SIGNATURE-----")
			signEnd = bytes.Index(data[pos:], end)
			if signEnd != -1 {
				signStart, signEnd = pos, pos+signEnd+len(end)
			}
		}
		x509End := []byte("\n-----END SIGNED MESSAGE-----")
		if string(line) == "-----BEGIN SIGNED MESSAGE-----" {
			if i := bytes.Index(data[pos:], x509End); i >= 0 {
				signStart, signEnd = pos, pos+i+len(x509End)
			}
		}
		pos += eol + 1
	}
	if signStart != -1 && signEnd != -1 {
		msgEnd := max(0, signStart-1)
		return string(data[:msgEnd]), string(data[:msgEnd]), string(data[signStart:signEnd])
	}
	return string(data), string(data), ""
}

// LR-82: the one-pass parse gives what the old parse gave.
func TestSlithubX22bSignatureSame(t *testing.T) {
	lines := []string{
		"", "text",
		"-----BEGIN A SIGNATURE-----", "-----END A SIGNATURE-----", "-----END A SIGNATURE-----tail",
		"-----BEGIN B SIGNATURE-----", "-----END B SIGNATURE-----",
		"-----BEGIN SIGNED MESSAGE-----", "-----END SIGNED MESSAGE-----", "-----END SIGNED MESSAGE-----tail",
	}
	rnd := rand.New(rand.NewPCG(1, 2))
	for range 20000 {
		parts := make([]string, rnd.IntN(9))
		for i := range parts {
			parts[i] = lines[rnd.IntN(len(lines))]
		}
		data := []byte(strings.Join(parts, "\n"))
		if rnd.IntN(2) == 0 {
			data = append(data, '\n')
		}
		p1, m1, s1 := refPayloadSignature(data)
		p2, m2, s2 := parsePayloadSignature(data, 0)
		require.Equal(t, [3]string{p1, m1, s1}, [3]string{p2, m2, s2}, "%q", data)
	}
}

// LR-82: four times the input costs about four times the time, not sixteen.
func TestSlithubX22bSignatureLinear(t *testing.T) {
	best := func(data []byte) time.Duration {
		d := time.Hour
		for range 3 {
			start := time.Now()
			parsePayloadSignature(data, 0)
			d = min(d, time.Since(start))
		}
		return d
	}
	for name, make := range map[string]func(n int) []byte{
		"no end line": func(n int) []byte { return []byte(strings.Repeat("-----BEGIN A SIGNATURE-----\n", n)) },
		"one end line at the bottom": func(n int) []byte {
			return []byte(strings.Repeat("-----BEGIN A SIGNATURE-----\n", n) + "-----END A SIGNATURE-----\n")
		},
		"X.509 without end": func(n int) []byte { return []byte(strings.Repeat("-----BEGIN SIGNED MESSAGE-----\n", n)) },
	} {
		small, large := best(make(8000)), best(make(32000))
		assert.Less(t, large, 10*small+20*time.Millisecond, name)
	}
}

// slithubObjects makes a bare repository; write stores one object of the type and returns its ID.
func slithubObjects(t *testing.T) (*Repository, func(typ, body string) string, func(ref, id string)) {
	t.Helper()
	dir := t.TempDir()
	run := func(stdin string, args ...string) string {
		c := exec.Command("git", args...)
		c.Dir = dir
		c.Stdin = strings.NewReader(stdin)
		out, err := c.Output()
		require.NoError(t, err, "git %s", args[0])
		return strings.TrimSpace(string(out))
	}
	run("", "init", "--bare", "-q", ".")
	repo, err := OpenRepositoryLocal(t.Context(), dir)
	require.NoError(t, err)
	t.Cleanup(func() { repo.Close() })
	return repo,
		func(typ, body string) string { return run(body, "hash-object", "-w", "-t", typ, "--stdin") },
		func(ref, id string) { run("", "update-ref", ref, id) }
}

// LR-84: a page of tags reads no message of a tag outside it (one above the 4 MiB line limit of for-each-ref fails the
// list when read).
func TestSlithubX22bTagPage(t *testing.T) {
	repo, write, ref := slithubObjects(t)
	tree := write("tree", "")
	commit := write("commit", "tree "+tree+"\nauthor a <a@example.com> 500 +0000\ncommitter a <a@example.com> 500 +0000\n\nc\n")
	tag := func(name, date, msg string) {
		ref("refs/tags/"+name, write("tag", "object "+commit+"\ntype commit\ntag "+name+"\ntagger a <a@example.com> "+date+" +0000\n\n"+msg))
	}
	tag("big", "1000", strings.Repeat("x", 5<<20)+"\n")
	tag("new", "2000", "small\n")
	ref("refs/tags/light", commit)

	tags, total, err := repo.GetTagInfos(t.Context(), 1, 1)
	require.NoError(t, err)
	assert.Equal(t, 3, total)
	require.Len(t, tags, 1)
	assert.Equal(t, "new", tags[0].Name)
	assert.Equal(t, "small\n", tags[0].MessageRaw)

	tags, total, err = repo.GetTagInfos(t.Context(), 3, 1) // "light" is the oldest
	require.NoError(t, err)
	assert.Equal(t, 3, total)
	require.Len(t, tags, 1)
	assert.Equal(t, "light", tags[0].Name)
	assert.Equal(t, "c\n", tags[0].MessageRaw)

	tags, total, err = repo.GetTagInfos(t.Context(), 4, 1)
	require.NoError(t, err)
	assert.Equal(t, 3, total)
	assert.Empty(t, tags)
}

// LR-84, LR-110: a commit or tag object above 1 MiB is read up to 1 MiB and never carries a signature to verify.
func TestSlithubX22bLargeObject(t *testing.T) {
	repo, write, ref := slithubObjects(t)
	tree := write("tree", "")
	sig := "-----BEGIN PGP SIGNATURE-----\n\n abc\n -----END PGP SIGNATURE-----"
	commit := write("commit", "tree "+tree+"\nauthor a <a@example.com> 500 +0000\ncommitter a <a@example.com> 500 +0000\ngpgsig "+sig+"\n\nsubject\n"+strings.Repeat("x", 2<<20))
	c, err := repo.GetCommit(t.Context(), commit)
	require.NoError(t, err)
	assert.LessOrEqual(t, len(c.MessageRaw), 1<<20)
	assert.Equal(t, tree, c.TreeID.String())
	assert.Nil(t, c.Signature)

	tag := write("tag", "object "+commit+"\ntype commit\ntag v1\ntagger a <a@example.com> 1 +0000\n\nsigned\n-----BEGIN PGP SIGNATURE-----\nabc\n-----END PGP SIGNATURE-----\n"+strings.Repeat("x", 2<<20))
	ref("refs/tags/v1", tag)
	got, err := repo.GetTag(t.Context(), "v1")
	require.NoError(t, err)
	assert.LessOrEqual(t, len(got.MessageRaw), 1<<20)
	assert.Nil(t, got.Signature)
}

// LR-110: a tree read by the ID of a commit or tag above 1 MiB gives the right tree and leaves the reader usable.
func TestSlithubX22bTreeOfLargeObject(t *testing.T) {
	repo, write, _ := slithubObjects(t)
	tree := write("tree", "")
	commit := write("commit", "tree "+tree+"\nauthor a <a@example.com> 500 +0000\ncommitter a <a@example.com> 500 +0000\n\n"+strings.Repeat("x", 2<<20))
	tag := write("tag", "object "+commit+"\ntype commit\ntag v1\ntagger a <a@example.com> 1 +0000\n\n"+strings.Repeat("x", 2<<20))
	for _, id := range []string{commit, tag, commit} {
		got, err := repo.GetTree(t.Context(), id)
		require.NoError(t, err)
		assert.Equal(t, tree, got.ID.String())
	}
}
