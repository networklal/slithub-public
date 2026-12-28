// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package tagsig presents an annotated tag as the signed object its verification needs (contract W18-REPO03a D10,
// BR-REPO-03-041, BR-REPO-06-021). It imports only the standard library and modules/git.
package tagsig

import "gitea.dev/modules/git"

// AsCommit returns a commit-shaped value holding the tag's own ID, tagger and signature, so the commit signature
// verifiers judge the tag and never the tagged commit. t is not changed.
//
// parsePayloadSignature cuts the payload one newline short of the signature start, while Git signs up to the
// signature start. The newline is put back unless the message is empty (then the blank line before the signature
// already ends the payload). shortcut: a message of exactly one empty line reads as empty and stays unrestored, so
// such a tag verifies as false, never as a false true.
func AsCommit(t *git.Tag) *git.Commit {
	c := &git.Commit{ID: t.ID, Author: t.Tagger, Committer: t.Tagger}
	if t.Signature != nil {
		sig := *t.Signature
		if t.MessageRaw != "" {
			sig.Payload += "\n"
		}
		c.Signature = &sig
	}
	return c
}
