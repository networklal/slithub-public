// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package git // slithub: LR-110

import "strings"

// maxCutCoAuthors bounds what one blame row keeps (A-50, LR-110): a trailer can be 17 bytes, so bytes alone do not.
const maxCutCoAuthors = 64

// SlithubCut is a copy of the commit that holds message instead of its own, no signature and no parents, so that the
// object it was read from can be freed. Every name and address is cut to maxIdentity bytes. The authors named by the
// whole message stay: the first one and up to maxCutCoAuthors more, in as many bytes as message has.
func (c *Commit) SlithubCut(message string, maxIdentity int) *Commit {
	text := func(s string) string {
		if len(s) > maxIdentity {
			s = strings.ToValidUTF8(s[:maxIdentity], "") // drops the rune the cut split
		}
		return strings.Clone(s)
	}
	signature := func(s *Signature) *Signature {
		return &Signature{Name: text(s.Name), Email: text(s.Email), When: s.When}
	}
	authors := []*CommitIdentity{} // not nil: nil would read the cut message again
	left := len(message)
	for i, a := range c.AllAuthorIdentities() {
		name, email := text(a.Name), text(a.Email)
		if i > 0 { // the author line is not part of the message, so only co-authors are charged to it
			if left -= len(name) + len(email); left < 0 || i > maxCutCoAuthors {
				break
			}
		}
		authors = append(authors, &CommitIdentity{Name: name, Email: email, role: a.role})
	}
	cut := *c
	cut.CommitMessage = CommitMessage{MessageRaw: strings.Clone(message), allAuthors: authors}
	cut.Author, cut.Committer = signature(c.Author), signature(c.Committer)
	cut.Parents, cut.Signature = nil, nil
	return &cut
}
