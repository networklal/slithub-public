// Copyright 2015 The Gogs Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package git

import (
	"bytes"
	"context"
	"sort"
	"time"

	slithub_sigblock "gitea.dev/modules/slithub/sigblock" // slithub: BR-REPO-03-041
	"gitea.dev/modules/util"
)

// Tag represents a Git tag.
type Tag struct {
	CommitMessage

	Name      string
	ID        ObjectID
	Object    ObjectID // The id of this commit object
	Type      string
	Tagger    *Signature
	Signature *CommitSignature

	CommitDate time.Time // committer date of Object, only GetTagInfos resolves it
}

func parsePayloadSignature(data []byte, messageStart int) (payload, msg, sign string) {
	pos := messageStart
	signStart, signEnd := -1, -1
	// slithub: LR-82 one pass: only the last line that can decide is searched for its end line, once
	var lastLine []byte                            // slithub: LR-82
	lastPos := -1                                  // slithub: LR-82
	lastX509End := slithub_sigblock.LastX509(data) // slithub: LR-82
	for {
		eol := bytes.IndexByte(data[pos:], '\n')
		if eol < 0 {
			break
		}
		line := data[pos : pos+eol]
		signType, hasPrefix := bytes.CutPrefix(line, []byte("-----BEGIN "))
		_, hasSuffix := bytes.CutSuffix(signType, []byte(" SIGNATURE-----"))                    // slithub: LR-82
		if hasPrefix && hasSuffix || pos <= lastX509End && slithub_sigblock.IsX509Begin(line) { // slithub: LR-82
			lastPos, lastLine = pos, line // slithub: LR-82
		} // slithub: LR-82
		pos += eol + 1
	}
	if s, e, ok := slithub_sigblock.X509(data, lastPos, lastLine); ok { // slithub: BR-REPO-03-041
		signStart, signEnd = s, e // slithub: BR-REPO-03-041
	} else if lastPos >= 0 { // slithub: LR-82
		signType := bytes.TrimPrefix(lastLine, []byte("-----BEGIN ")) // slithub: LR-82
		signEndBytes := append([]byte("\n-----END "), signType...)    // slithub: LR-82
		if i := bytes.Index(data[lastPos:], signEndBytes); i != -1 {  // slithub: LR-82
			signStart, signEnd = lastPos, lastPos+i+len(signEndBytes) // slithub: LR-82
		} // slithub: LR-82
	} // slithub: LR-82

	if signStart != -1 && signEnd != -1 {
		msgEnd := max(messageStart, signStart-1)
		return string(data[:msgEnd]), string(data[messageStart:msgEnd]), string(data[signStart:signEnd])
	}
	return string(data), string(data[messageStart:]), ""
}

// Parse commit information from the (uncompressed) raw
// data from the commit object.
// \n\n separate headers from message
func parseTagData(objectFormat ObjectFormat, data []byte) (*Tag, error) {
	tag := new(Tag)
	tag.ID = objectFormat.EmptyObjectID()
	tag.Object = objectFormat.EmptyObjectID()
	tag.Tagger = &Signature{}

	pos := 0
	for {
		eol := bytes.IndexByte(data[pos:], '\n')
		if eol == -1 {
			break // shouldn't happen, but could just tolerate it
		}
		if eol == 0 {
			pos++
			break // end of headers
		}
		line := data[pos : pos+eol]
		key, val, _ := bytes.Cut(line, []byte(" "))
		switch string(key) {
		case "object":
			id, err := NewIDFromString(string(val))
			if err != nil {
				return nil, err
			}
			tag.Object = id
		case "type":
			tag.Type = string(val) // A commit can have one or more parents
		case "tagger":
			tag.Tagger = parseSignatureFromCommitLine(util.UnsafeBytesToString(val))
		}
		pos += eol + 1
	}
	payload, msg, sign := parsePayloadSignature(data, pos)
	tag.MessageRaw = msg
	if len(sign) > 0 {
		tag.Signature = &CommitSignature{Signature: sign, Payload: payload}
	}
	return tag, nil
}

type tagSorter []*Tag

func (ts tagSorter) Len() int {
	return len([]*Tag(ts))
}

func (ts tagSorter) Less(i, j int) bool {
	return []*Tag(ts)[i].Tagger.When.After([]*Tag(ts)[j].Tagger.When)
}

func (ts tagSorter) Swap(i, j int) {
	[]*Tag(ts)[i], []*Tag(ts)[j] = []*Tag(ts)[j], []*Tag(ts)[i]
}

// sortTagsByTime
func sortTagsByTime(tags []*Tag) {
	sorter := tagSorter(tags)
	sort.Sort(sorter)
}

// IsTagExist returns true if given tag exists in the repository.
func IsTagExist(ctx context.Context, repo RepositoryFacade, name string) bool {
	return IsReferenceExist(ctx, repo, TagPrefix+name)
}
