// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package git // slithub: LR-84

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"gitea.dev/modules/git/foreachref"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/util"
)

// slithubTagPage pages on names and dates, then reads the tags of that page: no message of another tag is held.
func (repo *Repository) slithubTagPage(ctx context.Context, page, pageSize int) ([]*Tag, int, error) {
	format := foreachref.NewFormat("refname:lstrip=2", "creatordate:unix")
	var all []*Tag
	cmd := gitcmd.NewCommand("for-each-ref")
	stdout, stdoutClose := cmd.MakeStdoutPipe()
	defer stdoutClose()
	var err error = cmd.AddOptionFormat("--format=%s", format.Flag()).
		AddArguments("--sort", "-*creatordate", "refs/tags"). // the input order of GetTagInfos(0, 0)
		WithRepo(repo).
		WithPipelineFunc(func(gitcmd.Context) error {
			parser := format.Parser(stdout)
			for ref := parser.Next(); ref != nil; ref = parser.Next() {
				tag := &Tag{Name: ref["refname:lstrip=2"], Tagger: &Signature{}}
				if date := ref["creatordate:unix"]; date != "" {
					seconds, err := strconv.ParseInt(date, 10, 64)
					if err != nil {
						return fmt.Errorf("GetTagInfos: parse creatordate: %w", err)
					}
					tag.Tagger.When = time.Unix(seconds, 0)
				}
				all = append(all, tag)
			}
			return parser.Err()
		}).
		RunWithStderr(ctx)
	if err != nil {
		return nil, 0, err
	}
	sortTagsByTime(all)
	total := len(all)
	all = util.PaginateSlice(all, page, pageSize)
	if len(all) == 0 { // no pattern would list every tag
		return all, total, nil
	}
	patterns := make([]string, len(all))
	for i, tag := range all {
		patterns[i] = TagPrefix + tag.Name // ref names hold no glob characters
	}
	read, err := repo.tagInfos(ctx, patterns...)
	if err != nil {
		return nil, 0, err
	}
	byName := make(map[string]*Tag, len(read))
	for _, tag := range read {
		byName[tag.Name] = tag
	}
	tags := make([]*Tag, 0, len(all))
	for _, tag := range all {
		if found := byName[tag.Name]; found != nil { // a tag deleted in between is left out
			tags = append(tags, found)
		}
	}
	return tags, total, nil
}
