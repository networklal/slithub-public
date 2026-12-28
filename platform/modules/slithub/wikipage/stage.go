// Copyright 2026 The slithub Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package wikipage

import (
	"context"
	"fmt"
	"io"
	"strings"

	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"
)

// AttachmentBlob is one file to store; its bytes are read only while it is staged.
type AttachmentBlob struct {
	Path string
	Open func() (io.ReadCloser, error)
}

// SaveExtras is what a web save adds to the upstream page save. Attachment paths hold the file name only.
type SaveExtras struct {
	Ext         string // "" keeps the page's extension, or takes .md for a new page
	Attachments []AttachmentBlob
}

// SavePlan is one page save on a temporary clone. OldPath is empty when there is no old file.
type SavePlan struct {
	OldPath, NewPath string
	Content          []byte
	Attachments      []AttachmentBlob
	Redirects        bool // record redirects and write a changed path as a step of its own (RW-12, RW-13)
}

// Step is one commit of a save; Move marks the commit that only changes the path.
type Step struct {
	Tree *git.Tree
	Move bool
}

// ErrPathConflict reports a file where a directory is needed, or the reverse.
type ErrPathConflict struct {
	Path       string
	Attachment bool
}

func (e ErrPathConflict) Error() string {
	return "wiki path conflicts with an existing path: " + e.Path
}

// ErrPathRefused reports a path Git's index did not take.
type ErrPathRefused struct {
	Path       string
	Attachment bool
}

func (e ErrPathRefused) Error() string { return "wiki path is refused by Git: " + e.Path }

type indexEntry struct{ mode, object string }

// readIndex lists the whole index; no name is ever passed to Git as a pathspec.
func readIndex(ctx context.Context, gitRepo *git.Repository) (map[string]indexEntry, error) {
	out, _, err := gitcmd.NewCommand("ls-files", "--stage", "-z").WithRepo(gitRepo).RunStdBytes(ctx)
	if err != nil {
		return nil, err
	}
	index := map[string]indexEntry{}
	for record := range strings.SplitSeq(string(out), "\x00") {
		info, name, ok := strings.Cut(record, "\t")
		fields := strings.Fields(info)
		if ok && len(fields) == 3 {
			index[name] = indexEntry{fields[0], fields[1]}
		}
	}
	return index, nil
}

type stage struct {
	gitRepo *git.Repository
	index   map[string]indexEntry
	added   map[string]bool // added path, true for an attachment
}

func (s *stage) add(ctx context.Context, mode string, object git.ObjectID, p string, attachment bool) error {
	// update-index --replace would silently drop the entries on the other side of a file/directory conflict
	for i := range len(p) {
		if p[i] == '/' {
			if _, ok := s.index[p[:i]]; ok {
				return ErrPathConflict{p, attachment}
			}
		}
	}
	for name := range s.index {
		if strings.HasPrefix(name, p+"/") {
			return ErrPathConflict{p, attachment}
		}
	}
	if err := s.gitRepo.AddObjectToIndex(ctx, mode, object, p); err != nil {
		return err
	}
	s.index[p] = indexEntry{mode, object.String()}
	s.added[p] = attachment
	return nil
}

func (s *stage) tree(ctx context.Context) (*git.Tree, error) {
	// update-index ignores a path it refuses and still succeeds, so look for every added path
	index, err := readIndex(ctx, s.gitRepo)
	if err != nil {
		return nil, err
	}
	for p, attachment := range s.added {
		if _, ok := index[p]; !ok {
			return nil, ErrPathRefused{p, attachment}
		}
	}
	return s.gitRepo.WriteTree(ctx)
}

func (s *stage) addBlob(ctx context.Context, a AttachmentBlob) error {
	r, err := a.Open()
	if err != nil {
		return err
	}
	defer r.Close()
	out, _, err := gitcmd.NewCommand("hash-object", "-w", "--stdin").WithRepo(s.gitRepo).WithStdinCopy(r).RunStdString(ctx)
	if err != nil {
		return fmt.Errorf("hash-object: %w", err)
	}
	object, err2 := git.NewIDFromString(strings.TrimSpace(out))
	if err2 != nil {
		return err2
	}
	return s.add(ctx, "100644", object, a.Path, true)
}

// StageSave changes the index of a temporary clone and returns the trees to commit, in order.
func StageSave(ctx context.Context, gitRepo *git.Repository, plan SavePlan) ([]Step, error) {
	index, err := readIndex(ctx, gitRepo)
	if err != nil {
		return nil, err
	}
	s := &stage{gitRepo: gitRepo, index: index, added: map[string]bool{}}
	old, hadOld := index[plan.OldPath]
	if plan.OldPath != "" {
		if err := gitRepo.RemoveFilesFromIndex(ctx, plan.OldPath); err != nil {
			return nil, err
		}
		delete(index, plan.OldPath)
	}
	object, err := gitRepo.HashObjectBytes(ctx, plan.Content)
	if err != nil {
		return nil, err
	}

	var steps []Step
	oldBase, newBase := TrimExt(plan.OldPath), TrimExt(plan.NewPath)
	recorded := false
	if plan.Redirects && hadOld && plan.NewPath != plan.OldPath && object.String() != old.object {
		// a pure rename first, so that git pairs it exactly and the history follows it
		oldObject, err := git.NewIDFromString(old.object)
		if err != nil {
			return nil, err
		}
		if err := s.add(ctx, old.mode, oldObject, plan.NewPath, false); err != nil {
			return nil, err
		}
		if oldBase != newBase {
			if err := s.record(ctx, oldBase, newBase); err != nil {
				return nil, err
			}
		}
		recorded = true
		tree, err := s.tree(ctx)
		if err != nil {
			return nil, err
		}
		steps = append(steps, Step{Tree: tree, Move: true})
	}
	if err := s.add(ctx, "100644", object, plan.NewPath, false); err != nil {
		return nil, err
	}
	for _, a := range plan.Attachments {
		if err := s.addBlob(ctx, a); err != nil {
			return nil, err
		}
	}
	if plan.Redirects && !recorded {
		switch {
		case plan.OldPath == "":
			err = s.record(ctx, "", newBase)
		case oldBase != newBase:
			err = s.record(ctx, oldBase, newBase)
		}
		if err != nil {
			return nil, err
		}
	}
	tree, err := s.tree(ctx)
	if err != nil {
		return nil, err
	}
	return append(steps, Step{Tree: tree}), nil
}
