// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package pullversion records the diff versions of a change request and keeps their commits readable (contract
// W18-CR02b, BR-CR-02-012). A version is a (head commit, merge base) pair; each has a kept ref
// refs/pull/<index>/version/<n> in the base repository. The package imports no services or routers package.
package pullversion

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	pv_model "gitea.dev/models/slithub/pullversion"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/log"
	"gitea.dev/modules/util"
)

var versionRefRe = regexp.MustCompile(`^refs/pull/[0-9]+/version/[0-9]+$`)

// IsVersionRef reports whether ref is a kept version ref of some change request.
func IsVersionRef(ref git.RefName) bool { return versionRefRe.MatchString(string(ref)) }

func refPrefix(index int64) string { return fmt.Sprintf("refs/pull/%d/version/", index) }

// mergeBase is the merge base of the base branch tip and sha.
func mergeBase(ctx context.Context, pr *issues_model.PullRequest, sha string) (string, error) {
	return git.MergeBase(ctx, pr.BaseRepo, git.BranchPrefix+pr.BaseBranch, sha)
}

const appendAttempts = 2

// appendVersion records (head, mb) unless it is the latest version already; one retry on a unique-index conflict
// (two pushes racing for the same number).
func appendVersion(ctx context.Context, pr *issues_model.PullRequest, pusherID int64, head, mb string) error {
	var err error
	for range appendAttempts {
		err = db.WithTx(ctx, func(ctx context.Context) error {
			latest, err := pv_model.Latest(ctx, pr.ID)
			if err != nil || (latest != nil && latest.HeadSHA == head && latest.MergeBaseSHA == mb) {
				return err
			}
			return pv_model.Insert(ctx, &pv_model.Version{
				RepoID: pr.BaseRepoID, PullID: pr.ID, HeadSHA: head, MergeBaseSHA: mb, PusherID: pusherID,
			})
		})
		if err == nil || db.InTransaction(ctx) {
			return err
		}
	}
	return err
}

// Record records a version for a head change of the change request (D10). oldRef and oldCommitID describe the
// previous head (oldRef is the base branch ref at creation and at a target change). Inside a transaction (creation,
// target change) it takes the merge base from pr.MergeBase, writes only the row and returns a database error;
// otherwise it first records a carried previous head that is not the latest version (catch-up), then the new head,
// then writes the kept refs; errors are logged only.
func Record(ctx context.Context, pusher *user_model.User, pr *issues_model.PullRequest, oldRef, oldCommitID, newCommitID string) error {
	inTx := db.InTransaction(ctx)
	var pusherID int64
	if pusher != nil {
		pusherID = pusher.ID
	}
	if !inTx && oldCommitID != "" && !strings.HasPrefix(oldRef, git.BranchPrefix) && !git.IsEmptyCommitID(oldRef) {
		if latest, err := pv_model.Latest(ctx, pr.ID); err != nil {
			log.Error("pullversion.Latest: %v", err)
		} else if latest == nil || latest.HeadSHA != oldCommitID {
			if mb, err := mergeBase(ctx, pr, oldCommitID); err != nil {
				log.Error("pullversion catch-up merge base: %v", err)
			} else if err := appendVersion(ctx, pr, pusherID, oldCommitID, mb); err != nil {
				log.Error("pullversion catch-up: %v", err)
			}
		}
	}
	mb := ""
	if inTx {
		mb = pr.MergeBase
	}
	if mb == "" {
		var err error
		if mb, err = mergeBase(ctx, pr, newCommitID); err != nil {
			log.Error("pullversion merge base of pull %d: %v", pr.ID, err)
			return nil
		}
	}
	err := appendVersion(ctx, pr, pusherID, newCommitID, mb)
	if inTx {
		return err
	}
	if err != nil {
		log.Error("pullversion.Record: %v", err)
	}
	WriteRefs(ctx, pr)
	return nil
}

// keptRefs returns the version refs present in the base repository, ref name to commit.
func keptRefs(ctx context.Context, pr *issues_model.PullRequest) (map[string]string, error) {
	out, _, err := gitcmd.NewCommand("for-each-ref", "--format=%(refname) %(objectname)").
		AddDynamicArguments(refPrefix(pr.Index)).WithRepo(pr.BaseRepo).RunStdString(ctx)
	if err != nil {
		return nil, err
	}
	refs := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if name, sha, ok := strings.Cut(line, " "); ok {
			refs[name] = sha
		}
	}
	return refs, nil
}

// WriteRefs writes the kept ref of every version that has none (D11). It does nothing inside a transaction and logs
// its errors; a missing ref is written by the next call.
func WriteRefs(ctx context.Context, pr *issues_model.PullRequest) {
	if db.InTransaction(ctx) {
		return
	}
	if err := pr.LoadBaseRepo(ctx); err != nil {
		log.Error("pullversion.WriteRefs LoadBaseRepo: %v", err)
		return
	}
	versions, err := pv_model.List(ctx, pr.ID)
	if err != nil {
		log.Error("pullversion.List: %v", err)
		return
	}
	have, err := keptRefs(ctx, pr)
	if err != nil {
		log.Error("pullversion.WriteRefs for-each-ref: %v", err)
		return
	}
	for _, v := range versions {
		name := fmt.Sprintf("%s%d", refPrefix(pr.Index), v.Version)
		if sha, ok := have[name]; ok && sha == v.HeadSHA { // a ref at another commit (migrated repository) is rewritten
			continue
		}
		if err := git.UpdateRef(ctx, pr.BaseRepo, name, v.HeadSHA); err != nil {
			log.Error("pullversion.WriteRefs %s: %v", name, err)
		}
	}
}

// DeletePull removes the versions and their kept refs of a change request.
func DeletePull(ctx context.Context, pr *issues_model.PullRequest) error {
	if err := pv_model.DeleteByPull(ctx, pr.ID); err != nil {
		return err
	}
	if err := pr.LoadBaseRepo(ctx); err != nil {
		return err
	}
	have, err := keptRefs(ctx, pr)
	if err != nil {
		return err
	}
	for name := range have {
		if err := git.RemoveRef(ctx, pr.BaseRepo, name); err != nil {
			return err
		}
	}
	return nil
}

// Commit returns the commit sha when it is recorded for the change request: as the head of a version, and with
// orMergeBase also as a merge base. It returns nil otherwise (the caller answers 404).
func Commit(ctx context.Context, gitRepo *git.Repository, pullID int64, sha string, orMergeBase bool) *git.Commit {
	ok, err := pv_model.IsRecorded(ctx, pullID, sha, orMergeBase)
	if err != nil || !ok {
		if err != nil {
			log.Error("pullversion.IsRecorded: %v", err)
		}
		return nil
	}
	c, err := gitRepo.GetCommit(ctx, sha)
	if err != nil {
		log.Error("pullversion.GetCommit: %v", err)
		return nil
	}
	return c
}

// PageVersion is one option of the compare form.
type PageVersion struct {
	Number      int
	Latest      bool // the last version, the default of "to"
	FromDefault bool // the version before the latest, the default of "from"
}

// ListForPage lists the versions for the compare form; nil when the request has none.
func ListForPage(ctx context.Context, pullID int64) []PageVersion {
	versions, err := pv_model.List(ctx, pullID)
	if err != nil {
		log.Error("pullversion.List: %v", err)
		return nil
	}
	out := make([]PageVersion, len(versions))
	for i, v := range versions {
		out[i] = PageVersion{Number: v.Version, Latest: i == len(versions)-1, FromDefault: i == max(len(versions)-2, 0)}
	}
	return out
}

// CompareRange returns the head of version from and the head of version to; util.ErrNotExist for an unknown number.
func CompareRange(ctx context.Context, pr *issues_model.PullRequest, from, to int) (before, after string, err error) {
	var heads [2]string
	for i, n := range []int{from, to} {
		v, err := pv_model.GetByVersion(ctx, pr.ID, n)
		if err != nil {
			return "", "", err
		}
		if v == nil {
			return "", "", util.NewNotExistErrorf("version %d of pull request %d does not exist", n, pr.ID)
		}
		heads[i] = v.HeadSHA
	}
	return heads[0], heads[1], nil
}

// SnapshotLinks maps the ID of each review of the issue to the link of the diff it saw: merge base .. head of the
// version whose head is the review's commit (D13, RD-1): the highest number created at or before the review entry
// in the conversation, else the lowest. Reviews whose commit is not a recorded head get no entry. The comments and
// their reviews must be loaded.
func SnapshotLinks(ctx context.Context, issue *issues_model.Issue) map[int64]string {
	versions, err := pv_model.List(ctx, issue.PullRequest.ID)
	if err != nil {
		log.Error("pullversion.List: %v", err)
		return nil
	}
	byHead := map[string][]*pv_model.Version{}
	for _, v := range versions {
		byHead[v.HeadSHA] = append(byHead[v.HeadSHA], v)
	}
	links := map[int64]string{}
	for _, c := range issue.Comments {
		if c.Type != issues_model.CommentTypeReview || c.Review == nil || c.Review.CommitID == "" {
			continue
		}
		list := byHead[c.Review.CommitID]
		if len(list) == 0 {
			continue
		}
		pick := list[0]
		for _, v := range list {
			if v.CreatedUnix <= c.CreatedUnix {
				pick = v
			}
		}
		links[c.Review.ID] = fmt.Sprintf("%s/files/%s..%s", issue.Link(), pick.MergeBaseSHA, pick.HeadSHA)
	}
	return links
}
