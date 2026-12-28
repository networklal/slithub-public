// slithub: BR-CR-04-022

package pull

import (
	"testing"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	mergerule_model "gitea.dev/models/slithub/mergerule"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// cr04bChange is the open change request 2 of repository 1 with its owner as doer.
func cr04bChange(t *testing.T) (*issues_model.PullRequest, func(MergeCheckType, bool) error) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace(nil)
	ctx := t.Context()
	pr := unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{ID: 2})
	require.NoError(t, pr.LoadBaseRepo(ctx))
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	perm, err := access_model.GetDoerRepoPermission(ctx, repo, doer)
	require.NoError(t, err)
	return pr, func(check MergeCheckType, force bool) error {
		return CheckPullMergeable(ctx, doer, &perm, pr, check, repo_model.MergeStyleMerge, force)
	}
}

func TestCheckPullMergeableThreads(t *testing.T) {
	pr, check := cr04bChange(t)
	require.NoError(t, db.Insert(t.Context(), &issues_model.Comment{Type: issues_model.CommentTypeCode, IssueID: pr.IssueID, ReviewID: 90001, TreePath: "a", Line: 1}))
	require.NoError(t, check(MergeCheckTypeGeneral, false), "off by default")
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeRepo, ScopeID: 1, Key: registry.KeyMergeThreadsResolved, Value: true}})
	for _, force := range []bool{false, true} {
		err := check(MergeCheckTypeGeneral, force)
		require.ErrorIs(t, err, ErrNotReadyToMerge, "force %v", force)
		assert.Contains(t, err.Error(), "There are unresolved threads")
	}
	assert.NoError(t, check(MergeCheckTypeAuto, false))
	assert.NoError(t, check(MergeCheckTypeManually, false))
}

func TestCheckPullBranchProtectionsApprovalRules(t *testing.T) {
	pr, check := cr04bChange(t)
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	require.NoError(t, git_model.UpdateProtectBranch(ctx, repo, &git_model.ProtectedBranch{RepoID: 1, RuleName: "master"}, git_model.WhitelistOptions{}))
	require.NoError(t, mergerule_model.InsertRule(ctx, &mergerule_model.Rule{RepoID: 1, Name: "a", RequiredApprovals: 1}, []int64{2}, nil))

	err := CheckPullBranchProtections(ctx, pr, false)
	require.ErrorIs(t, err, ErrNotReadyToMerge)
	assert.Contains(t, err.Error(), "Approval rules are not satisfied")
	assert.NoError(t, check(MergeCheckTypeGeneral, true), "a forced merge of an administrator passes")

	_, err = db.GetEngine(ctx).Where("issue_id = ?", pr.IssueID).Delete(new(issues_model.Review))
	require.NoError(t, err)
	head, err := git.GetFullCommitID(ctx, pr.BaseRepo, pr.GetGitHeadRefName()) // the approval of the head (BR-CR-04-020)
	require.NoError(t, err)
	require.NoError(t, db.Insert(ctx, &issues_model.Review{IssueID: pr.IssueID, ReviewerID: 2, Type: issues_model.ReviewTypeApprove, CommitID: head}))
	require.NoError(t, CheckPullBranchProtections(ctx, pr, false))
	require.NoError(t, db.Insert(ctx, &issues_model.Review{IssueID: pr.IssueID, ReviewerID: 5, Type: issues_model.ReviewTypeReject, Official: true}))
	err = CheckPullBranchProtections(ctx, pr, false)
	require.ErrorIs(t, err, ErrNotReadyToMerge)
	assert.Contains(t, err.Error(), "There are requested changes")
}
