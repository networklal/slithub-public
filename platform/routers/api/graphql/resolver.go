// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package graphql

import (
	"context"
	"errors"
	"fmt" // slithub: BR-CR-09-008
	"strconv"

	auth_model "gitea.dev/models/auth"
	issues_model "gitea.dev/models/issues"
	access_model "gitea.dev/models/perm/access" // slithub: BR-CR-09-008
	repo_model "gitea.dev/models/repo"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion" // slithub: BR-CR-09-008
	slithub_signin_model "gitea.dev/models/slithub/signin"             // slithub: BR-CR-09-008
	"gitea.dev/models/slithub/tokenscope"
	user_model "gitea.dev/models/user" // slithub: BR-CR-09-008
	"gitea.dev/modules/git"            // slithub: BR-CR-09-008
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting" // slithub: BR-CR-09-008
	slithub_limit "gitea.dev/modules/slithub/limit"
	"gitea.dev/modules/slithub/registry" // slithub: BR-CR-09-008
	"gitea.dev/modules/util"
	slithub_changerequest "gitea.dev/services/slithub/changerequest" // slithub: BR-CR-09-008
	slithub_mergequeue "gitea.dev/services/slithub/mergequeue"       // slithub: BR-CR-09-008
	slithub_repo_service "gitea.dev/services/slithub/repository"
	slithub_ssoenforce "gitea.dev/services/slithub/ssoenforce"

	gqlgo "github.com/graph-gophers/graphql-go"
)

// gqlError is a resolver error with extensions.code (D4).
type gqlError struct{ code, msg string }

func (e *gqlError) Error() string { return e.msg }

func (e *gqlError) Extensions() map[string]any { return map[string]any{"code": e.code} }

var errInternal = &gqlError{codeInternal, "internal error"}

// refuseSSO refuses a repository of an SSO-enforcing unit to a member without SSO (contract S33 section 4, 008 extra #4).
func refuseSSO(ctx context.Context, c *caller, ownerID int64) error {
	if r := slithub_ssoenforce.Refuse(ctx, slithub_ssoenforce.Request{Data: c.data, Doer: c.doer, OwnerID: ownerID}); r != nil {
		return &gqlError{codeForbidden, r.Message}
	}
	return nil
}

// refuseApp applies the token rules of the repository, as REST repoAssignment does: the access token type policy and the
// approval of OAuth2 applications (contract S42 section 4.3). The repository was readable, so a refusal names the rule.
// A lookup error fails closed.
func refuseApp(ctx context.Context, c *caller, repo *repo_model.Repository, read bool) error {
	id, checked := tokenscope.CheckedCredential(c.data) // slithub: BR-CR-09-008
	if !checked {                                       // slithub: BR-CR-09-008
		return nil // slithub: BR-CR-09-008
	} // slithub: BR-CR-09-008
	if err := repo.LoadOwner(ctx); err != nil {
		log.Error("graphql repository owner: %v", err)
		return errInternal
	}
	err := tokenscope.Check(ctx, tokenscope.Request{ // slithub: BR-CR-09-008
		TokenID: id, Doer: c.doer, Owner: repo.Owner, RepoID: repo.ID, RepoPrivate: repo.IsPrivate, Read: read, // slithub: BR-CR-09-008
		GrantID: tokenscope.CredentialGrantID(c.data), // slithub: BR-CR-09-008
	}) // slithub: BR-CR-09-008
	switch {
	case err == nil:
		return nil
	case errors.Is(err, tokenscope.ErrOutside): // slithub: BR-CR-09-008
		return &gqlError{codeNotFound, "repository not found"} // slithub: BR-CR-09-008
	case errors.Is(err, tokenscope.ErrAppRestricted), errors.Is(err, tokenscope.ErrBlocked): // slithub: BR-CR-09-008
		return &gqlError{codeForbidden, err.Error()}
	default:
		log.Error("graphql token rule: %v", err) // slithub: BR-CR-09-008
		return errInternal
	}
}

// createIssueGate resolves the repository, then Readable, then the SSO check, failing closed (contract X13 4.1): a
// lookup error is internal, a missing or unreadable repository is not found, and only a readable repository of an
// enforcing unit answers the SSO refusal.
func createIssueGate(ctx context.Context, c *caller, publicOnly bool, repoID int64) error {
	repo, err := repo_model.GetRepositoryByID(ctx, repoID)
	return gateRepo(ctx, c, publicOnly, repo, err)
}

// gateRepo is createIssueGate after the lookup, so a test can pass a synthetic lookup error.
func gateRepo(ctx context.Context, c *caller, publicOnly bool, repo *repo_model.Repository, lookupErr error) error {
	if repo_model.IsErrRepoNotExist(lookupErr) {
		return &gqlError{codeNotFound, "repository not found"}
	} else if lookupErr != nil {
		log.Error("graphql createIssue lookup: %v", lookupErr)
		return errInternal
	}
	pending, err := slithub_repodeletion_model.IsPending(ctx, repo.ID) // slithub: BR-CR-09-008
	if err != nil {                                                    // slithub: BR-CR-09-008
		log.Error("graphql pending deletion: %v", err) // slithub: BR-CR-09-008
		return errInternal                             // slithub: BR-CR-09-008
	} else if pending { // slithub: BR-CR-09-008
		return &gqlError{codeNotFound, "repository not found"} // slithub: BR-CR-09-008
	} // slithub: BR-CR-09-008
	if lacks, err := lacksTwoFactor(ctx, c.doer); err != nil { // slithub: BR-CR-09-008
		log.Error("graphql two-factor rule: %v", err) // slithub: BR-CR-09-008
		return errInternal                            // slithub: BR-CR-09-008
	} else if lacks { // slithub: BR-CR-09-008
		return &gqlError{codeNotFound, "repository not found"} // slithub: BR-CR-09-008
	} // slithub: BR-CR-09-008
	if _, err := slithub_repo_service.Readable(ctx, c.doer, publicOnly, repo); errors.Is(err, util.ErrNotExist) {
		return &gqlError{codeNotFound, "repository not found"}
	} else if err != nil {
		log.Error("graphql createIssue readable: %v", err)
		return errInternal
	}
	if err := refuseSSO(ctx, c, repo.OwnerID); err != nil {
		return err
	}
	return refuseApp(ctx, c, repo, false)
}

// checkScope refuses a token without the scope of level on category (D3) and reports a public-only token.
// A session (no token) has no scope restriction, as in REST.
func checkScope(ctx context.Context, level auth_model.AccessTokenScopeLevel, category auth_model.AccessTokenScopeCategory) (*caller, bool, error) {
	c := ctx.Value(callerKey{}).(*caller)
	if !c.hasScope {
		return c, false, nil
	}
	required := auth_model.GetRequiredScopes(level, category)
	ok, err := c.scope.HasScope(required...)
	if err != nil {
		log.Error("graphql scope check: %v", err)
		return nil, false, errInternal
	}
	if !ok {
		return nil, false, &gqlError{codeForbidden, "token does not have required scope: " + string(required[0])}
	}
	publicOnly, err := c.scope.PublicOnly()
	if err != nil {
		log.Error("graphql public-only scope: %v", err)
		return nil, false, errInternal
	}
	return c, publicOnly, nil
}

type rootResolver struct{}

func (*rootResolver) Repository(ctx context.Context, args struct{ Owner, Name string }) (*repositoryResolver, error) {
	c, publicOnly, err := checkScope(ctx, auth_model.Read, auth_model.AccessTokenScopeCategoryRepository)
	if err != nil {
		return nil, err
	}
	repo, err := slithub_repo_service.GetReadable(ctx, c.doer, publicOnly, args.Owner, args.Name)
	if err != nil {
		log.Error("graphql repository: %v", err)
		return nil, errInternal
	}
	if repo == nil {
		return nil, nil
	}
	if lacks, err := lacksTwoFactor(ctx, c.doer); err != nil { // slithub: BR-CR-09-008
		log.Error("graphql two-factor rule: %v", err) // slithub: BR-CR-09-008
		return nil, errInternal                       // slithub: BR-CR-09-008
	} else if lacks { // slithub: BR-CR-09-008
		return nil, nil // slithub: BR-CR-09-008
	} // slithub: BR-CR-09-008
	if err := refuseSSO(ctx, c, repo.OwnerID); err != nil {
		return nil, err
	}
	if err := refuseApp(ctx, c, repo, true); err != nil {
		return nil, err
	}
	return &repositoryResolver{repo, c, publicOnly}, nil // slithub: BR-CR-09-008
}

type createIssueInput struct {
	RepositoryID     gqlgo.ID
	Title            string
	Body             *string
	ClientMutationID *string
}

func (*rootResolver) CreateIssue(ctx context.Context, args struct{ Input createIssueInput }) (*createIssuePayloadResolver, error) {
	c, publicOnly, err := checkScope(ctx, auth_model.Write, auth_model.AccessTokenScopeCategoryIssue)
	if err != nil {
		return nil, err
	}
	repoID, err := strconv.ParseInt(string(args.Input.RepositoryID), 10, 64)
	if err != nil {
		return nil, &gqlError{codeNotFound, "repository not found"}
	}
	if err := createIssueGate(ctx, c, publicOnly, repoID); err != nil {
		return nil, err
	}
	body := ""
	if args.Input.Body != nil {
		body = *args.Input.Body
	}
	issue, err := slithub_repo_service.CreateIssue(ctx, c.doer, publicOnly, repoID, args.Input.Title, body)
	if re, ok := slithub_limit.AsRefusal(err); ok {
		return nil, &gqlError{codeRateLimited, re.Error()}
	}
	switch {
	case err == nil:
		return &createIssuePayloadResolver{issue, args.Input.ClientMutationID}, nil
	case errors.Is(err, util.ErrNotExist):
		return nil, &gqlError{codeNotFound, err.Error()}
	case errors.Is(err, util.ErrPermissionDenied):
		return nil, &gqlError{codeForbidden, err.Error()}
	case errors.Is(err, util.ErrUnprocessableContent):
		return nil, &gqlError{codeUnprocessable, err.Error()}
	}
	log.Error("graphql createIssue: %v", err)
	return nil, errInternal
}

type repositoryResolver struct {
	r          *repo_model.Repository
	c          *caller // slithub: BR-CR-09-008
	publicOnly bool    // slithub: BR-CR-09-008
}

func (r *repositoryResolver) ID() gqlgo.ID                   { return gqlgo.ID(strconv.FormatInt(r.r.ID, 10)) }
func (r *repositoryResolver) Name() string                   { return r.r.Name }
func (r *repositoryResolver) NameWithOwner() string          { return r.r.FullName() }
func (r *repositoryResolver) Description() string            { return r.r.Description }
func (r *repositoryResolver) IsPrivate() bool                { return r.r.IsPrivate }
func (r *repositoryResolver) IsArchived() bool               { return r.r.IsArchived }
func (r *repositoryResolver) URL(ctx context.Context) string { return r.r.HTMLURL(ctx) }

type issueResolver struct{ i *issues_model.Issue }

func (r *issueResolver) ID() gqlgo.ID                   { return gqlgo.ID(strconv.FormatInt(r.i.ID, 10)) }
func (r *issueResolver) Number() int32                  { return int32(r.i.Index) }
func (r *issueResolver) Title() string                  { return r.i.Title }
func (r *issueResolver) Body() string                   { return r.i.Content }
func (r *issueResolver) URL(ctx context.Context) string { return r.i.HTMLURL(ctx) }

type createIssuePayloadResolver struct {
	issue            *issues_model.Issue
	clientMutationID *string
}

func (r *createIssuePayloadResolver) Issue() *issueResolver     { return &issueResolver{r.issue} }
func (r *createIssuePayloadResolver) ClientMutationID() *string { return r.clientMutationID }

// Change requests over GraphQL (contract W18-CR09 D12 to D15). // slithub: BR-CR-09-008

const (
	pullNotFound = "pull request not found"
	repoNotFound = "repository not found"
	// pullRequestFields is the number of fields of the PullRequest type, the cost of one listed node (D15).
	pullRequestFields = 10
)

// lacksTwoFactor is the instance two-factor rule of REST doerNeedTwoFactorAuth.
func lacksTwoFactor(ctx context.Context, doer *user_model.User) (bool, error) {
	if !doer.IsIndividual() || !slithub_signin_model.TwoFactorEnforced(ctx, doer) {
		return false, nil
	}
	has, err := auth_model.HasTwoFactorOrWebAuthn(ctx, doer.ID)
	return !has && err == nil, err
}

// gateWrite gates a change request mutation. A caller who may not read change requests gets NOT_FOUND with the text
// hidden before any rule that would tell that the object exists.
func gateWrite(ctx context.Context, c *caller, publicOnly bool, repo *repo_model.Repository, lookupErr error, hidden string) (*access_model.Permission, error) {
	hide := func(err error) error {
		var g *gqlError
		if errors.As(err, &g) && g.code == codeNotFound {
			return &gqlError{codeNotFound, hidden}
		}
		return err
	}
	if lookupErr != nil {
		return nil, hide(gateRepo(ctx, c, publicOnly, repo, lookupErr))
	}
	perm, err := slithub_repo_service.Readable(ctx, c.doer, publicOnly, repo)
	if err == nil {
		err = slithub_changerequest.Gate(ctx, c.doer, &perm, repo, false)
	}
	if errors.Is(err, util.ErrNotExist) {
		return nil, &gqlError{codeNotFound, hidden}
	} else if err != nil {
		log.Error("graphql change request gate: %v", err)
		return nil, errInternal
	}
	if err := gateRepo(ctx, c, publicOnly, repo, nil); err != nil {
		return nil, hide(err)
	}
	if err := slithub_changerequest.Gate(ctx, c.doer, &perm, repo, true); err != nil {
		return nil, changeError(err)
	}
	return &perm, nil
}

func changeError(err error) error {
	code, message := slithub_changerequest.Code(err)
	return &gqlError{code, message}
}

// loadPull reads the change request of a node ID with its project and issue.
func loadPull(ctx context.Context, id int64) (*issues_model.PullRequest, error) {
	pr, err := issues_model.GetPullRequestByID(ctx, id)
	if err == nil {
		err = pr.LoadBaseRepo(ctx)
	}
	if err == nil {
		err = pr.LoadIssue(ctx)
	}
	if err != nil {
		return nil, err
	}
	pr.Issue.Repo = pr.BaseRepo
	return pr, nil
}

// gatePull is the gate of the three mutations that name a change request.
func gatePull(ctx context.Context, c *caller, publicOnly bool, id gqlgo.ID) (*issues_model.PullRequest, *access_model.Permission, error) {
	n, err := strconv.ParseInt(string(id), 10, 64)
	if err != nil {
		return nil, nil, &gqlError{codeNotFound, pullNotFound}
	}
	pr, err := loadPull(ctx, n)
	if errors.Is(err, util.ErrNotExist) {
		return nil, nil, &gqlError{codeNotFound, pullNotFound}
	} else if err != nil {
		log.Error("graphql change request lookup: %v", err)
		return nil, nil, errInternal
	}
	perm, err := gateWrite(ctx, c, publicOnly, pr.BaseRepo, nil, pullNotFound)
	if err != nil {
		return nil, nil, err
	}
	return pr, perm, nil
}

// pullResolvers reads the head commits of the nodes in one pass: graphql-go runs field methods in parallel, so no
// field method opens a repository.
func pullResolvers(ctx context.Context, repo *repo_model.Repository, prs []*issues_model.PullRequest) []*pullRequestResolver {
	res := make([]*pullRequestResolver, len(prs))
	for i, pr := range prs {
		res[i] = &pullRequestResolver{pr: pr}
	}
	if len(prs) == 0 {
		return res
	}
	gitRepo, closer, err := git.RepositoryFromContextOrOpen(ctx, repo)
	if err != nil {
		log.Error("graphql head commits of %-v: %v", repo, err)
		return res
	}
	defer closer.Close()
	for _, r := range res {
		if r.head, err = gitRepo.GetRefCommitID(ctx, r.pr.GetGitHeadRefName()); err != nil {
			log.Error("graphql head commit of %-v: %v", r.pr, err)
			r.head = ""
		}
	}
	return res
}

// readsPulls reports whether the caller reads the change requests of the repository; no is null, not an error.
func (r *repositoryResolver) readsPulls(ctx context.Context) (bool, error) {
	perm, err := slithub_repo_service.Readable(ctx, r.c.doer, r.publicOnly, r.r)
	if err == nil {
		err = slithub_changerequest.Gate(ctx, r.c.doer, &perm, r.r, false)
	}
	if errors.Is(err, util.ErrNotExist) {
		return false, nil
	} else if err != nil {
		log.Error("graphql change request gate: %v", err)
		return false, errInternal
	}
	return true, nil
}

func (r *repositoryResolver) PullRequest(ctx context.Context, args struct{ Number int32 }) (*pullRequestResolver, error) {
	if ok, err := r.readsPulls(ctx); !ok {
		return nil, err
	}
	pr, err := issues_model.GetPullRequestByIndex(ctx, r.r.ID, int64(args.Number))
	if err == nil {
		err = pr.LoadIssue(ctx)
	}
	if errors.Is(err, util.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		log.Error("graphql change request: %v", err)
		return nil, errInternal
	}
	pr.BaseRepo, pr.Issue.Repo = r.r, r.r
	return pullResolvers(ctx, r.r, []*issues_model.PullRequest{pr})[0], nil
}

// pullRequestsPage checks the arguments of pullRequests and charges its cost to the request: the pullRequests fields of
// one document, aliases included, share graphql.max_cost (D15).
func pullRequestsPage(c *caller, first int32, after *string) (int, error) {
	refuse := func(format string, args ...any) (int, error) {
		return 0, &gqlError{codeUnprocessable, fmt.Sprintf(format, args...)}
	}
	if first < 1 {
		return refuse("first: rule range: first must be at least 1")
	}
	if int(first) > setting.API.MaxResponseItems {
		return refuse("first: rule page_size: first exceeds %d", setting.API.MaxResponseItems)
	}
	maxCost := registry.Int(registry.KeyGraphqlMaxCost, registry.Scope{Kind: registry.ScopeInstance})
	if sum := c.listCost.Add(int64(first) * pullRequestFields); sum > maxCost {
		return refuse("first: rule max_cost: list cost %d exceeds %d", sum, maxCost)
	}
	if after == nil {
		return 1, nil
	}
	n, err := strconv.ParseInt(*after, 10, 32)
	if err != nil || n < 1 {
		return refuse("after: rule cursor: not a cursor of this list")
	}
	return int(n) + 1, nil
}

func (r *repositoryResolver) PullRequests(ctx context.Context, args struct {
	First int32
	After *string
},
) (*pullConnectionResolver, error) {
	page, err := pullRequestsPage(r.c, args.First, args.After)
	if err != nil {
		return nil, err
	}
	if ok, err := r.readsPulls(ctx); !ok {
		return nil, err
	}
	prs, total, err := slithub_changerequest.List(ctx, r.r, int(args.First), page)
	if err != nil {
		log.Error("graphql change requests: %v", err)
		return nil, errInternal
	}
	info := &pageInfoResolver{hasNext: int64(page)*int64(args.First) < total}
	if len(prs) > 0 {
		cursor := strconv.Itoa(page)
		info.end = &cursor
	}
	return &pullConnectionResolver{pullResolvers(ctx, r.r, prs), int32(total), info}, nil
}

type pullRequestResolver struct {
	pr   *issues_model.PullRequest
	head string
}

func (r *pullRequestResolver) ID() gqlgo.ID                   { return gqlgo.ID(strconv.FormatInt(r.pr.ID, 10)) }
func (r *pullRequestResolver) Number() int32                  { return int32(r.pr.Index) }
func (r *pullRequestResolver) Title() string                  { return r.pr.Issue.Title }
func (r *pullRequestResolver) Body() string                   { return r.pr.Issue.Content }
func (r *pullRequestResolver) Merged() bool                   { return r.pr.HasMerged }
func (r *pullRequestResolver) BaseRefName() string            { return r.pr.BaseBranch }
func (r *pullRequestResolver) HeadRefName() string            { return r.pr.HeadBranch }
func (r *pullRequestResolver) HeadRefOid() string             { return r.head }
func (r *pullRequestResolver) URL(ctx context.Context) string { return r.pr.Issue.HTMLURL(ctx) }

func (r *pullRequestResolver) State() string {
	switch {
	case r.pr.HasMerged:
		return "MERGED"
	case r.pr.Issue.IsClosed:
		return "CLOSED"
	}
	return "OPEN"
}

type pullConnectionResolver struct {
	nodes []*pullRequestResolver
	total int32
	info  *pageInfoResolver
}

func (r *pullConnectionResolver) Nodes() []*pullRequestResolver { return r.nodes }
func (r *pullConnectionResolver) TotalCount() int32             { return r.total }
func (r *pullConnectionResolver) PageInfo() *pageInfoResolver   { return r.info }

type pageInfoResolver struct {
	hasNext bool
	end     *string
}

func (r *pageInfoResolver) HasNextPage() bool  { return r.hasNext }
func (r *pageInfoResolver) EndCursor() *string { return r.end }

type pullPayloadResolver struct {
	node             *pullRequestResolver
	clientMutationID *string
}

func (r *pullPayloadResolver) PullRequest() *pullRequestResolver { return r.node }
func (r *pullPayloadResolver) ClientMutationID() *string         { return r.clientMutationID }

// pullPayload answers a mutation with the change request read again after its last write.
func pullPayload(ctx context.Context, id int64, clientMutationID *string) (*pullPayloadResolver, error) {
	pr, err := loadPull(ctx, id)
	if err != nil {
		log.Error("graphql change request reload: %v", err)
		return nil, errInternal
	}
	return &pullPayloadResolver{pullResolvers(ctx, pr.BaseRepo, []*issues_model.PullRequest{pr})[0], clientMutationID}, nil
}

func checkPullScope(ctx context.Context) (*caller, bool, error) {
	return checkScope(ctx, auth_model.Write, auth_model.AccessTokenScopeCategoryRepository)
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

type createPullRequestInput struct {
	RepositoryID     gqlgo.ID
	BaseRefName      string
	HeadRefName      string
	Title            string
	Body             *string
	ClientMutationID *string
}

func (*rootResolver) CreatePullRequest(ctx context.Context, args struct{ Input createPullRequestInput }) (*pullPayloadResolver, error) {
	c, publicOnly, err := checkPullScope(ctx)
	if err != nil {
		return nil, err
	}
	in := args.Input
	repoID, err := strconv.ParseInt(string(in.RepositoryID), 10, 64)
	if err != nil {
		return nil, &gqlError{codeNotFound, repoNotFound}
	}
	repo, lookupErr := repo_model.GetRepositoryByID(ctx, repoID)
	if _, err := gateWrite(ctx, c, publicOnly, repo, lookupErr, repoNotFound); err != nil {
		return nil, err
	}
	pr, err := slithub_changerequest.Create(ctx, c.doer, repo, in.BaseRefName, in.HeadRefName, in.Title, deref(in.Body))
	if err != nil {
		return nil, changeError(err)
	}
	return pullPayload(ctx, pr.ID, in.ClientMutationID)
}

type updatePullRequestInput struct {
	PullRequestID    gqlgo.ID
	Title            *string
	Body             *string
	State            *string
	ClientMutationID *string
}

func (*rootResolver) UpdatePullRequest(ctx context.Context, args struct{ Input updatePullRequestInput }) (*pullPayloadResolver, error) {
	c, publicOnly, err := checkPullScope(ctx)
	if err != nil {
		return nil, err
	}
	in := args.Input
	pr, perm, err := gatePull(ctx, c, publicOnly, in.PullRequestID)
	if err != nil {
		return nil, err
	}
	if err := slithub_changerequest.Update(ctx, c.doer, perm, pr, in.Title, in.Body, in.State); err != nil {
		return nil, changeError(err)
	}
	return pullPayload(ctx, pr.ID, in.ClientMutationID)
}

type updatePullRequestBranchInput struct {
	PullRequestID    gqlgo.ID
	UpdateMethod     *string
	ClientMutationID *string
}

func (*rootResolver) UpdatePullRequestBranch(ctx context.Context, args struct{ Input updatePullRequestBranchInput }) (*pullPayloadResolver, error) {
	c, publicOnly, err := checkPullScope(ctx)
	if err != nil {
		return nil, err
	}
	in := args.Input
	pr, _, err := gatePull(ctx, c, publicOnly, in.PullRequestID)
	if err != nil {
		return nil, err
	}
	// the gate covers the base project only: the head project has its own SSO, token and deletion rules, as in REST
	if err := pr.LoadHeadRepo(ctx); err != nil {
		return nil, changeError(err)
	}
	if head := pr.HeadRepo; head != nil && slithub_ssoenforce.RefuseHeadRepo(ctx, head, slithub_ssoenforce.Request{Data: c.data, Doer: c.doer}) { // slithub: BR-REPO-01-041
		return nil, &gqlError{codeNotFound, pullNotFound}
	}
	if err := slithub_changerequest.UpdateBranch(ctx, c.doer, publicOnly, pr, deref(in.UpdateMethod) == "REBASE"); err != nil {
		return nil, changeError(err)
	}
	return pullPayload(ctx, pr.ID, in.ClientMutationID)
}

type mergePullRequestInput struct {
	PullRequestID    gqlgo.ID
	MergeMethod      *string
	CommitHeadline   *string
	CommitBody       *string
	ExpectedHeadOid  *string
	ClientMutationID *string
}

func (*rootResolver) MergePullRequest(ctx context.Context, args struct{ Input mergePullRequestInput }) (*pullPayloadResolver, error) {
	c, publicOnly, err := checkPullScope(ctx)
	if err != nil {
		return nil, err
	}
	in := args.Input
	pr, perm, err := gatePull(ctx, c, publicOnly, in.PullRequestID)
	if err != nil {
		return nil, err
	}
	if status, message := slithub_mergequeue.CheckDirectMerge(ctx, c.doer, *perm, pr, false, false); status != 0 { // slithub: BR-CR-09-008
		return nil, &gqlError{codeUnprocessable, message} // slithub: BR-CR-09-008
	}
	style := repo_model.MergeStyleMerge
	switch deref(in.MergeMethod) {
	case "SQUASH":
		style = repo_model.MergeStyleSquash
	case "REBASE":
		style = repo_model.MergeStyleRebase
	}
	if err := slithub_changerequest.Merge(ctx, c.doer, perm, pr, style, deref(in.CommitHeadline), deref(in.CommitBody), deref(in.ExpectedHeadOid)); err != nil {
		return nil, changeError(err)
	}
	return pullPayload(ctx, pr.ID, in.ClientMutationID)
}
