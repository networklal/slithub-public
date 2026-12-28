// Copyright 2020 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo

import (
	gocontext "context"
	"errors"
	"fmt"
	"net/http"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/graceful"
	"gitea.dev/modules/lfs"
	"gitea.dev/modules/log"
	base "gitea.dev/modules/migration"
	"gitea.dev/modules/setting"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web"
	"gitea.dev/services/context"
	"gitea.dev/services/convert"
	"gitea.dev/services/migrations"
	notify_service "gitea.dev/services/notify"
	repo_service "gitea.dev/services/repository"
	"gitea.dev/services/task" // slithub: BR-MIG-01-013

	slithub_api "gitea.dev/routers/api/v1/slithub"             // slithub: BR-MIG-01-013
	slithub_importer "gitea.dev/services/slithub/importer"     // slithub: BR-MIG-01-013
	slithub_migimport "gitea.dev/services/slithub/migimport"   // slithub: BR-MIG-04-005
	slithub_ssoenforce "gitea.dev/services/slithub/ssoenforce" // slithub: BR-IAM-03-008
)

// Migrate migrate remote git repository to gitea
func Migrate(ctx *context.APIContext) {
	// swagger:operation POST /repos/migrate repository repoMigrate
	// ---
	// summary: Migrate a remote git repository
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/MigrateRepoOptions"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubImportStarted" # slithub: BR-MIG-01-013
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "409":
	//     description: The repository with the same name already exists.
	//   "422":
	//     "$ref": "#/responses/validationError"

	form := web.GetForm[*api.MigrateRepoOptions](ctx)

	// get repoOwner
	var (
		repoOwner *user_model.User
		err       error
	)
	if len(form.RepoOwner) != 0 {
		repoOwner, err = user_model.GetUserByName(ctx, form.RepoOwner)
	} else if form.RepoOwnerID != 0 {
		repoOwner, err = user_model.GetUserByID(ctx, form.RepoOwnerID)
	} else {
		repoOwner = ctx.Doer
	}
	if err != nil {
		if user_model.IsErrUserNotExist(err) {
			ctx.APIError(http.StatusUnprocessableEntity, err.Error())
		} else {
			ctx.APIErrorInternal(err)
		}
		return
	}

	if !ctx.Doer.IsAdmin {
		if !repoOwner.IsOrganization() && ctx.Doer.ID != repoOwner.ID {
			ctx.APIError(http.StatusForbidden, "Given user is not an organization.")
			return
		}

		if repoOwner.IsOrganization() {
			// the web form's check: owners and teams with the migration permission // slithub: BR-MIG-04-014
			may, err := organization.OrgFromUser(repoOwner).CanCreateOrgRepo(ctx, ctx.Doer.ID) // slithub: BR-MIG-04-014
			if err != nil {
				ctx.APIErrorInternal(err)
				return
			} else if !may { // slithub: BR-MIG-04-014
				ctx.APIError(http.StatusForbidden, "You do not have the migration permission in this organization.") // slithub: BR-MIG-04-014
				return
			}
		}
	}
	if r := slithub_ssoenforce.RefuseCreate(ctx, ctx.Data, nil, ctx.Doer, repoOwner); r != nil { // slithub: BR-IAM-03-008
		ctx.APIError(r.Code, r.Message) // slithub: BR-IAM-03-008
		return                          // slithub: BR-IAM-03-008
	} // slithub: BR-IAM-03-008
	importKey := slithub_importer.SourceKey(form.Service)          // slithub: BR-MIG-01-001
	if err := slithub_importer.CheckStart(importKey); err != nil { // slithub: BR-MIG-01-001
		ctx.APIError(http.StatusForbidden, err.Error()) // slithub: BR-MIG-01-001
		return                                          // slithub: BR-MIG-01-001
	} // slithub: BR-MIG-01-001
	form.AuthUsername, form.AuthPassword, form.AuthToken = slithub_importer.Credentials(importKey, form.AuthUsername, form.AuthPassword, form.AuthToken) // slithub: BR-MIG-01-013

	remoteAddr, err := git.ParseRemoteAddr(form.CloneAddr, form.AuthUsername, form.AuthPassword)
	if err == nil {
		err = migrations.IsMigrateURLAllowed(remoteAddr, ctx.Doer)
	}
	if err != nil {
		handleRemoteAddrError(ctx, err)
		return
	}

	gitServiceType := convert.ToGitServiceType(form.Service)

	if form.Mirror && setting.Mirror.DisableNewPull {
		ctx.APIError(http.StatusForbidden, "the site administrator has disabled the creation of new pull mirrors")
		return
	}

	if setting.Repository.DisableMigrations {
		ctx.APIError(http.StatusForbidden, "the site administrator has disabled migrations")
		return
	}

	form.LFS = form.LFS && setting.LFS.StartServer

	if form.LFS && len(form.LFSEndpoint) > 0 {
		ep := lfs.DetermineEndpoint("", form.LFSEndpoint)
		if ep == nil {
			ctx.APIErrorInternal(errors.New("the LFS endpoint is not valid"))
			return
		}
		err = migrations.IsMigrateURLAllowed(ep.String(), ctx.Doer)
		if err != nil {
			handleRemoteAddrError(ctx, err)
			return
		}
	}

	opts := migrations.MigrateOptions{
		OriginalURL:    slithub_importer.OriginalURL(form.CloneAddr), // slithub: BR-MIG-01-002
		CloneAddr:      remoteAddr,
		RepoName:       form.RepoName,
		Description:    form.Description,
		Private:        privateOrDefault(form.Private), // slithub: BR-ADMIN-03-005
		Mirror:         form.Mirror,
		LFS:            form.LFS,
		LFSEndpoint:    form.LFSEndpoint,
		AuthUsername:   form.AuthUsername,
		AuthPassword:   form.AuthPassword,
		AuthToken:      form.AuthToken,
		Wiki:           form.Wiki,
		Issues:         form.Issues,
		Milestones:     form.Milestones,
		Labels:         form.Labels,
		Comments:       form.Issues || form.PullRequests,
		PullRequests:   form.PullRequests,
		Releases:       form.Releases,
		GitServiceType: gitServiceType,
		MirrorInterval: form.MirrorInterval,

		SlithubSkipMemberships: form.SlithubSkipMemberships, // slithub: BR-MIG-04-015
	}
	if opts.Mirror {
		opts.Issues = false
		opts.Milestones = false
		opts.Labels = false
		opts.Comments = false
		opts.PullRequests = false
		opts.Releases = false
	}
	if gitServiceType == api.CodeCommitService {
		opts.AWSAccessKeyID = form.AWSAccessKeyID
		opts.AWSSecretAccessKey = form.AWSSecretAccessKey
	}

	if !opts.Mirror { // slithub: BR-MIG-01-013
		if err := repo_service.CheckCreateRepository(ctx, ctx.Doer, repoOwner, opts.RepoName, false); err != nil { // slithub: BR-MIG-01-013
			handleMigrateError(ctx, repoOwner, err) // slithub: BR-MIG-01-013
			return                                  // slithub: BR-MIG-01-013
		} // slithub: BR-MIG-01-013
		if err := migrations.PrecheckPrivateEmail(ctx, ctx.Doer, opts); err != nil { // slithub: BR-MIG-04-005
			handleMigrateError(ctx, repoOwner, err) // slithub: BR-MIG-04-005
			return                                  // slithub: BR-MIG-04-005
		} // slithub: BR-MIG-04-005
		if err := task.MigrateRepository(ctx, ctx.Doer, repoOwner, opts); err != nil { // slithub: BR-MIG-01-013
			handleMigrateError(ctx, repoOwner, err) // slithub: BR-MIG-01-013
			return                                  // slithub: BR-MIG-01-013
		} // slithub: BR-MIG-01-013
		slithub_api.RespondImportStarted(ctx, repoOwner, opts.RepoName, importKey) // slithub: BR-MIG-01-013
		return                                                                     // slithub: BR-MIG-01-013
	} // slithub: BR-MIG-01-013
	if err := migrations.PrecheckPrivateEmail(ctx, ctx.Doer, opts); err != nil { // slithub: BR-MIG-04-005
		handleMigrateError(ctx, repoOwner, err) // slithub: BR-MIG-04-005
		return                                  // slithub: BR-MIG-04-005
	} // slithub: BR-MIG-04-005
	createdRepo, err := repo_service.CreateRepositoryDirectly(ctx, ctx.Doer, repoOwner, repo_service.CreateRepoOptions{
		Name:           opts.RepoName,
		Description:    opts.Description,
		OriginalURL:    slithub_importer.OriginalURL(form.CloneAddr), // slithub: BR-MIG-01-002
		GitServiceType: gitServiceType,
		IsPrivate:      opts.Private || setting.Repository.ForcePrivate,
		IsMirror:       opts.Mirror,
		Status:         repo_model.RepositoryBeingMigrated,
	}, false)
	if err != nil {
		handleMigrateError(ctx, repoOwner, err)
		return
	}

	opts.MigrateToRepoID = createdRepo.ID

	doLongTimeMigrate := func(ctx gocontext.Context, doer *user_model.User) (migratedRepo *repo_model.Repository, retErr error) {
		defer func() {
			if e := recover(); e != nil {
				log.Error("MigrateRepository panic: %v\n%s", e, log.Stack(2))
				if errDelete := repo_service.DeleteRepositoryDirectly(ctx, createdRepo.ID); errDelete != nil {
					log.Error("Unable to delete repo after MigrateRepository panic: %v", errDelete)
				}
				retErr = errors.New("MigrateRepository panic") // no idea why it would happen, just legacy code
			}
		}()

		migratedRepo, err := migrations.MigrateRepository(ctx, doer, repoOwner.Name, opts, nil)
		if err != nil {
			return nil, err
		}
		notify_service.MigrateRepository(ctx, doer, repoOwner, migratedRepo)
		return migratedRepo, nil
	}

	// use a background context, don't cancel the migration even if the client goes away
	// HammerContext doesn't seem right (from https://github.com/go-gitea/gitea/pull/9335/files)
	// There are other abuses, maybe most HammerContext abuses should be fixed together in the future.
	migratedRepo, err := doLongTimeMigrate(graceful.GetManager().HammerContext(), ctx.Doer)
	if err != nil {
		handleMigrateError(ctx, repoOwner, err)
		return
	}

	slithub_api.RespondImportFinished(ctx, convert.ToRepo(ctx, migratedRepo, access_model.Permission{AccessMode: perm.AccessModeAdmin}), importKey) // slithub: BR-MIG-01-013
}

func handleMigrateError(ctx *context.APIContext, repoOwner *user_model.User, err error) {
	var (
		errNameReserved          db.ErrNameReserved
		errNameCharsNotAllowed   db.ErrNameCharsNotAllowed
		errNamePatternNotAllowed db.ErrNamePatternNotAllowed
		errPrivateEmail          *slithub_migimport.ErrPrivateEmail // slithub: BR-MIG-04-005
	)
	switch {
	case repo_model.IsErrRepoAlreadyExist(err):
		ctx.APIError(http.StatusConflict, "The repository with the same name already exists.")
	case repo_model.IsErrRepoFilesAlreadyExist(err):
		ctx.APIError(http.StatusConflict, "Files already exist for this repository. Adopt them or delete them.")
	case migrations.IsRateLimitError(err):
		ctx.APIError(http.StatusUnprocessableEntity, "Remote visit addressed rate limitation.")
	case migrations.IsTwoFactorAuthError(err):
		ctx.APIError(http.StatusUnprocessableEntity, "Remote visit required two factors authentication.")
	case repo_model.IsErrReachLimitOfRepo(err):
		ctx.APIError(http.StatusUnprocessableEntity, fmt.Sprintf("You have already reached your limit of %d repositories.", repoOwner.MaxCreationLimit()))
	case errors.As(err, &errNameReserved):
		ctx.APIError(http.StatusUnprocessableEntity, fmt.Sprintf("The username '%s' is reserved.", errNameReserved.Name))
	case errors.As(err, &errNameCharsNotAllowed):
		ctx.APIError(http.StatusUnprocessableEntity, fmt.Sprintf("The username '%s' contains invalid characters.", errNameCharsNotAllowed.Name))
	case errors.As(err, &errNamePatternNotAllowed):
		ctx.APIError(http.StatusUnprocessableEntity, fmt.Sprintf("The pattern '%s' is not allowed in a username.", errNamePatternNotAllowed.Pattern))
	case git.IsErrInvalidCloneAddr(err):
		ctx.APIError(http.StatusUnprocessableEntity, err.Error())
	case base.IsErrNotSupported(err):
		ctx.APIError(http.StatusUnprocessableEntity, err.Error())
	case errors.As(err, &errPrivateEmail): // slithub: BR-MIG-04-005
		ctx.APIError(http.StatusUnprocessableEntity, err.Error()) // slithub: BR-MIG-04-005
	case errors.Is(err, util.ErrUnprocessableContent): // slithub: BR-REPO-01-029
		ctx.APIErrorAuto(err) // slithub: BR-REPO-01-029
	case errors.Is(err, util.ErrPermissionDenied): // slithub: BR-MIG-04-001
		ctx.APIErrorAuto(err) // slithub: BR-MIG-04-001
	default:
		err = util.SanitizeErrorCredentialURLs(err)
		if migrations.IsAuthenticationError(err) {
			ctx.APIError(http.StatusUnprocessableEntity, fmt.Sprintf("Authentication failed: %v.", err))
		} else if _, ok := gitcmd.ErrorAsStderr(err); ok {
			ctx.APIError(http.StatusUnprocessableEntity, fmt.Sprintf("Migration failed: %v.", err))
		} else {
			ctx.APIErrorInternal(err)
		}
	}
}

func handleRemoteAddrError(ctx *context.APIContext, err error) {
	if addrErr, ok := err.(*git.ErrInvalidCloneAddr); ok {
		switch {
		case addrErr.IsURLError:
			ctx.APIError(http.StatusUnprocessableEntity, "The provided URL is invalid.")
		case addrErr.IsPermissionDenied:
			if addrErr.LocalPath {
				ctx.APIError(http.StatusUnprocessableEntity, "You are not allowed to import local repositories.")
			} else {
				ctx.APIError(http.StatusUnprocessableEntity, "You can not import from disallowed hosts.")
			}
		case addrErr.IsInvalidPath:
			ctx.APIError(http.StatusUnprocessableEntity, "Invalid local path, it does not exist or not a directory.")
		default:
			ctx.APIErrorInternal(fmt.Errorf("unknown error type (ErrInvalidCloneAddr): %w", err))
		}
	} else {
		ctx.APIErrorInternal(err)
	}
}
