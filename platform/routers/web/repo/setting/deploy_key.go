// Copyright 2023 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package setting

import (
	"errors"
	"net/http"
	"strings" // slithub: BR-REPO-03-031
	"time"    // slithub: BR-REPO-03-031

	asymkey_model "gitea.dev/models/asymkey"
	"gitea.dev/models/db"
	deploykey_model "gitea.dev/models/deploykey"
	"gitea.dev/models/perm"
	slithub_keyusage "gitea.dev/models/slithub/keyusage" // slithub: BR-IAM-05-023
	"gitea.dev/modules/htmlutil"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/util"
	slithub_web "gitea.dev/routers/web/slithub" // slithub: BR-REPO-03-031
	asymkey_service "gitea.dev/services/asymkey"
	"gitea.dev/services/context"
	"gitea.dev/services/forms"
	slithub_credential "gitea.dev/services/slithub/credential"   // slithub: BR-REPO-03-031
	slithub_deploytoken "gitea.dev/services/slithub/deploytoken" // slithub: BR-IAM-05-020
)

func DeployKeys(ctx *context.Context) {
	ctx.Data["Title"] = ctx.Tr("repo.settings.deploy_keys")
	ctx.Data["PageIsSettingsKeys"] = true
	ctx.Data["DisableSSH"] = setting.SSH.Disabled

	keys, err := db.Find[deploykey_model.DeployKey](ctx, deploykey_model.ListDeployKeysOptions{RepoID: ctx.Repo.Repository.ID})
	if err != nil {
		ctx.ServerError("ListDeployKeys", err)
		return
	}
	ctx.Data["RepoDeployKeys"] = keys
	if ctx.Data["SlithubDeployKeyExpiry"], err = slithub_credential.DeployKeyExpiries(ctx, keys); err != nil { // slithub: BR-REPO-03-031
		ctx.ServerError("DeployKeyExpiries", err) // slithub: BR-REPO-03-031
		return                                    // slithub: BR-REPO-03-031
	} // slithub: BR-REPO-03-031
	ctx.HTML(http.StatusOK, tplDeployKeys)
}

func DeployKeysPost(ctx *context.Context) {
	form := context.GetFetchActionForm[*forms.AddKeyForm](ctx)
	if form == nil {
		return
	}
	content, err := asymkey_model.CheckPublicKeyString(form.Content)
	if err != nil {
		if db.IsErrSSHDisabled(err) {
			ctx.JSONError(ctx.Tr("settings.ssh_disabled"))
		} else if asymkey_model.IsErrKeyUnableVerify(err) {
			ctx.JSONErrorWithField(ctx.Tr("form.unable_verify_ssh_key"), "content")
		} else if errors.Is(err, asymkey_model.ErrKeyIsPrivate) {
			ctx.JSONErrorWithField(ctx.Tr("form.must_use_public_key"), "content")
		} else {
			ctx.JSONErrorWithField(ctx.Tr("form.invalid_ssh_key", err.Error()), "content")
		}
		return
	}

	accessMode := util.Iif(form.IsWritable, perm.AccessModeWrite, perm.AccessModeRead)
	var expiresAt *time.Time                             // slithub: BR-REPO-03-031
	if s := strings.TrimSpace(form.ExpiresAt); s != "" { // slithub: BR-REPO-03-031
		if expiresAt = slithub_web.ParseExpiry(s); expiresAt == nil { // slithub: BR-REPO-03-031
			ctx.JSONErrorWithField(ctx.Tr("slithub.identity.expiry_format"), "expires_at") // slithub: BR-REPO-03-031
			return                                                                         // slithub: BR-REPO-03-031
		} // slithub: BR-REPO-03-031
	} // slithub: BR-REPO-03-031
	key, err := slithub_credential.AddDeployKey(ctx, ctx.Doer, ctx.Repo.Repository, form.Title, content, accessMode, expiresAt) // slithub: BR-REPO-03-031
	if err != nil {
		switch {
		case errors.Is(err, util.ErrUnprocessableContent): // slithub: BR-REPO-03-031
			ctx.JSONErrorWithField(err.Error(), "expires_at") // slithub: BR-REPO-03-031
		case errors.Is(err, slithub_keyusage.ErrDeployKeyInUse): // slithub: BR-IAM-05-023
			ctx.JSONErrorWithField(ctx.Tr("slithub.sshkey.deploy_in_use"), "content") // slithub: BR-IAM-05-023
		case deploykey_model.IsErrDeployKeyAlreadyExist(err):
			ctx.JSONErrorWithField(ctx.Tr("repo.settings.key_been_used"), "content")
		case asymkey_model.IsErrKeyAlreadyExist(err):
			ctx.JSONErrorWithField(ctx.Tr("settings.ssh_key_been_used"), "content")
		case asymkey_model.IsErrKeyNameAlreadyUsed(err), deploykey_model.IsErrDeployKeyNameAlreadyUsed(err):
			ctx.JSONErrorWithField(ctx.Tr("repo.settings.key_name_used"), "title")
		default:
			ctx.ServerError("AddDeployKey", err)
		}
		return
	}

	ctx.Flash.Success(ctx.Tr("repo.settings.add_key_success", key.Name))
	ctx.JSONRedirect(ctx.Repo.RepoLink + "/settings/keys")
}

func DeleteDeployKey(ctx *context.Context) {
	key, err := asymkey_service.DeleteDeployKey(ctx, ctx.Repo.Repository, ctx.FormInt64("id"))
	if err != nil && !deploykey_model.IsErrDeployKeyNotExist(err) { // a key that is already gone leaves the caller with the state it asked for
		ctx.ServerError("DeleteDeployKey", err)
		return
	}
	if key != nil {
		ctx.Flash.Success(ctx.Tr("repo.settings.deploy_key_deletion_success", key.Name))
	}
	ctx.JSONRedirect(ctx.Repo.RepoLink + "/settings/keys")
}

func DeployKeyGenerateToken(ctx *context.Context) {
	form := context.GetFetchActionForm[*forms.AddDeployTokenForm](ctx)
	if form == nil {
		return
	}

	accessMode := util.Iif(form.IsWritable, perm.AccessModeWrite, perm.AccessModeRead)
	key, err := slithub_deploytoken.CreateFromKeysRoute(ctx, ctx.Doer, ctx.Repo.Repository, form.Title, accessMode, nil) // slithub: BR-IAM-05-020
	if err != nil {
		if deploykey_model.IsErrDeployKeyNameAlreadyUsed(err) {
			ctx.JSONErrorWithField(ctx.Tr("repo.settings.key_name_used"), "title")
		} else if e, ok := slithub_deploytoken.AsError(err); ok { // slithub: BR-IAM-05-020
			ctx.JSONError(e.Msg) // slithub: BR-IAM-05-020
		} else {
			ctx.ServerError("AddDeployToken", err)
		}
		return
	}

	ctx.Flash.Success(ctx.Tr("repo.settings.generate_deploy_token_success", htmlutil.HTMLFormat("<code>%s</code>", key.Token)))
	ctx.JSONRedirect(ctx.Repo.RepoLink + "/settings/keys")
}

func DeployKeyRegenerateToken(ctx *context.Context) {
	key, err := slithub_deploytoken.Regenerate(ctx, ctx.Doer, ctx.Repo.Repository, ctx.FormInt64("id")) // slithub: BR-IAM-05-020
	if err != nil {
		if deploykey_model.IsErrDeployKeyNotExist(err) {
			ctx.JSONErrorNotFound()
		} else if e, ok := slithub_deploytoken.AsError(err); ok { // slithub: BR-IAM-05-020
			ctx.JSONError(e.Msg) // slithub: BR-IAM-05-020
		} else {
			ctx.ServerError("RegenerateDeployToken", err)
		}
		return
	}

	ctx.Flash.Success(ctx.Tr("repo.settings.regenerate_deploy_token_success", htmlutil.HTMLFormat("<code>%s</code>", key.Token)))
	ctx.JSONRedirect(ctx.Repo.RepoLink + "/settings/keys")
}
