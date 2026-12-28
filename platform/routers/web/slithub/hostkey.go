// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"

	"gitea.dev/modules/setting"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	slithub_hostkey "gitea.dev/services/slithub/hostkey"
)

const tplSSHHostKeys templates.TplName = "slithub/admin/ssh_host_keys"

// SSHHostKeys shows the host key fingerprints of the built-in SSH server (GET /-/admin/ssh-host-keys, BR-ADMIN-08-005).
func SSHHostKeys(ctx *context.Context) {
	ctx.Data["Title"] = ctx.Tr("slithub.admin.ssh_host_keys")
	ctx.Data["PageIsAdminSlithubSSHHostKeys"] = true
	keys, err := slithub_hostkey.List(ctx, ctx.Doer)
	if err != nil {
		ctx.ServerError("slithub hostkey List", err)
		return
	}
	ctx.Data["HostKeys"] = keys
	ctx.HTML(http.StatusOK, tplSSHHostKeys)
}

// AdminOnlyNotFound answers 404 to a signed-in non-administrator before the admin guard's 403,
// so the host key pages do not reveal themselves (X8-29 part I, BR-ADMIN-08-005 #9).
func AdminOnlyNotFound(ctx *context.Context) {
	if ctx.Doer == nil || !ctx.Doer.IsAdmin {
		ctx.NotFound(nil)
	}
}

// SSHHostKeysRotatePost rotates every host key (POST /-/admin/ssh-host-keys/rotate).
func SSHHostKeysRotatePost(ctx *context.Context) {
	link := setting.AppSubURL + "/-/admin/ssh-host-keys"
	if _, err := slithub_hostkey.Rotate(ctx, ctx.Doer); err != nil {
		if errors.Is(err, util.ErrAlreadyExist) {
			ctx.Flash.Error(ctx.Tr("slithub.hostkey.not_builtin"))
			ctx.Redirect(link)
			return
		}
		ctx.ServerError("slithub hostkey Rotate", err)
		return
	}
	ctx.Flash.Success(ctx.Tr("slithub.hostkey.rotated"))
	ctx.Redirect(link)
}
