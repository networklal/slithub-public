// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	"gitea.dev/modules/templates"
	"gitea.dev/services/context"
	slithub_entitlement "gitea.dev/services/slithub/entitlement"
)

const tplFeatures templates.TplName = "slithub/help/features"

// Features lists the entitlement catalog for a signed-in user (GET /-/features, BR-PLANS-01-001).
func Features(ctx *context.Context) {
	list, err := slithub_entitlement.List(ctx.Doer)
	if err != nil {
		ctx.ServerError("entitlement.List", err)
		return
	}
	ctx.Data["Title"] = ctx.Tr("slithub.features.title")
	ctx.Data["Features"] = list
	ctx.HTML(http.StatusOK, tplFeatures)
}
