// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"
	"net/url"

	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	slithub_importer "gitea.dev/services/slithub/importer"
	slithub_setting "gitea.dev/services/slithub/setting"
)

const tplImportSources templates.TplName = "slithub/admin/import_sources"

type importSourceBox struct {
	Key, Title string
	Enabled    bool
}

func importSourcesNow() map[string]bool {
	current := make(map[string]bool, len(registry.ImportSources))
	for _, key := range registry.ImportSources {
		current[key] = slithub_importer.Enabled(key)
	}
	return current
}

// changedSourceValues is the registry values of the boxes that differ from the current state; an unticked box is not sent.
func changedSourceValues(form url.Values, current map[string]bool) map[string]any {
	values := map[string]any{}
	for _, key := range registry.ImportSources {
		if on := form.Get("source_"+key) != ""; on != current[key] {
			values[registry.KeyImportEnabled(key)] = on
		}
	}
	return values
}

// ImportSources renders the switches of the built-in importers (BR-MIG-01-001).
func ImportSources(ctx *context.Context) {
	current := importSourcesNow()
	boxes := make([]importSourceBox, 0, len(registry.ImportSources))
	for _, key := range registry.ImportSources {
		boxes = append(boxes, importSourceBox{Key: key, Title: slithub_importer.Title(key), Enabled: current[key]})
	}
	ctx.Data["Title"] = ctx.Tr("slithub.import.sources_title")
	ctx.Data["PageIsAdminSlithubImportSources"] = true
	ctx.Data["Sources"] = boxes
	ctx.HTML(http.StatusOK, tplImportSources)
}

// ImportSourcesPost saves the changed switches in one transaction.
func ImportSourcesPost(ctx *context.Context) {
	back := setting.AppSubURL + "/-/admin/import_sources"
	if err := ctx.Req.ParseForm(); err != nil {
		ctx.HTTPError(http.StatusBadRequest)
		return
	}
	if values := changedSourceValues(ctx.Req.PostForm, importSourcesNow()); len(values) > 0 {
		if err := slithub_setting.SetManyAs(ctx, ctx.Doer, slithub_setting.ScopeInstance(), values, nil); err != nil {
			if !errors.Is(err, util.ErrPermissionDenied) && !errors.Is(err, util.ErrUnprocessableContent) && !errors.Is(err, util.ErrInvalidArgument) {
				ctx.ServerError("ImportSourcesPost", err)
				return
			}
			ctx.Flash.Error(err.Error())
			ctx.Redirect(back)
			return
		}
	}
	ctx.Flash.Success(ctx.Tr("slithub.import.sources_saved"))
	ctx.Redirect(back)
}
