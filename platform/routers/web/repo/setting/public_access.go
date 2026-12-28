// Copyright 2025 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package setting

import (
	std_context "context" // slithub: BR-GOV-02-001
	"net/http"
	"slices"
	"strconv"

	"gitea.dev/models/perm"
	"gitea.dev/models/repo"
	"gitea.dev/models/unit"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/templates"
	"gitea.dev/services/context"
	slithub_audit "gitea.dev/services/slithub/audit" // slithub: BR-GOV-02-001
)

const tplRepoSettingsPublicAccess templates.TplName = "repo/settings/public_access"

func parsePublicAccessMode(permission string, allowed []string) (ret struct {
	AnonymousAccessMode, EveryoneAccessMode perm.AccessMode
},
) {
	ret.AnonymousAccessMode = perm.AccessModeNone
	ret.EveryoneAccessMode = perm.AccessModeNone

	// if site admin forces repositories to be private, then do not allow any other access mode,
	// otherwise the "force private" setting would be bypassed
	if setting.Repository.ForcePrivate {
		return ret
	}
	if !slices.Contains(allowed, permission) {
		return ret
	}
	switch permission {
	case paAnonymousRead:
		ret.AnonymousAccessMode = perm.AccessModeRead
	case paEveryoneRead:
		ret.EveryoneAccessMode = perm.AccessModeRead
	case paEveryoneWrite:
		ret.EveryoneAccessMode = perm.AccessModeWrite
	}
	return ret
}

const (
	paNotSet        = "not-set"
	paAnonymousRead = "anonymous-read"
	paEveryoneRead  = "everyone-read"
	paEveryoneWrite = "everyone-write"
)

type repoUnitPublicAccess struct {
	UnitType          unit.Type
	FormKey           string
	DisplayName       string
	PublicAccessTypes []string
	UnitPublicAccess  string
}

func repoUnitPublicAccesses(ctx *context.Context) []*repoUnitPublicAccess {
	accesses := []*repoUnitPublicAccess{
		{
			UnitType:          unit.TypeCode,
			DisplayName:       ctx.Locale.TrString("repo.code"),
			PublicAccessTypes: []string{paAnonymousRead, paEveryoneRead},
		},
		{
			UnitType:          unit.TypeIssues,
			DisplayName:       ctx.Locale.TrString("issues"),
			PublicAccessTypes: []string{paAnonymousRead, paEveryoneRead},
		},
		{
			UnitType:          unit.TypePullRequests,
			DisplayName:       ctx.Locale.TrString("pull_requests"),
			PublicAccessTypes: []string{paAnonymousRead, paEveryoneRead},
		},
		{
			UnitType:          unit.TypeReleases,
			DisplayName:       ctx.Locale.TrString("repo.releases"),
			PublicAccessTypes: []string{paAnonymousRead, paEveryoneRead},
		},
		{
			UnitType:          unit.TypeWiki,
			DisplayName:       ctx.Locale.TrString("repo.wiki"),
			PublicAccessTypes: []string{paAnonymousRead, paEveryoneRead, paEveryoneWrite},
		},
		{
			UnitType:          unit.TypeProjects,
			DisplayName:       ctx.Locale.TrString("repo.projects"),
			PublicAccessTypes: []string{paAnonymousRead, paEveryoneRead},
		},
		{
			UnitType:          unit.TypePackages,
			DisplayName:       ctx.Locale.TrString("repo.packages"),
			PublicAccessTypes: []string{paAnonymousRead, paEveryoneRead},
		},
		{
			UnitType:          unit.TypeActions,
			DisplayName:       ctx.Locale.TrString("repo.actions"),
			PublicAccessTypes: []string{paAnonymousRead, paEveryoneRead},
		},
	}
	for _, ua := range accesses {
		ua.FormKey = "repo-unit-access-" + strconv.Itoa(int(ua.UnitType))
		for _, u := range ctx.Repo.Repository.Units {
			if u.Type == ua.UnitType {
				ua.UnitPublicAccess = paNotSet
				switch {
				case u.EveryoneAccessMode == perm.AccessModeWrite:
					ua.UnitPublicAccess = paEveryoneWrite
				case u.EveryoneAccessMode == perm.AccessModeRead:
					ua.UnitPublicAccess = paEveryoneRead
				case u.AnonymousAccessMode == perm.AccessModeRead:
					ua.UnitPublicAccess = paAnonymousRead
				}
				break
			}
		}
	}
	return slices.DeleteFunc(accesses, func(ua *repoUnitPublicAccess) bool {
		return ua.UnitPublicAccess == ""
	})
}

func PublicAccess(ctx *context.Context) {
	ctx.Data["PageIsSettingsPublicAccess"] = true
	ctx.Data["RepoUnitPublicAccesses"] = repoUnitPublicAccesses(ctx)
	ctx.Data["GlobalForcePrivate"] = setting.Repository.ForcePrivate
	if setting.Repository.ForcePrivate {
		ctx.Flash.Error(ctx.Tr("form.repository_force_private"), true)
	}
	ctx.HTML(http.StatusOK, tplRepoSettingsPublicAccess)
}

func PublicAccessPost(ctx *context.Context) {
	accesses := repoUnitPublicAccesses(ctx)
	if err := slithub_audit.ChangeUnits(ctx, ctx.Repo.Repository, func(dbCtx std_context.Context) error { // slithub: BR-GOV-02-001
		for _, ua := range accesses { // slithub: BR-GOV-02-001
			formVal := ctx.FormString(ua.FormKey)                            // slithub: BR-GOV-02-001
			parsed := parsePublicAccessMode(formVal, ua.PublicAccessTypes)   // slithub: BR-GOV-02-001
			if err := repo.UpdateRepoUnitPublicAccess(dbCtx, &repo.RepoUnit{ // slithub: BR-GOV-02-001
				RepoID:              ctx.Repo.Repository.ID,     // slithub: BR-GOV-02-001
				Type:                ua.UnitType,                // slithub: BR-GOV-02-001
				AnonymousAccessMode: parsed.AnonymousAccessMode, // slithub: BR-GOV-02-001
				EveryoneAccessMode:  parsed.EveryoneAccessMode,  // slithub: BR-GOV-02-001
			}); err != nil { // slithub: BR-GOV-02-001
				return err // slithub: BR-GOV-02-001
			} // slithub: BR-GOV-02-001
		}
		return nil // slithub: BR-GOV-02-001
	}); err != nil { // slithub: BR-GOV-02-001
		ctx.ServerError("UpdateRepoUnitPublicAccess", err) // slithub: BR-GOV-02-001
		return                                             // slithub: BR-GOV-02-001
	}
	ctx.Flash.Success(ctx.Tr("repo.settings.update_settings_success"))
	ctx.Redirect(ctx.Repo.Repository.Link() + "/settings/public_access")
}
