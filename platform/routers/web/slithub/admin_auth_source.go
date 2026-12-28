// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"gitea.dev/models/auth"
	slithub_directory_model "gitea.dev/models/slithub/directory"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/templates"
	"gitea.dev/services/auth/source/ldap"
	"gitea.dev/services/auth/source/oauth2"
	"gitea.dev/services/context"
	slithub_directory "gitea.dev/services/slithub/directory"
)

// KeepBindPassword copies the stored bind password into the new LDAP config when the form field was left empty
// (contract S17 D2: the edit page never shows the password; an empty field keeps it). It answers false when the field
// is empty, a bind password is stored, and the host, port, security protocol, bind DN or CA file changed (cleared
// included) or SkipVerify was turned on: the password must be entered again (X10-22, X11-21, BR-IAM-02-006). A source without a stored password saves as before.
func KeepBindPassword(config, stored auth.Config, formPassword string) (auth.Config, bool) {
	next, ok := config.(*ldap.Source)
	if !ok || formPassword != "" {
		return config, true
	}
	if prev, ok := stored.(*ldap.Source); ok {
		connChanged := next.Host != prev.Host || next.Port != prev.Port || next.SecurityProtocol != prev.SecurityProtocol ||
			next.BindDN != prev.BindDN || (next.SkipVerify && !prev.SkipVerify) ||
			next.SlithubTLSCAFile != prev.SlithubTLSCAFile // slithub: BR-IAM-02-006
		if prev.BindPassword != "" && connChanged {
			return config, false
		}
		next.BindPassword = prev.BindPassword
	}
	return next, true
}

// DropInactiveBind removes the bind DN and password from a simple-auth LDAP configuration: that type shows neither
// field, but the posted form can still hold what was typed for the bind-DN type (contract S45b D17).
func DropInactiveBind(config auth.Config, typ auth.Type) {
	if src, ok := config.(*ldap.Source); ok && typ == auth.DLDAP {
		src.BindDN, src.BindPassword = "", ""
	}
}

// DropInactiveNewLDAP clears what the New form hides for the selected LDAP type; hidden controls stay enabled in the
// browser, so the server discards them (contract S45b D13). Attributes-in-bind, synchronization and paged search are
// shown for the bind-DN type only, the user DN for simple auth only; the user base is shared. The edit page and every
// other type keep the posted values.
func DropInactiveNewLDAP(src *auth.Source) {
	cfg, ok := src.Cfg.(*ldap.Source)
	if !ok {
		return
	}
	switch src.Type {
	case auth.DLDAP:
		cfg.AttributesInBind, cfg.SearchPageSize, src.IsSyncEnabled = false, 0, false
	case auth.LDAP:
		cfg.UserDN = ""
	}
}

// StoredClientSecret answers the client secret of a stored OAuth2 source, else "" (contract S45 D8: the edit page never
// prints it, an empty field keeps it).
func StoredClientSecret(stored auth.Config) string {
	if src, ok := stored.(*oauth2.Source); ok {
		return src.ClientSecret
	}
	return ""
}

// RefuseReservedName re-renders the source form with the reserved-name rule when the name org-<number> is not the
// source's own organisation name (X10-10); true when it wrote the response.
func RefuseReservedName(ctx *context.Context, src *auth.Source, tpl templates.TplName, form any) bool {
	if slithub_directory.CheckSourceName(src) == nil {
		return false
	}
	ctx.Data["Err_Name"] = true
	ctx.RenderWithErrDeprecated(ctx.Tr("slithub.directory.source_name_reserved"), tpl, form)
	return true
}

// AddSourceOptions puts the slithub options of a source on the edit page; false after a server error.
func AddSourceOptions(ctx *context.Context, sourceID int64) bool {
	o, err := slithub_directory_model.GetOptions(ctx, sourceID)
	if err != nil {
		ctx.ServerError("slithub GetOptions", err)
		return false
	}
	ctx.Data["SlithubSourceOptions"] = o
	return true
}

// SaveSourceOptions stores the sign-in switch of every source and the auto-registration flag of an OAuth2 source
// from the admin form; false after a server error (BR-IAM-02-026, -033).
func SaveSourceOptions(ctx *context.Context, source *auth.Source) bool {
	autoRegister := optional.None[bool]()
	if source.IsOAuth2() || source.IsSAML() {
		autoRegister = optional.Some(ctx.FormBool("slithub_auto_register"))
	}
	if err := slithub_directory.SetSourceOptions(ctx, ctx.Doer, source.ID, optional.Some(ctx.FormBool("slithub_signin_enabled")), autoRegister); err != nil {
		ctx.ServerError("slithub SetSourceOptions", err)
		return false
	}
	return true
}
