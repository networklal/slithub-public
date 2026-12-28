// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package directory holds the business rules of contract S17: bind credential rotation audit, per-source
// sign-in and auto-registration options, the global external sign-in switch and private-fork removal after
// directory group sync, and the audit and name rule of authentication sources. Of services/auth/source it imports only
// the SAML configuration type, which imports no slithub package.
package directory

import (
	"context"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_directory_model "gitea.dev/models/slithub/directory"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	"gitea.dev/services/slithub/adminflag"
	slithub_audit "gitea.dev/services/slithub/audit"

	"github.com/markbates/goth"
)

var (
	ActionBindCredentialRotate = audit_model.Define("bind_credential_rotate", "Rotated the bind credential of an authentication source.")
	ActionSourceSigninUpdate   = audit_model.Define("source_signin_update", "Changed sign-in options of an authentication source.")
	ActionForkRemove           = audit_model.Define("fork_remove", "Removed a private fork after directory group sync removed access.")
)

// autoRegRefusedKey carries the refusal through the link-account session, like upstream __giteaAutoRegMissingFields.
const autoRegRefusedKey = "__slithubAutoRegRefused"

var instance = registry.Scope{Kind: registry.ScopeInstance}

// BindState is the decrypted bind credential before a save; it lives in memory only.
type BindState struct {
	SourceID           int64
	Name, DN, Password string
}

// BindSnapshot reads the stored bind credential of an LDAP or DLDAP source; nil for other types or on error.
func BindSnapshot(ctx context.Context, sourceID int64) *BindState {
	dn, pw, ok, err := slithub_directory_model.BindCredential(ctx, sourceID)
	if err != nil {
		log.Error("directory: read bind credential of source %d failed", sourceID)
		return nil
	}
	if !ok {
		return nil
	}
	name := ""
	if src, err := auth.GetSourceByID(ctx, sourceID); err == nil {
		name = src.Name
	}
	return &BindState{SourceID: sourceID, Name: name, DN: dn, Password: pw}
}

// RecordBindRotation compares the stored credential with prev and records bind_credential_rotate when the DN or
// the password changed (never the values); errors are logged (A-81).
func RecordBindRotation(ctx context.Context, prev *BindState) {
	if prev == nil {
		return
	}
	dn, pw, ok, err := slithub_directory_model.BindCredential(ctx, prev.SourceID)
	if err != nil {
		log.Error("directory: re-read bind credential of source %d failed", prev.SourceID)
		return
	}
	if !ok {
		return
	}
	after := map[string]any{"source": prev.Name}
	if dn != prev.DN {
		after["bind_dn"] = "changed"
	}
	if pw != prev.Password {
		after["bind_password"] = "changed"
	}
	if len(after) == 1 {
		return
	}
	if err := db.WithTx(ctx, func(ctx context.Context) error {
		return slithub_audit.RecordTx(ctx, adminflag.Doer(ctx), ActionBindCredentialRotate, audit.ScopeSystem(), map[string]any{"source": prev.Name}, after)
	}); err != nil {
		log.Error("directory: record bind_credential_rotate for source %d: %v", prev.SourceID, err)
	}
}

func builtIn(t auth.Type) bool { return t == auth.NoType || t == auth.Plain }

func signinEnabled(ctx context.Context, sourceID int64) bool {
	o, err := slithub_directory_model.GetOptions(ctx, sourceID)
	if err != nil {
		log.Error("directory: read options of source %d: %v", sourceID, err)
		return false
	}
	return o.SigninEnabled
}

// SigninAllowed reports whether src may be used to sign in: active, and for an external source also the global
// switch and its own sign-in switch (contract S17 D8, D9).
func SigninAllowed(ctx context.Context, src *auth.Source) bool {
	if src == nil || !src.IsActive {
		return false
	}
	if builtIn(src.Type) {
		return true
	}
	return registry.Bool(registry.KeyAuthExternalSigninEnabled, instance) && signinEnabled(ctx, src.ID)
}

// VisibleProviders keeps the providers whose source (looked up by display name, the source name) passes SigninAllowed.
func VisibleProviders[P interface{ DisplayName() string }](ctx context.Context, ps []P) []P {
	out := make([]P, 0, len(ps))
	for _, p := range ps {
		src, err := auth.GetActiveOAuth2SourceByAuthName(ctx, p.DisplayName())
		if err != nil {
			log.Error("directory: look up provider %q: %v", p.DisplayName(), err)
			continue
		}
		if SigninAllowed(ctx, src) {
			out = append(out, p)
		}
	}
	return out
}

// SSPIOffered reports whether the sign-in pages may offer SSPI: global switch on and an active SSPI source with
// sign-in on.
func SSPIOffered(ctx context.Context) bool {
	if !registry.Bool(registry.KeyAuthExternalSigninEnabled, instance) {
		return false
	}
	srcs, err := db.Find[auth.Source](ctx, auth.FindSourcesOptions{IsActive: optional.Some(true), LoginType: auth.SSPI})
	if err != nil {
		log.Error("directory: list SSPI sources: %v", err)
		return false
	}
	for _, s := range srcs {
		if signinEnabled(ctx, s.ID) {
			return true
		}
	}
	return false
}

// SetSourceOptions changes the sign-in and auto-registration options of a source and records
// source_signin_update in the same transaction (R8). Only site administrators and the CLI may do it.
func SetSourceOptions(ctx context.Context, doer *user_model.User, sourceID int64, signin, autoRegister optional.Option[bool]) error {
	if doer == nil || (!doer.IsAdmin && doer.ID != user_model.CliUserID) {
		return util.ErrPermissionDenied
	}
	src, err := auth.GetSourceByID(ctx, sourceID)
	if err != nil {
		return err
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		o, err := slithub_directory_model.GetOptions(ctx, sourceID)
		if err != nil {
			return err
		}
		before := map[string]any{"source": src.Name, "signin_enabled": o.SigninEnabled, "auto_register": o.AutoRegister}
		if signin.ValueOrDefault(o.SigninEnabled) == o.SigninEnabled && autoRegister.ValueOrDefault(o.AutoRegister) == o.AutoRegister {
			return nil // X10-22: an unchanged save writes and records nothing
		}
		if signin.Has() {
			o.SigninEnabled = signin.Value()
		}
		if autoRegister.Has() {
			o.AutoRegister = autoRegister.Value()
		}
		if err := slithub_directory_model.SaveOptions(ctx, o); err != nil {
			return err
		}
		after := map[string]any{"source": src.Name, "signin_enabled": o.SigninEnabled, "auto_register": o.AutoRegister}
		return slithub_audit.RecordTx(ctx, doer, ActionSourceSigninUpdate, audit.ScopeSystem(), before, after)
	})
}

// DeleteOptions removes the options row of a deleted source.
func DeleteOptions(ctx context.Context, sourceID int64) error {
	return slithub_directory_model.DeleteOptions(ctx, sourceID)
}

// AutoRegisterAllowed reports whether a first sign-in through src may create an account: both upstream instance
// switches and the provider listed (contract S17 D10).
func AutoRegisterAllowed(ctx context.Context, src *auth.Source) bool {
	if setting.Service.AllowOnlyInternalRegistration || !setting.OAuth2Client.EnableAutoRegistration || src == nil {
		return false
	}
	o, err := slithub_directory_model.GetOptions(ctx, src.ID)
	if err != nil {
		log.Error("directory: read options of source %d: %v", src.ID, err)
		return false
	}
	return o.AutoRegister
}

// MarkAutoRegisterRefused records in the goth user that auto-registration was refused.
func MarkAutoRegisterRefused(g *goth.User) {
	if g.RawData == nil {
		g.RawData = map[string]any{}
	}
	g.RawData[autoRegRefusedKey] = true
}

// AutoRegisterRefused reports the mark set by MarkAutoRegisterRefused.
func AutoRegisterRefused(raw map[string]any) bool {
	v, _ := raw[autoRegRefusedKey].(bool)
	return v
}
