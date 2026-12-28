// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package scim is the SCIM 2.0 provisioning service of contract S24 (BR-IAM-03-015 to -019): users and groups
// from the IdP, the SCIM token and managed accounts. Every function takes the doer and checks it.
package scim

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	audit_model "gitea.dev/models/audit"
	slithub_scim_model "gitea.dev/models/slithub/scim"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/container"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
	"gitea.dev/services/mailer"
)

// Audit actions (D18).
var (
	ActionUserCreate        = audit_model.Define("scim_user_create", "SCIM created user {scope}.")
	ActionUserLink          = audit_model.Define("scim_user_link", "SCIM linked user {scope} to the IdP.")
	ActionUserUpdate        = audit_model.Define("scim_user_update", "SCIM updated user {scope}.")
	ActionUserDeprovision   = audit_model.Define("scim_user_deprovision", "SCIM deprovisioned user {scope}.")
	ActionUserReinstate     = audit_model.Define("scim_user_reinstate", "SCIM reinstated user {scope}.")
	ActionGroupLink         = audit_model.Define("scim_group_link", "SCIM linked team {team} of {scope}.")
	ActionGroupUnlink       = audit_model.Define("scim_group_unlink", "SCIM unlinked team {team} of {scope}.")
	ActionGroupUpdate       = audit_model.Define("scim_group_update", "SCIM changed the IdP group of team {team} of {scope}.")
	ActionGroupMemberAdd    = audit_model.Define("scim_group_member_add", "SCIM added a member to team {team} of {scope}.")
	ActionGroupMemberRemove = audit_model.Define("scim_group_member_remove", "SCIM removed a member from team {team} of {scope}.")
	ActionTokenGenerate     = audit_model.Define("scim_token_generate", "Generated the SCIM token.")
	ActionUserReject        = audit_model.Define("scim_user_reject", "SCIM change of user {scope} refused.")
)

// SCIM schema URNs (RFC 7643, RFC 7644).
const (
	SchemaUser      = "urn:ietf:params:scim:schemas:core:2.0:User"
	SchemaGroup     = "urn:ietf:params:scim:schemas:core:2.0:Group"
	SchemaList      = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	SchemaError     = "urn:ietf:params:scim:api:messages:2.0:Error"
	SchemaSPConfig  = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
	SchemaResType   = "urn:ietf:params:scim:schemas:core:2.0:ResourceType"
	SchemaPatchOp   = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	AccountName     = "scim-provisioner" // D2: the dedicated token account
	scimTypeValue   = "invalidValue"
	scimTypeUnique  = "uniqueness"
	scimTypeFilter  = "invalidFilter"
	scimTypeSyntax  = "invalidSyntax"
	scimTypeMissing = ""
)

// Error is a SCIM error (RFC 7644 3.12): status, scimType and a detail "<field>: rule <rule>: ..." (D6).
type Error struct {
	Status int
	Type   string
	Detail string
}

func (e *Error) Error() string { return e.Detail }

func newErr(status int, typ, format string, args ...any) *Error {
	return &Error{Status: status, Type: typ, Detail: fmt.Sprintf(format, args...)}
}

func errNotFound() *Error {
	return newErr(http.StatusNotFound, scimTypeMissing, "id: rule exists: resource not found")
}

func mayProvision(doer *user_model.User) error {
	if doer == nil || !doer.IsAdmin {
		return util.ErrPermissionDenied
	}
	return nil
}

var instance = registry.Scope{Kind: registry.ScopeInstance}

// onVerifiedDomain reports whether email is on a domain of scim.verified_domains (read at each use, D15).
func onVerifiedDomain(email string) bool {
	at := strings.LastIndexByte(email, '@')
	if at < 0 {
		return false
	}
	domain := strings.ToLower(email[at+1:])
	for d := range strings.SplitSeq(registry.String(registry.KeySCIMVerifiedDomains, instance), ",") {
		if d = strings.ToLower(strings.TrimSpace(d)); d != "" && d == domain {
			return true
		}
	}
	return false
}

// IsManaged reports whether u is a managed account: SCIM-mapped or with a primary e-mail on a verified domain (D15).
func IsManaged(ctx context.Context, u *user_model.User) bool {
	if u == nil || u.ID <= 0 || !u.IsIndividual() {
		return false
	}
	return onVerifiedDomain(u.Email) || slithub_scim_model.IsSCIMUser(ctx, u.ID)
}

// managedFeatures are the self-service features the IdP owns for a managed user: identity (019 #3) and lifecycle
// (019, D-85: deletion).
var managedFeatures = []string{setting.UserFeatureChangeUsername, setting.UserFeatureChangeFullName, setting.UserFeatureDeletion}

// PrimaryEmailLocked reports whether u may not make another address primary (019, D-85).
func PrimaryEmailLocked(ctx context.Context, u *user_model.User) bool {
	return IsManaged(ctx, u)
}

// DisabledFeatures is upstream's disabled feature set of u plus change_username, change_full_name and deletion for
// a managed user (019 #3, 019 lifecycle).
func DisabledFeatures(ctx context.Context, u *user_model.User) *container.Set[string] {
	base := user_model.DisabledFeaturesWithLoginType(u)
	if !IsManaged(ctx, u) {
		return base
	}
	s := base.Union(container.SetOf(managedFeatures...))
	return &s
}

// FeatureDisabled is upstream's IsFeatureDisabledWithLoginType, or a managed user with one of the IdP features (019 #3,
// 019 lifecycle).
func FeatureDisabled(ctx context.Context, u *user_model.User, feature string) bool {
	if user_model.IsFeatureDisabledWithLoginType(u, feature) {
		return true
	}
	return container.SetOf(managedFeatures...).Contains(feature) && IsManaged(ctx, u)
}

// WelcomeIfManaged sends upstream's welcome mail to u when its e-mail is on a verified domain and the caller has not
// sent it already (D16, 019 #2).
func WelcomeIfManaged(ctx context.Context, u *user_model.User, alreadySent bool) {
	if alreadySent || u == nil || !onVerifiedDomain(u.Email) {
		return
	}
	log.Trace("scim: welcome mail for managed user %d", u.ID)
	mailer.SendRegisterNotifyMail(u)
}
