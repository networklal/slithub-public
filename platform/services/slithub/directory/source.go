// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package directory

import (
	"context"
	"crypto/sha256"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"strings" // slithub: BR-GOV-02-001

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/modules/json"
	"gitea.dev/modules/log"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	saml_source "gitea.dev/services/auth/source/saml"
	"gitea.dev/services/slithub/adminflag"
	slithub_audit "gitea.dev/services/slithub/audit"
)

// ActionAuthSourceUpdate records every create, edit and delete of an authentication source (X10-26, BR-ADMIN-01-016).
var ActionAuthSourceUpdate = audit_model.Define("auth_source_update", "Changed authentication source {auth_source}.")

// reservedSourceName is a naming rule, not a limit: the names org-<number> belong to organisation SAML sources
// (contract X10b item 3).
var reservedSourceName = regexp.MustCompile(`(?i)^org-[0-9]+$`)

var errReservedName = util.NewInvalidArgumentErrorf("name: rule reserved: names of the form org-<number> are kept for organisation SAML sources")

// CheckSourceName refuses a reserved name org-<number> unless src is the organisation SAML source of that name.
func CheckSourceName(src *auth.Source) error {
	if src == nil || !reservedSourceName.MatchString(src.Name) {
		return nil
	}
	if c, ok := src.Cfg.(*saml_source.Source); ok && src.Type == auth.SAML && c.OrgID != 0 && src.Name == fmt.Sprintf("org-%d", c.OrgID) {
		return nil
	}
	return errReservedName
}

// sourceFields maps the non-secret configuration fields recorded in auth_source_update to their metadata keys; a field
// list, not a limit (section 4.12).
var sourceFields = map[string]string{
	"Host": "host", "Port": "port", "SecurityProtocol": "security_protocol", "SkipVerify": "skip_verify",
	"UserBase": "user_base", "UserDN": "user_dn", "Filter": "filter", "AdminFilter": "admin_filter",
	"RestrictedFilter": "restricted_filter", "GroupsEnabled": "groups_enabled", "GroupDN": "group_dn",
	"GroupFilter": "group_filter", "Provider": "provider", "ClientID": "client_id",
	"OpenIDConnectAutoDiscoveryURL": "openid_connect_auto_discovery_url", "Scopes": "scopes", "AdminGroup": "admin_group",
	"RestrictedGroup": "restricted_group", "IdPEntityID": "idp_entity_id", "SSOURL": "sso_url",
	"RequireEncryptedAssertions": "require_encrypted_assertions", "OrgID": "org_id", "Auth": "auth",
	"AllowedDomains": "allowed_domains", "ForceSMTPS": "force_smtps",
	"Timeout": "timeout", "AttributeDisplayName": "attribute_display_name", "LowercaseUsername": "lowercase_username",
	"NestedGroups": "nested_groups", "AttributeUsername": "attribute_username", "AttributeName": "attribute_name",
	"AttributeSurname": "attribute_surname", "AttributeMail": "attribute_mail",
	"SlithubPKCE": "pkce", "ExternalIDClaim": "external_id_claim",
	"SlithubTLSCAFile": "tls_ca_file", "SlithubTLSMinVersion": "tls_min_version", "SlithubTLSMaxVersion": "tls_max_version",
	"SlithubTLSCiphers": "tls_ciphers", "SlithubTLSCertFile": "tls_client_cert_file", "SlithubTLSKeyFile": "tls_client_key_file",
	// the LDAP config has its own name; "name" is the name of the source // slithub: BR-GOV-02-001
	"Name": "config_name", "AttributesInBind": "attributes_in_bind", "AttributeSSHPublicKey": "attribute_ssh_public_key", // slithub: BR-GOV-02-001
	"AttributeAvatar": "attribute_avatar", "SSHKeysAreVerified": "ssh_keys_are_verified", "SearchPageSize": "search_page_size", // slithub: BR-GOV-02-001
	"Enabled": "enabled", "AllowDeactivateAll": "allow_deactivate_all", "GroupMemberUID": "group_member_uid", // slithub: BR-GOV-02-001
	"GroupTeamMap": "group_team_map", "GroupTeamMapRemoval": "group_team_map_removal", "UserUID": "user_uid", // slithub: BR-GOV-02-001
	"CustomURLMapping": "custom_url_mapping", "IconURL": "icon_url", "RequiredClaimName": "required_claim_name", // slithub: BR-GOV-02-001
	"RequiredClaimValue": "required_claim_value", "GroupClaimName": "group_claim_name", // slithub: BR-GOV-02-001
	"SSHPublicKeyClaimName": "ssh_public_key_claim_name", "FullNameClaimName": "full_name_claim_name", // slithub: BR-GOV-02-001
	"HeloHostname": "helo_hostname", "DisableHelo": "disable_helo", "ServiceName": "service_name", "EmailDomain": "email_domain", // slithub: BR-GOV-02-001
	"AutoCreateUsers": "auto_create_users", "AutoActivateUsers": "auto_activate_users", "StripDomainNames": "strip_domain_names", // slithub: BR-GOV-02-001
	"SeparatorReplacement": "separator_replacement", "DefaultLanguage": "default_language", // slithub: BR-GOV-02-001
	"SPCertificatePEM": "sp_certificate_pem", // slithub: BR-GOV-02-001
}

// secretFields are recorded as set, changed or unchanged only; their values stay in memory as a SHA-256.
var secretFields = [][2]string{
	{"BindDN", "bind_dn"}, {"BindPassword", "bind_password"}, {"ClientSecret", "client_secret"},
	{"CertificatePEM", "certificate_pem"}, {"IdPMetadataXML", "idp_metadata_xml"},
}

func secretKey(field string) (string, bool) {
	for _, f := range secretFields {
		if f[0] == field {
			return f[1], true
		}
	}
	return "", false
}

// SourceState is the recordable state of an authentication source; secrets are kept as hashes, never as values.
type SourceState struct {
	Name    string
	Fields  map[string]any
	Secrets map[string][sha256.Size]byte
}

// SnapshotOf builds the state of src as held in memory (call it before the save: ToDB clears some secrets).
func SnapshotOf(src *auth.Source) *SourceState {
	if src == nil {
		return nil
	}
	st := &SourceState{Name: src.Name, Secrets: map[string][sha256.Size]byte{}, Fields: map[string]any{
		"name": src.Name, "type": src.Type.String(), "is_active": src.IsActive, "is_sync_enabled": src.IsSyncEnabled,
		"two_factor_policy": src.TwoFactorPolicy,
	}}
	var cfg map[string]any
	if src.Cfg != nil {
		if bs, err := json.Marshal(src.Cfg); err == nil {
			_ = json.Unmarshal(bs, &cfg)
		}
	}
	for field, v := range cfg {
		if key, ok := sourceFields[field]; ok {
			st.Fields[key] = v
		} else if !strings.HasSuffix(field, "Encrypt") { // a cipher text changes on each save; its clear twin is compared // slithub: BR-GOV-02-001
			// anything not listed above is a secret, so a new upstream field is never lost and never written // slithub: BR-GOV-02-001
			s, isString := v.(string)  // slithub: BR-GOV-02-001
			if !isString && v != nil { // slithub: BR-GOV-02-001
				bs, err := json.Marshal(v) // slithub: BR-GOV-02-001
				if err != nil {            // slithub: BR-GOV-02-001
					log.Error("directory: marshal the field %s of source %s: %v", field, src.Name, err) // slithub: BR-GOV-02-001
				} // slithub: BR-GOV-02-001
				s = string(bs) // slithub: BR-GOV-02-001
			}
			if s != "" { // slithub: BR-GOV-02-001
				key, ok := secretKey(field) // slithub: BR-GOV-02-001
				if !ok {                    // slithub: BR-GOV-02-001
					key = field // slithub: BR-GOV-02-001
				} // slithub: BR-GOV-02-001
				st.Secrets[key] = sha256.Sum256([]byte(s))
			}
		}
	}
	return st
}

// SourceSnapshot reads the stored state of source id; nil on error.
func SourceSnapshot(ctx context.Context, id int64) *SourceState {
	src, err := auth.GetSourceByID(ctx, id)
	if err != nil {
		log.Error("directory: read authentication source %d: %v", id, err)
		return nil
	}
	return SnapshotOf(src)
}

// RecordSourceChange records auth_source_update after a successful save in its own transaction (A-81): before nil is a
// create, after nil a delete; nothing is recorded when nothing changed. Errors are logged.
func RecordSourceChange(ctx context.Context, before, after *SourceState) {
	if before == nil && after == nil {
		return
	}
	var b, a map[string]any
	name := ""
	if before != nil {
		b, name = maps.Clone(before.Fields), before.Name
	}
	if after != nil {
		a, name = maps.Clone(after.Fields), after.Name
		changed := before == nil || !reflect.DeepEqual(before.Fields, after.Fields)
		keys := map[string]bool{}
		for k := range after.Secrets {
			keys[k] = true
		}
		if before != nil {
			for k := range before.Secrets {
				keys[k] = true
			}
		}
		for k := range keys {
			switch {
			case before == nil:
				a[k] = "set"
			case before.Secrets[k] != after.Secrets[k]:
				a[k], changed = "changed", true
			default:
				a[k] = "unchanged"
			}
		}
		if !changed {
			return
		}
	}
	if err := db.WithTx(ctx, func(ctx context.Context) error {
		return slithub_audit.RecordTxWith(ctx, adminflag.Doer(ctx), ActionAuthSourceUpdate, audit.ScopeSystem(), b, a, map[string]any{"auth_source": name})
	}); err != nil {
		log.Error("directory: record auth_source_update for source %s: %v", name, err)
	}
}
