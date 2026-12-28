// Copyright 2014 The Gogs Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package admin

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/modules/auth/pam"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/web"
	auth_service "gitea.dev/services/auth"
	"gitea.dev/services/auth/source/ldap"
	"gitea.dev/services/auth/source/oauth2"
	pam_service "gitea.dev/services/auth/source/pam"
	"gitea.dev/services/auth/source/smtp"
	"gitea.dev/services/auth/source/sspi"
	"gitea.dev/services/context"
	"gitea.dev/services/forms"

	slithub_web "gitea.dev/routers/web/slithub"            // slithub: BR-IAM-02-033
	"gitea.dev/services/slithub/ldapdn"                    // slithub: BR-IAM-02-005
	slithub_oidcpkce "gitea.dev/services/slithub/oidcpkce" // slithub: BR-IAM-02-040
	slithub_saml "gitea.dev/services/slithub/saml"         // slithub: BR-IAM-03-001
)

const (
	tplAuths    templates.TplName = "admin/auth/list"
	tplAuthNew  templates.TplName = "admin/auth/new"
	tplAuthEdit templates.TplName = "admin/auth/edit"
)

var (
	separatorAntiPattern = regexp.MustCompile(`[^\w-\.]`)
	langCodePattern      = regexp.MustCompile(`^[a-z]{2}-[A-Z]{2}$`)
)

// Authentications show authentication config page
func Authentications(ctx *context.Context) {
	ctx.Data["Title"] = ctx.Tr("admin.authentication")
	ctx.Data["PageIsAdminAuthentications"] = true

	var err error
	ctx.Data["Sources"], ctx.Data["Total"], err = db.FindAndCount[auth.Source](ctx, auth.FindSourcesOptions{})
	if err != nil {
		ctx.ServerError("auth.Sources", err)
		return
	}
	slithub_web.SCIMPanel(ctx)     // slithub: BR-IAM-03-018
	slithub_web.RecoveryPanel(ctx) // slithub: BR-IAM-03-023

	ctx.HTML(http.StatusOK, tplAuths)
}

type dropdownItem struct {
	Name string
	Type any
}

var (
	authSources = func() []dropdownItem {
		items := []dropdownItem{
			{auth.LDAP.String(), auth.LDAP},
			{auth.DLDAP.String(), auth.DLDAP},
			{auth.SMTP.String(), auth.SMTP},
			{auth.OAuth2.String(), auth.OAuth2},
			{auth.SSPI.String(), auth.SSPI},
			{auth.SAML.String(), auth.SAML}, // slithub: BR-IAM-03-001
		}
		if pam.Supported {
			items = append(items, dropdownItem{auth.Names[auth.PAM], auth.PAM})
		}
		return items
	}()

	securityProtocols = []dropdownItem{
		{ldap.SecurityProtocolNames[ldap.SecurityProtocolUnencrypted], ldap.SecurityProtocolUnencrypted},
		{ldap.SecurityProtocolNames[ldap.SecurityProtocolLDAPS], ldap.SecurityProtocolLDAPS},
		{ldap.SecurityProtocolNames[ldap.SecurityProtocolStartTLS], ldap.SecurityProtocolStartTLS},
	}
)

// NewAuthSource render adding a new auth source page
func NewAuthSource(ctx *context.Context) {
	ctx.Data["Title"] = ctx.Tr("admin.auths.new")
	ctx.Data["PageIsAdminAuthentications"] = true

	ctx.Data["type"] = auth.LDAP.Int()
	ctx.Data["CurrentTypeName"] = auth.Names[auth.LDAP]
	ctx.Data["CurrentSecurityProtocol"] = ldap.SecurityProtocolNames[ldap.SecurityProtocolUnencrypted]
	ctx.Data["smtp_auth"] = "PLAIN"
	ctx.Data["is_active"] = true
	ctx.Data["is_sync_enabled"] = true
	ctx.Data["AuthSources"] = authSources
	ctx.Data["SecurityProtocols"] = securityProtocols
	ctx.Data["SMTPAuths"] = smtp.Authenticators
	oauth2providers := oauth2.GetSupportedOAuth2Providers(ctx)
	ctx.Data["OAuth2Providers"] = oauth2providers

	ctx.Data["SSPIAutoCreateUsers"] = true
	ctx.Data["SSPIAutoActivateUsers"] = true
	ctx.Data["SSPIStripDomainNames"] = true
	ctx.Data["SSPISeparatorReplacement"] = "_"
	ctx.Data["SSPIDefaultLanguage"] = ""

	// only the first as default
	if len(oauth2providers) > 0 {
		ctx.Data["oauth2_provider"] = oauth2providers[0].Name()
	}

	ctx.HTML(http.StatusOK, tplAuthNew)
}

func parseLDAPConfig(form forms.AuthenticationForm) *ldap.Source {
	var pageSize uint32
	if form.UsePagedSearch {
		pageSize = uint32(form.SearchPageSize)
	}
	return &ldap.Source{
		Name:                  form.Name,
		Host:                  form.Host,
		Port:                  form.Port,
		SecurityProtocol:      ldap.SecurityProtocol(form.SecurityProtocol),
		SkipVerify:            form.SkipVerify,
		BindDN:                form.BindDN,
		UserDN:                form.UserDN,
		BindPassword:          form.BindPassword,
		UserBase:              form.UserBase,
		AttributeUsername:     form.AttributeUsername,
		AttributeName:         form.AttributeName,
		AttributeSurname:      form.AttributeSurname,
		AttributeMail:         form.AttributeMail,
		AttributesInBind:      form.AttributesInBind,
		AttributeSSHPublicKey: form.AttributeSSHPublicKey,
		AttributeAvatar:       form.AttributeAvatar,
		SSHKeysAreVerified:    form.SSHKeysAreVerified,
		SearchPageSize:        pageSize,
		Filter:                form.Filter,
		GroupsEnabled:         form.GroupsEnabled,
		GroupDN:               form.GroupDN,
		GroupFilter:           form.GroupFilter,
		GroupMemberUID:        form.GroupMemberUID,
		GroupTeamMap:          form.GroupTeamMap,
		GroupTeamMapRemoval:   form.GroupTeamMapRemoval,
		UserUID:               form.UserUID,
		AdminFilter:           form.AdminFilter,
		RestrictedFilter:      form.RestrictedFilter,
		AllowDeactivateAll:    form.AllowDeactivateAll,
		Timeout:               form.LDAPTimeout,          // slithub: BR-IAM-02-005
		AttributeDisplayName:  form.AttributeDisplayName, // slithub: BR-IAM-02-007
		LowercaseUsername:     form.LowercaseUsername,    // slithub: BR-IAM-02-007
		NestedGroups:          form.NestedGroups,         // slithub: BR-IAM-02-008
		SlithubTLSCAFile:      form.SlithubTLSCAFile,     // slithub: BR-IAM-02-006
		SlithubTLSMinVersion:  form.SlithubTLSMinVersion, // slithub: BR-IAM-02-006
		SlithubTLSMaxVersion:  form.SlithubTLSMaxVersion, // slithub: BR-IAM-02-006
		SlithubTLSCiphers:     form.SlithubTLSCiphers,    // slithub: BR-IAM-02-006
		SlithubTLSCertFile:    form.SlithubTLSCertFile,   // slithub: BR-IAM-02-006
		SlithubTLSKeyFile:     form.SlithubTLSKeyFile,    // slithub: BR-IAM-02-006
		Enabled:               true,
	}
}

func parseSMTPConfig(form forms.AuthenticationForm) *smtp.Source {
	return &smtp.Source{
		Auth:           form.SMTPAuth,
		Host:           form.SMTPHost,
		Port:           form.SMTPPort,
		AllowedDomains: form.AllowedDomains,
		ForceSMTPS:     form.ForceSMTPS,
		SkipVerify:     form.SMTPSkipVerify, // slithub: BR-IAM-02-006
		HeloHostname:   form.HeloHostname,
		DisableHelo:    form.DisableHelo,
	}
}

func parseOAuth2Config(form forms.AuthenticationForm) *oauth2.Source {
	var customURLMapping *oauth2.CustomURLMapping
	if form.Oauth2UseCustomURL {
		customURLMapping = &oauth2.CustomURLMapping{
			TokenURL:   form.Oauth2TokenURL,
			AuthURL:    form.Oauth2AuthURL,
			ProfileURL: form.Oauth2ProfileURL,
			EmailURL:   form.Oauth2EmailURL,
			Tenant:     form.Oauth2Tenant,
		}
	} else {
		customURLMapping = nil
	}
	var scopes []string
	for s := range strings.SplitSeq(form.Oauth2Scopes, ",") {
		s = strings.TrimSpace(s)
		if s != "" {
			scopes = append(scopes, s)
		}
	}

	return &oauth2.Source{
		Provider:                      form.Oauth2Provider,
		ClientID:                      form.Oauth2Key,
		ClientSecret:                  form.Oauth2Secret,
		OpenIDConnectAutoDiscoveryURL: form.OpenIDConnectAutoDiscoveryURL,
		CustomURLMapping:              customURLMapping,
		IconURL:                       form.Oauth2IconURL,
		Scopes:                        scopes,
		RequiredClaimName:             form.Oauth2RequiredClaimName,
		RequiredClaimValue:            form.Oauth2RequiredClaimValue,
		GroupClaimName:                form.Oauth2GroupClaimName,
		RestrictedGroup:               form.Oauth2RestrictedGroup,
		AdminGroup:                    form.Oauth2AdminGroup,
		GroupTeamMap:                  form.Oauth2GroupTeamMap,
		GroupTeamMapRemoval:           form.Oauth2GroupTeamMapRemoval,

		SSHPublicKeyClaimName: form.Oauth2SSHPublicKeyClaimName,
		FullNameClaimName:     form.Oauth2FullNameClaimName,
		ExternalIDClaim:       form.OpenIDConnectExternalIDClaim,
		SlithubPKCE:           form.SlithubOAuth2PKCE, // slithub: BR-IAM-02-040
	}
}

func parseSSPIConfig(ctx *context.Context, form forms.AuthenticationForm) (*sspi.Source, error) {
	if form.SSPISeparatorReplacement == "" {
		ctx.Data["Err_SSPISeparatorReplacement"] = true
		return nil, errors.New(ctx.Locale.TrString("form.require_error", ctx.Locale.TrString("form.SSPISeparatorReplacement")))
	}
	if separatorAntiPattern.MatchString(form.SSPISeparatorReplacement) {
		ctx.Data["Err_SSPISeparatorReplacement"] = true
		return nil, errors.New(ctx.Locale.TrString("form.alpha_dash_dot_error", ctx.Locale.TrString("form.SSPISeparatorReplacement")))
	}

	if form.SSPIDefaultLanguage != "" && !langCodePattern.MatchString(form.SSPIDefaultLanguage) {
		ctx.Data["Err_SSPIDefaultLanguage"] = true
		return nil, errors.New(ctx.Locale.TrString("form.lang_select_error"))
	}

	return &sspi.Source{
		AutoCreateUsers:      form.SSPIAutoCreateUsers,
		AutoActivateUsers:    form.SSPIAutoActivateUsers,
		StripDomainNames:     form.SSPIStripDomainNames,
		SeparatorReplacement: form.SSPISeparatorReplacement,
		DefaultLanguage:      form.SSPIDefaultLanguage,
	}, nil
}

// NewAuthSourcePost response for adding an auth source
func NewAuthSourcePost(ctx *context.Context) {
	form := *web.GetForm[*forms.AuthenticationForm](ctx)
	submitted := form                // slithub: BR-IAM-02-006
	slithubScrubAuthEcho(ctx, &form) // slithub: BR-IAM-02-006
	slithubShowOptions(ctx)          // slithub: BR-IAM-02-006
	ctx.Data["Title"] = ctx.Tr("admin.auths.new")
	ctx.Data["PageIsAdminAuthentications"] = true

	ctx.Data["CurrentTypeName"] = auth.Type(form.Type).String()
	ctx.Data["CurrentSecurityProtocol"] = ldap.SecurityProtocolNames[ldap.SecurityProtocol(form.SecurityProtocol)]
	ctx.Data["AuthSources"] = authSources
	ctx.Data["SecurityProtocols"] = securityProtocols
	ctx.Data["SMTPAuths"] = smtp.Authenticators
	oauth2providers := oauth2.GetSupportedOAuth2Providers(ctx)
	ctx.Data["OAuth2Providers"] = oauth2providers

	ctx.Data["SSPIAutoCreateUsers"] = true
	ctx.Data["SSPIAutoActivateUsers"] = true
	ctx.Data["SSPIStripDomainNames"] = true
	ctx.Data["SSPISeparatorReplacement"] = "_"
	ctx.Data["SSPIDefaultLanguage"] = ""

	hasTLS := false
	var config auth.Config
	switch auth.Type(form.Type) {
	case auth.LDAP, auth.DLDAP:
		config = parseLDAPConfig(submitted)                                                                  // slithub: BR-IAM-02-006
		slithub_web.DropInactiveBind(config, auth.Type(form.Type))                                           // slithub: BR-IAM-02-006
		ctx.Data["HasTLS"] = ldap.SecurityProtocol(form.SecurityProtocol) > ldap.SecurityProtocolUnencrypted // slithub: BR-IAM-02-006
		if err := ldapdn.CheckTimeout(form.LDAPTimeout); err != nil {                                        // slithub: BR-IAM-02-005
			ctx.RenderWithErrDeprecated(err.Error(), tplAuthNew, form) // slithub: BR-IAM-02-005
			return                                                     // slithub: BR-IAM-02-005
		} // slithub: BR-IAM-02-005
		if err := ldapdn.CheckTLS(config.(*ldap.Source).SlithubTLSOptions()); err != nil { // slithub: BR-IAM-02-006
			ctx.RenderWithErrDeprecated(err.Error(), tplAuthNew, form) // slithub: BR-IAM-02-006
			return                                                     // slithub: BR-IAM-02-006
		} // slithub: BR-IAM-02-006
		hasTLS = ldap.SecurityProtocol(form.SecurityProtocol) > ldap.SecurityProtocolUnencrypted
	case auth.SMTP:
		config = parseSMTPConfig(form)
		hasTLS = true
	case auth.PAM:
		config = &pam_service.Source{
			ServiceName: form.PAMServiceName,
			EmailDomain: form.PAMEmailDomain,
		}
	case auth.OAuth2:
		oauth2Config := parseOAuth2Config(submitted) // slithub: BR-IAM-02-006
		config = oauth2Config
		if oauth2Config.Provider == "openidConnect" {
			discoveryURL, err := url.Parse(oauth2Config.OpenIDConnectAutoDiscoveryURL)
			if err != nil || (discoveryURL.Scheme != "http" && discoveryURL.Scheme != "https") {
				slithubDiscoveryError(ctx, tplAuthNew, form, oauth2Config.OpenIDConnectAutoDiscoveryURL, nil) // slithub: BR-IAM-02-040
				return                                                                                        // slithub: BR-IAM-02-040
			}
		}
		if err := slithub_oidcpkce.CheckSecret(oauth2Config.Provider, oauth2Config.ClientSecret, oauth2Config.SlithubPKCE); err != nil { // slithub: BR-IAM-02-040
			ctx.RenderWithErrDeprecated(ctx.Tr("slithub.auth.oidc_secret_required"), tplAuthNew, form) // slithub: BR-IAM-02-040
			return                                                                                     // slithub: BR-IAM-02-040
		} // slithub: BR-IAM-02-040
	case auth.SSPI:
		var err error
		config, err = parseSSPIConfig(ctx, form)
		if err != nil {
			ctx.RenderWithErrDeprecated(err.Error(), tplAuthNew, form)
			return
		}
		existing, err := db.Find[auth.Source](ctx, auth.FindSourcesOptions{LoginType: auth.SSPI})
		if err != nil || len(existing) > 0 {
			ctx.Data["Err_Type"] = true
			ctx.RenderWithErrDeprecated(ctx.Tr("admin.auths.login_source_of_type_exist"), tplAuthNew, form)
			return
		}
	case auth.SAML: // slithub: BR-IAM-03-001
		var err error                                         // slithub: BR-IAM-03-001
		config, err = slithub_saml.ParseForm(ctx, &form, nil) // slithub: BR-IAM-03-001
		if err != nil {                                       // slithub: BR-IAM-03-001
			ctx.RenderWithErrDeprecated(err.Error(), tplAuthNew, form) // slithub: BR-IAM-03-001
			return                                                     // slithub: BR-IAM-03-001
		} // slithub: BR-IAM-03-001
	default:
		ctx.HTTPError(http.StatusBadRequest)
		return
	}
	ctx.Data["HasTLS"] = hasTLS

	if ctx.HasError() {
		ctx.HTML(http.StatusOK, tplAuthNew)
		return
	}

	src := &auth.Source{ // slithub: BR-IAM-02-033
		Type:            auth.Type(form.Type),
		Name:            form.Name,
		IsActive:        form.IsActive,
		IsSyncEnabled:   form.IsSyncEnabled,
		TwoFactorPolicy: form.TwoFactorPolicy,
		Cfg:             config,
	} // slithub: BR-IAM-02-033
	slithub_web.DropInactiveNewLDAP(src)                             // slithub: BR-IAM-02-006
	if slithub_web.RefuseReservedName(ctx, src, tplAuthNew, &form) { // slithub: BR-IAM-03-002
		return // slithub: BR-IAM-03-002
	} // slithub: BR-IAM-03-002
	if err := auth_service.CreateSource(ctx, src); err != nil { // slithub: BR-IAM-02-033
		if errExist, ok := errors.AsType[auth.ErrSourceAlreadyExist](err); ok {
			ctx.Data["Err_Name"] = true
			ctx.RenderWithErrDeprecated(ctx.Tr("admin.auths.login_source_exist", errExist.Name), tplAuthNew, form)
		} else if errInit, ok := err.(oauth2.ErrOpenIDConnectInitialize); ok {
			slithubDiscoveryError(ctx, tplAuthNew, form, errInit.OpenIDConnectAutoDiscoveryURL, errInit.Unwrap()) // slithub: BR-IAM-02-040
		} else {
			ctx.ServerError("auth.CreateSource", err)
		}
		return
	}
	if !slithub_web.SaveSourceOptions(ctx, src) { // slithub: BR-IAM-02-033
		return // slithub: BR-IAM-02-033
	} // slithub: BR-IAM-02-033

	log.Trace("Authentication created by admin(%s): %s", ctx.Doer.Name, form.Name)

	ctx.Flash.Success(ctx.Tr("admin.auths.new_success", form.Name))
	ctx.Redirect(setting.AppSubURL + "/-/admin/auths")
}

// EditAuthSource render editing auth source page
func EditAuthSource(ctx *context.Context) {
	ctx.Data["Title"] = ctx.Tr("admin.auths.edit")
	ctx.Data["PageIsAdminAuthentications"] = true

	ctx.Data["SecurityProtocols"] = securityProtocols
	ctx.Data["SMTPAuths"] = smtp.Authenticators
	oauth2providers := oauth2.GetSupportedOAuth2Providers(ctx)
	ctx.Data["OAuth2Providers"] = oauth2providers

	source, err := auth.GetSourceByID(ctx, ctx.PathParamInt64("authid"))
	if err != nil {
		ctx.ServerError("auth.GetSourceByID", err)
		return
	}
	ctx.Data["Source"] = source
	ctx.Data["HasTLS"] = source.HasTLS()

	if source.IsOAuth2() {
		oauth2Source := auth.MustSourceCfg[*oauth2.Source](source)
		for _, provider := range oauth2providers {
			if provider.Name() == oauth2Source.Name() {
				ctx.Data["CurrentOAuth2Provider"] = provider
				break
			}
		}
	}
	if !slithub_web.AddSourceOptions(ctx, source.ID) { // slithub: BR-IAM-02-033
		return // slithub: BR-IAM-02-033
	} // slithub: BR-IAM-02-033

	ctx.HTML(http.StatusOK, tplAuthEdit)
}

// EditAuthSourcePost response for editing auth source
func EditAuthSourcePost(ctx *context.Context) {
	form := *web.GetForm[*forms.AuthenticationForm](ctx)
	submitted := form                // slithub: BR-IAM-02-006
	slithubScrubAuthEcho(ctx, &form) // slithub: BR-IAM-02-006
	ctx.Data["Title"] = ctx.Tr("admin.auths.edit")
	ctx.Data["PageIsAdminAuthentications"] = true

	ctx.Data["SMTPAuths"] = smtp.Authenticators
	ctx.Data["SecurityProtocols"] = securityProtocols // slithub: BR-IAM-02-006
	oauth2providers := oauth2.GetSupportedOAuth2Providers(ctx)
	ctx.Data["OAuth2Providers"] = oauth2providers

	source, err := auth.GetSourceByID(ctx, ctx.PathParamInt64("authid"))
	if err != nil {
		ctx.ServerError("auth.GetSourceByID", err)
		return
	}
	ctx.Data["Source"] = source
	ctx.Data["HasTLS"] = source.HasTLS()
	if !slithub_web.AddSourceOptions(ctx, source.ID) { // slithub: BR-IAM-02-033
		return // slithub: BR-IAM-02-033
	} // slithub: BR-IAM-02-033
	if source.IsLDAP() || source.IsDLDAP() { // slithub: BR-IAM-02-006
		slithubShowAttempt(ctx, source, form) // slithub: BR-IAM-02-006
	} // slithub: BR-IAM-02-006

	if ctx.HasError() {
		ctx.HTML(http.StatusOK, tplAuthEdit)
		return
	}

	var config auth.Config
	var keep bool // slithub: BR-IAM-02-011
	switch auth.Type(form.Type) {
	case auth.LDAP, auth.DLDAP:
		config = parseLDAPConfig(submitted)                           // slithub: BR-IAM-02-006
		if err := ldapdn.CheckTimeout(form.LDAPTimeout); err != nil { // slithub: BR-IAM-02-005
			ctx.RenderWithErrDeprecated(err.Error(), tplAuthEdit, form) // slithub: BR-IAM-02-005
			return                                                      // slithub: BR-IAM-02-005
		} // slithub: BR-IAM-02-005
		if err := ldapdn.CheckTLS(config.(*ldap.Source).SlithubTLSOptions()); err != nil { // slithub: BR-IAM-02-006
			ctx.RenderWithErrDeprecated(err.Error(), tplAuthEdit, form) // slithub: BR-IAM-02-006
			return                                                      // slithub: BR-IAM-02-006
		} // slithub: BR-IAM-02-006
		slithub_web.DropInactiveBind(config, source.Type) // slithub: BR-IAM-02-006
		keep = true                                       // slithub: BR-IAM-02-006
		if !source.IsDLDAP() {                            // slithub: BR-IAM-02-006
			config, keep = slithub_web.KeepBindPassword(config, source.Cfg, submitted.BindPassword) // slithub: BR-IAM-02-011
		} // slithub: BR-IAM-02-006
		if !keep { // slithub: BR-IAM-02-011
			ctx.Data["SlithubBindPasswordNeeded"] = true                                                       // slithub: BR-IAM-02-006
			ctx.RenderWithErrDeprecated(ctx.Tr("slithub.directory.bind_password_required"), tplAuthEdit, form) // slithub: BR-IAM-02-011
			return                                                                                             // slithub: BR-IAM-02-011
		} // slithub: BR-IAM-02-011
	case auth.SMTP:
		config = parseSMTPConfig(form)
	case auth.PAM:
		config = &pam_service.Source{
			ServiceName: form.PAMServiceName,
			EmailDomain: form.PAMEmailDomain,
		}
	case auth.OAuth2:
		oauth2Config := parseOAuth2Config(submitted) // slithub: BR-IAM-02-006
		config = oauth2Config
		if oauth2Config.Provider == "openidConnect" {
			discoveryURL, err := url.Parse(oauth2Config.OpenIDConnectAutoDiscoveryURL)
			if err != nil || (discoveryURL.Scheme != "http" && discoveryURL.Scheme != "https") {
				slithubDiscoveryError(ctx, tplAuthEdit, form, oauth2Config.OpenIDConnectAutoDiscoveryURL, nil) // slithub: BR-IAM-02-040
				return                                                                                         // slithub: BR-IAM-02-040
			}
		}
		oauth2Config.ClientSecret = slithub_oidcpkce.KeptSecret(submitted.Oauth2Secret, slithub_web.StoredClientSecret(source.Cfg), form.SlithubOAuth2RemoveSecret) // slithub: BR-IAM-02-040
		if old, ok := source.Cfg.(*oauth2.Source); ok && !form.SlithubOAuth2RemoveSecret {                                                                          // slithub: 0016
			oauth2Config.ClientSecretEncrypt = old.ClientSecretEncrypt // a save under a wrong SECRET_KEY keeps the stored secret // slithub: 0016
		} // slithub: 0016
		if err := slithub_oidcpkce.CheckSecret(oauth2Config.Provider, oauth2Config.ClientSecret, oauth2Config.SlithubPKCE); err != nil { // slithub: BR-IAM-02-040
			ctx.RenderWithErrDeprecated(ctx.Tr("slithub.auth.oidc_secret_required"), tplAuthEdit, form) // slithub: BR-IAM-02-040
			return                                                                                      // slithub: BR-IAM-02-040
		} // slithub: BR-IAM-02-040
	case auth.SSPI:
		config, err = parseSSPIConfig(ctx, form)
		if err != nil {
			ctx.RenderWithErrDeprecated(err.Error(), tplAuthEdit, form)
			return
		}
	case auth.SAML: // slithub: BR-IAM-03-001
		config, err = slithub_saml.ParseForm(ctx, &form, source) // slithub: BR-IAM-03-001
		if err != nil {                                          // slithub: BR-IAM-03-001
			ctx.RenderWithErrDeprecated(err.Error(), tplAuthEdit, form) // slithub: BR-IAM-03-001
			return                                                      // slithub: BR-IAM-03-001
		} // slithub: BR-IAM-03-001
	default:
		ctx.HTTPError(http.StatusBadRequest)
		return
	}

	source.Name = form.Name
	source.IsActive = form.IsActive
	source.IsSyncEnabled = form.IsSyncEnabled
	source.Cfg = config
	source.TwoFactorPolicy = form.TwoFactorPolicy
	if slithub_web.RefuseReservedName(ctx, source, tplAuthEdit, &form) { // slithub: BR-IAM-03-002
		return // slithub: BR-IAM-03-002
	} // slithub: BR-IAM-03-002
	if err := auth_service.UpdateSource(ctx, source); err != nil {
		if errExist, ok := errors.AsType[auth.ErrSourceAlreadyExist](err); ok {
			ctx.Data["Err_Name"] = true
			ctx.RenderWithErrDeprecated(ctx.Tr("admin.auths.login_source_exist", errExist.Name), tplAuthEdit, form)
		} else if oauth2.IsErrOpenIDConnectInitialize(err) {
			errInit, _ := err.(oauth2.ErrOpenIDConnectInitialize)                                                  // slithub: BR-IAM-02-040
			slithubDiscoveryError(ctx, tplAuthEdit, form, errInit.OpenIDConnectAutoDiscoveryURL, errInit.Unwrap()) // slithub: BR-IAM-02-040
		} else {
			ctx.ServerError("UpdateSource", err)
		}
		return
	}
	if !slithub_web.SaveSourceOptions(ctx, source) { // slithub: BR-IAM-02-033
		return // slithub: BR-IAM-02-033
	} // slithub: BR-IAM-02-033
	log.Trace("Authentication changed by admin(%s): %d", ctx.Doer.Name, source.ID)

	ctx.Flash.Success(ctx.Tr("admin.auths.update_success"))
	ctx.Redirect(setting.AppSubURL + "/-/admin/auths/" + strconv.FormatInt(source.ID, 10))
}

// DeleteAuthSource response for deleting an auth source
func DeleteAuthSource(ctx *context.Context) {
	source, err := auth.GetSourceByID(ctx, ctx.PathParamInt64("authid"))
	if err != nil {
		ctx.ServerError("auth.GetSourceByID", err)
		return
	}

	if err = auth_service.DeleteSource(ctx, source); err != nil {
		if auth.IsErrSourceInUse(err) {
			ctx.Flash.Error(ctx.Tr("admin.auths.still_in_used"))
		} else {
			ctx.Flash.Error(fmt.Sprintf("auth_service.DeleteSource: %v", err))
		}
		ctx.JSONRedirect(setting.AppSubURL + "/-/admin/auths/" + url.PathEscape(ctx.PathParam("authid")))
		return
	}
	log.Trace("Authentication deleted by admin(%s): %d", ctx.Doer.Name, source.ID)

	ctx.Flash.Success(ctx.Tr("admin.auths.deletion_success"))
	ctx.JSONRedirect(setting.AppSubURL + "/-/admin/auths")
}
