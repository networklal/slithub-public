// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package saml

import (
	stdctx "context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"gitea.dev/models/auth"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/cache"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/services/audit"
	auth_service "gitea.dev/services/auth"
	saml_source "gitea.dev/services/auth/source/saml"
	"gitea.dev/services/context"
	"gitea.dev/services/externalaccount"
	slithub_directory "gitea.dev/services/slithub/directory"
	slithub_signin "gitea.dev/services/slithub/signin"

	"github.com/crewjam/saml"
	"github.com/markbates/goth"
)

// Request tracking cookie (D9).
const (
	cookieName = "slithub_saml"
	cookiePath = "/user/saml/"
)

// Outcomes of Resolve (D11).
const (
	OutcomeDone   = iota // the response is written (refusal or link to the signed-in doer)
	OutcomeSignIn        // sign in the returned user
	OutcomeCreate        // create the returned user, then link it and sign in
	OutcomeLink          // show the upstream link page
)

func cookieMAC(payload string) string {
	m := hmac.New(sha256.New, []byte(setting.SecretKey))
	m.Write([]byte(payload))
	return hex.EncodeToString(m.Sum(nil))
}

func requestCookieValue(sourceID int64, requestID string, now time.Time) string {
	p := fmt.Sprintf("%d|%s|%d", sourceID, requestID, now.Unix())
	return p + "|" + cookieMAC(p)
}

func requestTTL() time.Duration {
	return time.Duration(registry.Int(registry.KeySAMLRequestTTL, instance)) * time.Second
}

// pendingRequestID answers the AuthnRequest ID of a cookie value made for the source that is authentic and not older
// than saml.request_ttl, else "".
func pendingRequestID(value string, sourceID int64, now time.Time) string {
	i := strings.LastIndex(value, "|")
	if i < 0 || !hmac.Equal([]byte(value[i+1:]), []byte(cookieMAC(value[:i]))) {
		return ""
	}
	parts := strings.Split(value[:i], "|")
	if len(parts) != 3 || parts[0] != strconv.FormatInt(sourceID, 10) {
		return ""
	}
	issued, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || now.Sub(time.Unix(issued, 0)) > requestTTL() {
		return ""
	}
	return parts[1]
}

func setRequestCookie(ctx *context.Context, value string, maxAge int) {
	c := &http.Cookie{Name: cookieName, Value: value, Path: setting.AppSubURL + cookiePath, MaxAge: maxAge, HttpOnly: true, SameSite: http.SameSiteLaxMode}
	if setting.SessionConfig.Secure {
		c.Secure, c.SameSite = true, http.SameSiteNoneMode
	}
	http.SetCookie(ctx.Resp, c)
}

// StartLogin starts SP-initiated sign-in (001 #2, D9): 404 unless the source is SAML and allows sign-in, else the
// tracking cookie and a 303 to the IdP SSO URL with the AuthnRequest.
func StartLogin(ctx *context.Context, source *auth.Source) {
	cfg := Cfg(source)
	if cfg == nil || !slithub_directory.SigninAllowed(ctx, source) {
		ctx.NotFound(nil)
		return
	}
	sp, err := cfg.ServiceProvider(setting.AppURL)
	if err != nil {
		ctx.ServerError("saml.ServiceProvider", err)
		return
	}
	req, err := sp.MakeAuthenticationRequest(cfg.SSOURL, saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		ctx.ServerError("saml.MakeAuthenticationRequest", err)
		return
	}
	target, err := req.Redirect("", sp)
	if err != nil {
		ctx.ServerError("saml.Redirect", err)
		return
	}
	setRequestCookie(ctx, requestCookieValue(source.ID, req.ID, time.Now()), int(requestTTL()/time.Second))
	ctx.Redirect(target.String(), http.StatusSeeOther)
}

// WriteMetadata answers the SP metadata of an active SAML source (002 #1), else 404.
func WriteMetadata(ctx *context.Context, source *auth.Source) {
	cfg := Cfg(source)
	if cfg == nil {
		ctx.NotFound(nil)
		return
	}
	sp, err := cfg.ServiceProvider(setting.AppURL)
	if err != nil {
		ctx.ServerError("saml.ServiceProvider", err)
		return
	}
	body, err := xml.MarshalIndent(sp.Metadata(), "", "  ")
	if err != nil {
		ctx.ServerError("saml.Metadata", err)
		return
	}
	ctx.Resp.Header().Set("Content-Type", "application/samlmetadata+xml")
	ctx.Resp.WriteHeader(http.StatusOK)
	_, _ = ctx.Resp.Write(body)
}

func attributes(a *saml.Assertion) map[string]string {
	out := map[string]string{}
	for _, st := range a.AttributeStatements {
		for _, at := range st.Attributes {
			var vals []string
			for _, v := range at.Values {
				vals = append(vals, v.Value)
			}
			name := at.Name
			if name == "" {
				name = at.FriendlyName
			}
			out[name] = strings.Join(vals, "\n")
		}
	}
	return out
}

// HandleResponse validates the posted SAMLResponse (D10). It answers the identity, or the name of the first failed
// check; err is a server error only.
func HandleResponse(ctx *context.Context, source *auth.Source) (*Identity, string, error) {
	cfg := Cfg(source)
	sp, err := cfg.ServiceProvider(setting.AppURL)
	if err != nil {
		return nil, "", err
	}
	var ids []string
	if c, err := ctx.Req.Cookie(cookieName); err == nil {
		if id := pendingRequestID(c.Value, source.ID, time.Now()); id != "" {
			ids = []string{id}
		}
	}
	setRequestCookie(ctx, "", -1)
	raw, err := base64.StdEncoding.DecodeString(ctx.Req.PostFormValue("SAMLResponse"))
	if err != nil || len(raw) == 0 {
		return nil, saml_source.CheckValidation, nil
	}
	if check := saml_source.CheckResponse(raw, sp.AcsURL.String(), sp.EntityID, cfg.RequireEncryptedAssertions); check != "" {
		return nil, check, nil
	}
	if len(ids) == 0 {
		log.Warn("saml: source %s: no pending authentication request", source.Name)
		return nil, saml_source.CheckValidation, nil
	}
	assertion, err := sp.ParseResponse(ctx.Req, ids)
	if err != nil {
		var ire *saml.InvalidResponseError
		if errors.As(err, &ire) {
			err = ire.PrivateErr
		}
		log.Warn("saml: source %s: library refused the response: %v", source.Name, err)
		return nil, saml_source.CheckValidation, nil
	}
	// a request is answered once; the cookie alone cannot show that
	// shortcut: one process; use a database table when more than one web process runs
	used := "slithub_saml_used:" + ids[0]
	if cache.GetCache().IsExist(used) {
		log.Warn("saml: source %s: the authentication request was answered before", source.Name)
		return nil, saml_source.CheckValidation, nil
	}
	if err := cache.GetCache().Put(used, "1", int64(requestTTL()/time.Second)); err != nil {
		return nil, "", err
	}
	attrs := attributes(assertion)
	id := &Identity{SourceID: source.ID, Source: source.Name, Email: strings.TrimSpace(attrs["email"]), Username: strings.TrimSpace(attrs["username"]),
		FullName: strings.TrimSpace(attrs["full_name"]), Attributes: attrs}
	if len(assertion.AuthnStatements) > 0 && assertion.AuthnStatements[0].SessionNotOnOrAfter != nil { // BR-IAM-03-005 #2
		id.SessionNotOnOrAfter = *assertion.AuthnStatements[0].SessionNotOnOrAfter
	}
	if s := assertion.Subject; s != nil && s.NameID != nil && s.NameID.Format != string(saml.TransientNameIDFormat) {
		id.NameID = strings.ToLower(strings.TrimSpace(s.NameID.Value))
	}
	if id.NameID == "" || strings.EqualFold(id.NameID, id.Email) {
		return nil, saml_source.CheckNameID, nil
	}
	if id.Email == "" {
		return nil, saml_source.CheckEmail, nil
	}
	return id, "", nil
}

// Reject logs and audits a refused response (D15) and sends the browser back to the sign-in page without a session.
func Reject(ctx *context.Context, source *auth.Source, check string) {
	log.Warn("saml: rejected a response for source %s: check %s", source.Name, check)
	audit.Record(ctx, ActionResponseReject, nil, "auth_source", source.Name, "check", check)
	ctx.Flash.Error(ctx.Tr("slithub.saml.rejected"))
	ctx.Redirect(setting.AppSubURL+"/user/login", http.StatusSeeOther)
}

// GothUser carries a SAML identity through the upstream link page and external_login_user (D11).
func GothUser(source *auth.Source, id *Identity) goth.User {
	raw := make(map[string]any, len(id.Attributes))
	for k, v := range id.Attributes {
		raw[k] = v
	}
	return goth.User{Provider: source.Name, UserID: id.NameID, Email: id.Email, Name: id.FullName, NickName: id.Username, RawData: raw}
}

// Resolve matches the identity (D11): an existing link signs in (a managed user is synchronised first), a signed-in
// doer gets the link, an allowed first sign-in creates a managed user, else the link page.
func Resolve(ctx *context.Context, source *auth.Source, id *Identity) (int, *user_model.User, goth.User, error) {
	g := GothUser(source, id)
	link, has, err := user_model.GetExternalLogin(ctx, source.ID, id.NameID)
	if err != nil {
		return OutcomeDone, nil, g, err
	}
	if has {
		u, err := user_model.GetUserByID(ctx, link.UserID)
		if err != nil {
			return OutcomeDone, nil, g, err
		}
		if RefuseForeignLink(ctx, ctx.Doer, u) {
			return OutcomeDone, nil, g, nil
		}
		if err := SyncManaged(ctx, source, u, g.RawData); err != nil {
			return OutcomeDone, nil, g, err
		}
		return OutcomeSignIn, u, g, nil
	}
	if c := Cfg(source); ctx.Doer != nil && c != nil && c.OrgID != 0 { // D-57: no doer link through an organisation source
		ctx.Flash.Error(ctx.Tr("slithub.saml.link_refused_org"))
		ctx.Redirect(setting.AppSubURL+"/user/settings/security", http.StatusSeeOther)
		return OutcomeDone, nil, g, nil
	}
	if ctx.Doer != nil {
		if err := externalaccount.LinkAccountToUser(ctx, source.ID, ctx.Doer, g); err != nil {
			if RefuseTaken(ctx, err) {
				return OutcomeDone, nil, g, nil
			}
			return OutcomeDone, nil, g, err
		}
		ctx.Redirect(setting.AppSubURL+"/user/settings/security", http.StatusSeeOther)
		return OutcomeDone, nil, g, nil
	}
	if !slithub_directory.AutoRegisterAllowed(ctx, source) {
		slithub_directory.MarkAutoRegisterRefused(&g)
		return OutcomeLink, nil, g, nil
	}
	name := id.Username
	if name == "" {
		name, _, _ = strings.Cut(id.Email, "@")
	}
	if user_model.IsUsableUsername(name) != nil {
		return OutcomeLink, nil, g, nil
	}
	if taken, err := user_model.IsUserExist(ctx, 0, name); err != nil || taken {
		return OutcomeLink, nil, g, err
	}
	if used, err := user_model.IsEmailUsed(ctx, id.Email); err != nil || used {
		return OutcomeLink, nil, g, err
	}
	u := &user_model.User{Name: name, Email: id.Email, LoginType: auth.SAML, LoginSource: source.ID, LoginName: id.NameID, Passwd: slithub_signin.GeneratedPassword()}
	return OutcomeCreate, u, g, nil
}

// LinkCreated links an account created by the ACS to the identity and synchronises it (001 #2 step 3).
func LinkCreated(ctx *context.Context, source *auth.Source, u *user_model.User, g goth.User) error {
	if err := externalaccount.EnsureLinkExternalToUser(ctx, source.ID, u, g); err != nil {
		return err
	}
	return SyncManaged(ctx, source, u, g.RawData)
}

func refuse(ctx *context.Context) {
	ctx.Flash.Error(ctx.Tr("slithub.saml.link_taken"))
	ctx.Redirect(setting.AppSubURL+"/user/settings/security", http.StatusSeeOther)
}

// RefuseForeignLink refuses an external sign-in of a signed-in doer whose identity is linked to another account
// (D14, 004 #2): flash, 303 to the security page, no change. It answers true when it wrote the response.
func RefuseForeignLink(ctx *context.Context, doer, u *user_model.User) bool {
	if doer == nil || u == nil || u.ID == doer.ID {
		return false
	}
	refuse(ctx)
	return true
}

// ErrLinkRefused says that the source of a link session may no longer sign people in.
var ErrLinkRefused = errors.New("the source of this link session may no longer sign people in")

// LinkRefused reports whether a link session of the source must not be completed: an organisation source that is not
// Usable, or a source that cannot be read (BR-IAM-03-001 Rule 1a).
func LinkRefused(ctx stdctx.Context, sourceID int64) bool {
	src, err := auth.GetSourceByID(ctx, sourceID)
	if err != nil {
		log.Error("saml.LinkRefused: source %d: %v", sourceID, err)
		return true
	}
	c := Cfg(src)
	return c != nil && c.OrgID != 0 && !Usable(ctx, src)
}

func dropLink(ctx *context.Context) {
	auth_service.ClearSessionKeysForSignIn(ctx.Session)
	ctx.NotFound(nil)
}

// RefuseLink answers true and writes a 404 when LinkRefused; the pending sign-in must start again.
func RefuseLink(ctx *context.Context, sourceID int64) bool {
	if !LinkRefused(ctx, sourceID) {
		return false
	}
	dropLink(ctx)
	return true
}

// RefuseTaken answers true and writes the D14 refusal when err says the identity is linked to another account, or the
// refusal of RefuseLink for ErrLinkRefused.
func RefuseTaken(ctx *context.Context, err error) bool {
	if errors.Is(err, ErrLinkRefused) {
		dropLink(ctx)
		return true
	}
	var taken user_model.ErrExternalLoginUserAlreadyExist
	if !errors.As(err, &taken) {
		return false
	}
	refuse(ctx)
	return true
}

// SyncLinkPage replaces the OAuth2 attribute sync of the link page for a SAML source (004 #2): it synchronises a
// managed user and answers true; false for any other source.
func SyncLinkPage(ctx *context.Context, authSourceID int64, u *user_model.User, g goth.User) bool {
	src, err := auth.GetSourceByID(ctx, authSourceID)
	if err != nil || !src.IsSAML() {
		return false
	}
	if err := SyncManaged(ctx, src, u, g.RawData); err != nil {
		ctx.ServerError("saml.SyncManaged", err)
	}
	return true
}

// IsSAMLSource reports whether the source with the ID is a SAML source.
func IsSAMLSource(ctx *context.Context, authSourceID int64) bool {
	src, err := auth.GetSourceByID(ctx, authSourceID)
	return err == nil && src.IsSAML()
}

// MarkLinkPageUser makes an account created on the link page's register tab for a SAML source a managed user (D11, D12).
func MarkLinkPageUser(ctx *context.Context, u *user_model.User) {
	if IsSAMLSource(ctx, u.LoginSource) {
		u.LoginType = auth.SAML
	}
}
