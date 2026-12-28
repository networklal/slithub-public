// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package saml holds the business rules of SAML single sign-on (contract S19): source configuration from the admin
// form, the CLI and the organisation page, the enforced source, sign-in, managed users and NameID changes.
package saml

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	auth_service "gitea.dev/services/auth"
	"gitea.dev/services/auth/source/oauth2"
	saml_source "gitea.dev/services/auth/source/saml"
	"gitea.dev/services/forms"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_directory "gitea.dev/services/slithub/directory"

	"xorm.io/builder"
)

var instance = registry.Scope{Kind: registry.ScopeInstance}

// Audit actions of the slice (contract S19 section 5).
var (
	ActionGroupUpdate    = audit_model.Define("saml_group_update", "Changed the SAML settings of an organisation.")
	ActionManagedSync    = audit_model.Define("saml_managed_sync", "Synchronised a managed user from a SAML assertion.")
	ActionNameIDChange   = audit_model.Define("saml_name_id_change", "Changed the SAML NameID of a user.")
	ActionResponseReject = audit_model.Define("saml_response_reject", "Rejected a SAML response for source {auth_source}: {check}.")
)

// Validation messages of the admin form, the CLI and the organisation page (001 #1).
var (
	errSSOURL      = util.NewInvalidArgumentErrorf("rule saml_sso_url: an http or https URL is required")
	errCertificate = util.NewInvalidArgumentErrorf("rule saml_certificate: a PEM certificate is required")
	errMetadata    = util.NewInvalidArgumentErrorf("rule saml_metadata: the metadata has no IdP SSO descriptor")
)

// Identity is the identity of a validated assertion (HandleResponse) or a stored SAML link of a user.
type Identity struct {
	SourceID   int64
	Source     string
	NameID     string
	Managed    bool
	Email      string
	Username   string
	FullName   string
	Attributes map[string]string
	// SessionNotOnOrAfter of the first AuthnStatement; zero when absent (contract S33 section 4, BR-IAM-03-005 #2).
	SessionNotOnOrAfter time.Time
}

// Cfg answers the SAML configuration of a source, nil for another type.
func Cfg(source *auth.Source) *saml_source.Source {
	if source == nil {
		return nil
	}
	c, _ := source.Cfg.(*saml_source.Source)
	return c
}

func isManaged(u *user_model.User, source *auth.Source) bool {
	return u != nil && source != nil && u.LoginType == auth.SAML && u.LoginSource == source.ID
}

// fillIdP validates the IdP data; metadata XML wins over the SSO URL and certificate fields (D4). An empty IdP
// entity ID is stored as the SSO URL (A-113 candidate).
func fillIdP(cfg *saml_source.Source) error {
	if cfg.IdPMetadataXML != "" {
		entityID, ssoURL, certPEM, err := saml_source.ParseIdPMetadata(cfg.IdPMetadataXML)
		if err != nil {
			return errMetadata
		}
		cfg.IdPEntityID, cfg.SSOURL, cfg.CertificatePEM = entityID, ssoURL, certPEM
	}
	u, err := url.Parse(cfg.SSOURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errSSOURL
	}
	if _, err := saml_source.ParseCertificatePEM(cfg.CertificatePEM); err != nil {
		return errCertificate
	}
	if cfg.IdPEntityID == "" {
		cfg.IdPEntityID = cfg.SSOURL
	}
	return nil
}

func newSPKeys(cfg *saml_source.Source, name string) error {
	var err error
	cfg.SPCertificatePEM, cfg.SPKeyEncrypted, err = saml_source.GenerateSPKeyPair(name, int(registry.Int(registry.KeySAMLSPCertDays, instance)))
	return err
}

// ParseForm builds the SAML configuration from the admin form (001 #1); previous is the edited source (nil on new),
// whose SP key pair and organisation are kept.
func ParseForm(ctx context.Context, form *forms.AuthenticationForm, previous *auth.Source) (*saml_source.Source, error) {
	cfg := &saml_source.Source{
		IdPMetadataXML:             strings.TrimSpace(form.SamlMetadataXML),
		IdPEntityID:                strings.TrimSpace(form.SamlIdPEntityID),
		SSOURL:                     strings.TrimSpace(form.SamlSSOURL),
		CertificatePEM:             strings.TrimSpace(form.SamlCertificate),
		RequireEncryptedAssertions: form.SamlRequireEncryptedAssertions,
	}
	if err := fillIdP(cfg); err != nil {
		return nil, err
	}
	if prev := Cfg(previous); prev != nil && prev.SPKeyEncrypted != "" {
		cfg.OrgID, cfg.SPCertificatePEM, cfg.SPKeyEncrypted = prev.OrgID, prev.SPCertificatePEM, prev.SPKeyEncrypted
		return cfg, nil
	}
	return cfg, newSPKeys(cfg, form.Name)
}

// CreateSource registers an active instance SAML source from pasted metadata XML (CLI, D5).
func CreateSource(ctx context.Context, doer *user_model.User, name, metadataXML string, requireEncrypted bool) (*auth.Source, error) {
	if doer == nil || (!doer.IsAdmin && doer.ID != user_model.CliUserID) {
		return nil, util.ErrPermissionDenied
	}
	cfg := &saml_source.Source{IdPMetadataXML: strings.TrimSpace(metadataXML), RequireEncryptedAssertions: requireEncrypted}
	if err := fillIdP(cfg); err != nil {
		return nil, err
	}
	if err := newSPKeys(cfg, name); err != nil {
		return nil, err
	}
	src := &auth.Source{Type: auth.SAML, Name: name, IsActive: true, Cfg: cfg}
	if err := auth_service.CreateSource(audit.WithDoer(ctx, doer), src); err != nil {
		return nil, err
	}
	return src, nil
}

func samlSources(ctx context.Context) ([]*auth.Source, error) {
	srcs, err := db.Find[auth.Source](ctx, auth.FindSourcesOptions{IsActive: optional.Some(true), LoginType: auth.SAML})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(srcs, func(a, b *auth.Source) int { return int(a.ID - b.ID) })
	return srcs, nil
}

// LoginSources answers the instance SAML sources the sign-in page offers (001 #2); organisation sources are not listed.
func LoginSources(ctx context.Context) []*auth.Source {
	srcs, err := samlSources(ctx)
	if err != nil {
		return nil
	}
	var out []*auth.Source
	for _, s := range srcs {
		if c := Cfg(s); c != nil && c.OrgID == 0 && slithub_directory.SigninAllowed(ctx, s) {
			out = append(out, s)
		}
	}
	return out
}

// SourceByName answers the active SAML source named name, or nil.
func SourceByName(ctx context.Context, name string) (*auth.Source, error) {
	src := new(auth.Source)
	has, err := db.GetEngine(ctx).Where("name = ? AND type = ? AND is_active = ?", name, auth.SAML, true).Get(src)
	if err != nil || !has {
		return nil, err
	}
	return src, nil
}

func orgSourceName(orgID int64) string { return fmt.Sprintf("org-%d", orgID) }

// orgSourceTaken answers the SAML source named org-<orgID> whatever its organisation, or nil.
func orgSourceTaken(ctx context.Context, orgID int64) (*auth.Source, error) {
	src := new(auth.Source)
	has, err := db.GetEngine(ctx).Where("name = ? AND type = ?", orgSourceName(orgID), auth.SAML).Get(src)
	if err != nil || !has {
		return nil, err
	}
	return src, nil
}

// OrgSource answers the SAML source of an organisation, or nil (D7); a source named org-<id> that belongs to another
// organisation or to the instance is never answered (X10-10).
func OrgSource(ctx context.Context, orgID int64) (*auth.Source, error) {
	src, err := orgSourceTaken(ctx, orgID)
	if err != nil || src == nil {
		return nil, err
	}
	if c := Cfg(src); c == nil || c.OrgID != orgID {
		return nil, nil
	}
	return src, nil
}

// OrgAlive reports whether orgID is a live top-level organisation: it exists, is an organisation, sits at depth 1
// and is not pending deletion (X10-11). Depth answers 1 for an unknown ID, so existence is checked first.
func OrgAlive(ctx context.Context, orgID int64) bool {
	org, err := user_model.GetUserByID(ctx, orgID)
	if err != nil || !org.IsOrganization() {
		return false
	}
	return grouptree.Depth(orgID) == 1 && !grouptree.IsPendingDeletion(orgID)
}

// Override answers the instance source that overrides every organisation source (BR-IAM-03-001 Rule 1a): the lowest-ID
// instance SAML source that allows sign-in, else the lowest-ID OpenID Connect source that does; nil when there is none.
func Override(ctx context.Context) (*auth.Source, error) {
	srcs, err := samlSources(ctx)
	if err != nil {
		return nil, err
	}
	for _, s := range srcs {
		if c := Cfg(s); c != nil && c.OrgID == 0 && slithub_directory.SigninAllowed(ctx, s) {
			return s, nil
		}
	}
	srcs, err = db.Find[auth.Source](ctx, auth.FindSourcesOptions{IsActive: optional.Some(true), LoginType: auth.OAuth2})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(srcs, func(a, b *auth.Source) int { return int(a.ID - b.ID) })
	for _, s := range srcs {
		if c, ok := s.Cfg.(*oauth2.Source); ok && c.Provider == "openidConnect" && slithub_directory.SigninAllowed(ctx, s) {
			return s, nil
		}
	}
	return nil, nil
}

// Overridden reports whether src is an organisation source that an instance source overrides. A lookup error answers
// true (fail closed).
func Overridden(ctx context.Context, src *auth.Source) bool {
	if c := Cfg(src); c == nil || c.OrgID == 0 {
		return false
	}
	over, err := Override(ctx)
	if err != nil {
		log.Error("saml.Override: %v", err)
		return true
	}
	return over != nil
}

// Usable reports whether a source may sign people in: its sign-in switch is on and, for an organisation source, its
// organisation is live (X10-11) and no instance source overrides it.
func Usable(ctx context.Context, src *auth.Source) bool {
	if !slithub_directory.SigninAllowed(ctx, src) {
		return false
	}
	if c := Cfg(src); c != nil && c.OrgID != 0 {
		return OrgAlive(ctx, c.OrgID) && !Overridden(ctx, src) // slithub: BR-IAM-03-001
	}
	return true
}

// SaveOrgSource creates or updates the SAML source of a top-level organisation and records saml_group_update (001 #3).
func SaveOrgSource(ctx context.Context, doer, org *user_model.User, ssoURL, certPEM string) error {
	if doer == nil || org == nil {
		return util.ErrPermissionDenied
	}
	if !doer.IsAdmin {
		owner, err := organization.IsOrganizationOwner(ctx, org.ID, doer.ID)
		if err != nil {
			return err
		}
		if !owner {
			return util.ErrPermissionDenied
		}
	}
	if grouptree.Depth(org.ID) != 1 {
		return util.ErrNotExist
	}
	cfg := &saml_source.Source{SSOURL: strings.TrimSpace(ssoURL), CertificatePEM: strings.TrimSpace(certPEM), OrgID: org.ID}
	if err := fillIdP(cfg); err != nil {
		return err
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		src, err := orgSourceTaken(ctx, org.ID)
		if err != nil {
			return err
		}
		if c := Cfg(src); src != nil && (c == nil || c.OrgID != org.ID) {
			return util.NewInvalidArgumentErrorf("name: rule reserved: the source name org-%d belongs to an instance source; ask an administrator to rename it", org.ID)
		}
		before := map[string]any{"sso_url": "", "is_active": true}
		certificate := "changed"
		var linksRemoved int64
		if src != nil {
			prev := Cfg(src)
			before["sso_url"], before["is_active"] = prev.SSOURL, src.IsActive
			if prev.CertificatePEM == cfg.CertificatePEM {
				certificate = "unchanged"
			}
			cfg.SPCertificatePEM, cfg.SPKeyEncrypted = prev.SPCertificatePEM, prev.SPKeyEncrypted
			// A replaced provider must not assert identities linked to the old one: those accounts confirm their
			// password again on the link page. Accounts that belong to this source keep their link.
			if prev.SSOURL != cfg.SSOURL || certificate == "changed" {
				if linksRemoved, err = db.GetEngine(ctx).Where("login_source_id = ?", src.ID).
					NotIn("user_id", builder.Select("id").From("`user`").Where(builder.Eq{"login_source": src.ID})).
					Delete(new(user_model.ExternalLoginUser)); err != nil {
					return err
				}
			}
			src.Cfg = cfg
			if err := auth.UpdateSource(ctx, src); err != nil {
				return err
			}
		} else {
			if err := newSPKeys(cfg, orgSourceName(org.ID)); err != nil {
				return err
			}
			if err := auth.CreateSource(ctx, &auth.Source{Type: auth.SAML, Name: orgSourceName(org.ID), IsActive: true, Cfg: cfg}); err != nil {
				return err
			}
		}
		after := map[string]any{"sso_url": cfg.SSOURL, "certificate": certificate, "is_active": before["is_active"]}
		if linksRemoved > 0 {
			after["links_removed"] = linksRemoved
		}
		return slithub_audit.RecordTx(ctx, doer, ActionGroupUpdate, audit.ScopeFromUser(org), before, after)
	})
}

// EnforcedSource answers the source the organisation entry uses (D8): the active instance source that allows sign-in
// with the lowest ID, else the organisation's own source.
func EnforcedSource(ctx context.Context, org *user_model.User) (*auth.Source, error) {
	if over, err := Override(ctx); err != nil || over != nil {
		return over, err
	}
	srcs, err := samlSources(ctx)
	if err != nil {
		return nil, err
	}
	for _, s := range srcs {
		if c := Cfg(s); c != nil && org != nil && c.OrgID == org.ID && OrgAlive(ctx, org.ID) {
			return s, nil
		}
	}
	return nil, util.ErrNotExist
}

// ListIdentities lists the SAML links of a user ordered by source ID (003 #1); site administrators only.
// shortcut: paged in memory, a user holds a handful of links; page in SQL if that changes.
func ListIdentities(ctx context.Context, doer, u *user_model.User, listOptions db.ListOptions) ([]*Identity, int64, error) {
	if doer == nil || !doer.IsAdmin {
		return nil, 0, util.ErrPermissionDenied
	}
	var links []*user_model.ExternalLoginUser
	if err := db.GetEngine(ctx).Where("user_id = ?", u.ID).OrderBy("login_source_id").Find(&links); err != nil {
		return nil, 0, err
	}
	all := []*Identity{}
	for _, l := range links {
		src, err := auth.GetSourceByID(ctx, l.LoginSourceID)
		if err != nil || !src.IsSAML() {
			continue
		}
		all = append(all, &Identity{SourceID: src.ID, Source: src.Name, NameID: l.ExternalID, Managed: isManaged(u, src)})
	}
	total := int64(len(all))
	if listOptions.Page > 0 && listOptions.PageSize > 0 {
		start := min((listOptions.Page-1)*listOptions.PageSize, len(all))
		all = all[start:min(start+listOptions.PageSize, len(all))]
	}
	return all, total, nil
}

// nameIDMaxLength mirrors the binding MaxSize(255) of the REST option (A-50).
const nameIDMaxLength = 255

// ChangeNameID changes the NameID of a user's link to a SAML source (D13, 003 #3) and records saml_name_id_change.
func ChangeNameID(ctx context.Context, doer, u *user_model.User, sourceID int64, nameID string) (*Identity, error) {
	if doer == nil || !doer.IsAdmin {
		return nil, util.ErrPermissionDenied
	}
	notFound := util.NewNotExistErrorf("saml identity not found")
	src, err := auth.GetSourceByID(ctx, sourceID)
	if err != nil || !src.IsSAML() {
		return nil, notFound
	}
	nameID = strings.ToLower(strings.TrimSpace(nameID))
	if nameID == "" || len(nameID) > nameIDMaxLength {
		return nil, util.NewInvalidArgumentErrorf("rule name_id_required: the NameID must have 1 to 255 characters")
	}
	if strings.Contains(nameID, "@") {
		return nil, util.NewInvalidArgumentErrorf("rule name_id_not_email: the NameID must not be an email address")
	}
	id := &Identity{SourceID: src.ID, Source: src.Name, NameID: nameID, Managed: isManaged(u, src)}
	err = db.WithTx(ctx, func(ctx context.Context) error {
		link := new(user_model.ExternalLoginUser)
		has, err := db.GetEngine(ctx).Where("user_id = ? AND login_source_id = ?", u.ID, src.ID).Get(link)
		if err != nil {
			return err
		}
		if !has {
			return notFound
		}
		if link.ExternalID == nameID {
			return nil
		}
		taken, err := db.GetEngine(ctx).Where("external_id = ? AND login_source_id = ?", nameID, src.ID).Exist(new(user_model.ExternalLoginUser))
		if err != nil {
			return err
		}
		if taken {
			return util.NewAlreadyExistErrorf("rule name_id_unique: the NameID is linked to another account")
		}
		if _, err := db.GetEngine(ctx).Table("external_login_user").Where("user_id = ? AND login_source_id = ?", u.ID, src.ID).
			Update(map[string]any{"external_id": nameID}); err != nil {
			return err
		}
		if id.Managed {
			if _, err := db.GetEngine(ctx).ID(u.ID).Cols("login_name").Update(&user_model.User{LoginName: nameID}); err != nil {
				return err
			}
			u.LoginName = nameID
		}
		before := map[string]any{"source": src.Name, "name_id": link.ExternalID}
		after := map[string]any{"source": src.Name, "name_id": nameID}
		return slithub_audit.RecordTx(ctx, doer, ActionNameIDChange, audit.ScopeFromUser(u), before, after)
	})
	if err != nil {
		return nil, err
	}
	return id, nil
}
