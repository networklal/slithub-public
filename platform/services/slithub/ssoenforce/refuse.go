// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package ssoenforce decides whether a request on a resource of an SSO-enforcing unit is refused (contract S33
// section 4, BR-IAM-03-005, -007, -008). It is a leaf: it imports models and modules only, never services/context.
package ssoenforce

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	asymkey_model "gitea.dev/models/asymkey"
	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"                // slithub: BR-ORG-04-018
	access_model "gitea.dev/models/perm/access"   // slithub: BR-ORG-04-018
	repo_model "gitea.dev/models/repo"            // slithub: BR-ORG-04-018
	"gitea.dev/models/slithub/grouprole"
	"gitea.dev/models/slithub/serviceaccount" // slithub: BR-REPO-03-029
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/slithub/tokenscope"
	slithub_userclass_model "gitea.dev/models/slithub/userclass" // slithub: BR-ORG-04-018
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/log"
	"gitea.dev/modules/session"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/timeutil"
	slithub_ipallow "gitea.dev/services/slithub/ipallow"
)

// actionTokenMethod is services/auth.ActionTokenMethodName (an Actions job token), which this leaf cannot import.
const actionTokenMethod = "action_token"

// Request is one access to a resource with owner OwnerID. Session is nil outside the web; SSHKeyID is set for Git over SSH.
type Request struct {
	Data     map[string]any
	Session  session.RawStore
	Doer     *user_model.User
	OwnerID  int64
	SSHKeyID int64
	Path     string
	// SSHFingerprint is the fingerprint of the SSHKeyID key, matched against revocations (contract S41 4.4).
	SSHFingerprint string
	// Conceal asks for a refusal that names nothing to a caller who may not know the owner (BR-ORG-04-018, set by
	// the call sites that decide before any visibility check); Repo is the requested repository of a Git route.
	Conceal bool
	Repo    *repo_model.Repository
}

// Refusal is the answer to a refused request: status, message (sso: rule sso_enforce or ip: rule ip_allow_list),
// the link to the IdP, and IP for a refusal by the IP allow lists (BR-ORG-04-018).
type Refusal struct {
	Code    int
	Message string
	Link    string
	IP      bool
	Hidden  bool // the refusal is the answer for an unknown owner (BR-ORG-04-018)
}

// Source is an active SAML source with its owner organisation (0 the instance).
type Source struct {
	ID    int64
	Name  string
	OrgID int64
}

// Sources lists the active SAML sources, lowest ID first.
func Sources(ctx context.Context) ([]Source, error) {
	var rows []struct {
		ID   int64
		Name string
		Cfg  string
	}
	if err := db.GetEngine(ctx).Table("login_source").Where("type = ? AND is_active = ?", auth.SAML, true).
		Cols("id", "name", "cfg").Asc("id").Find(&rows); err != nil {
		return nil, err
	}
	out := make([]Source, 0, len(rows))
	for _, r := range rows {
		var c struct{ OrgID int64 }
		if r.Cfg != "" {
			if err := json.UnmarshalHandleDoubleEncode([]byte(r.Cfg), &c); err != nil {
				return nil, err
			}
		}
		out = append(out, Source{ID: r.ID, Name: r.Name, OrgID: c.OrgID})
	}
	return out, nil
}

// rootOf is the root organisation of ownerID: the last ancestor, or ownerID itself.
func rootOf(ownerID int64) int64 {
	if anc := grouptree.Ancestors(ownerID); len(anc) > 0 {
		return anc[len(anc)-1]
	}
	return ownerID
}

// ServingSources are the IDs of the SAML sources that serve unit (section 2): sources of the instance (OrgID 0),
// and for an organisation or group unit also the sources of its root organisation.
func ServingSources(ctx context.Context, unit int64) ([]int64, error) {
	srcs, err := Sources(ctx)
	if err != nil {
		return nil, err
	}
	root := int64(-1)
	if unit != 0 {
		root = rootOf(unit)
	}
	var ids []int64
	for _, s := range srcs {
		if s.OrgID == 0 || s.OrgID == root {
			ids = append(ids, s.ID)
		}
	}
	return ids, nil
}

// UnitName names a unit in messages: the organisation name or "the instance".
func UnitName(ctx context.Context, unit int64) string {
	if unit == 0 {
		return "the instance"
	}
	if u, err := user_model.GetUserByID(ctx, unit); err == nil {
		return u.Name
	}
	return fmt.Sprintf("organisation %d", unit)
}

// Link is the IdP link of the refusal page: /org/{root}/saml for an organisation or group unit, /user/saml/{name}
// of the lowest-ID instance source for the instance, "" when the instance has none.
func Link(ctx context.Context, unit int64) string {
	if unit != 0 {
		return setting.AppSubURL + "/org/" + UnitName(ctx, rootOf(unit)) + "/saml"
	}
	srcs, err := Sources(ctx)
	if err != nil {
		log.Error("ssoenforce sources: %v", err)
		return ""
	}
	for _, s := range srcs {
		if s.OrgID == 0 {
			return setting.AppSubURL + "/user/saml/" + s.Name
		}
	}
	return ""
}

// TokenBot reports whether u is the bot of a project, group or service-account token (all three have a service
// account row). It cannot sign in at an identity provider (BR-REPO-03-029 Rule 3); any other bot can be a converted
// person account and is treated as a member (BR-IAM-03-007 Rule 1).
func TokenBot(ctx context.Context, u *user_model.User) (bool, error) {
	if !u.IsTypeBot() {
		return false, nil
	}
	row, err := serviceaccount.Get(ctx, u.ID)
	return row != nil, err
}

// Binds reports whether unit binds doer: every individual for the instance, a member of the unit that is no token bot
// otherwise.
func Binds(ctx context.Context, doer *user_model.User, unit int64) (bool, error) {
	if unit == 0 {
		return doer.IsIndividual(), nil
	}
	if bot, err := TokenBot(ctx, doer); err != nil || bot { // slithub: BR-REPO-03-029
		return false, err // slithub: BR-REPO-03-029
	} // slithub: BR-REPO-03-029
	return grouprole.IsMember(ctx, doer, unit)
}

// exemptPath reports whether path is an organisation SSO settings page or SSO REST route, which owners always reach
// (section 2; exact paths, contract X13 4.2).
func exemptPath(path string) bool {
	p := strings.TrimPrefix(path, setting.AppSubURL)
	if rest, ok := strings.CutPrefix(p, "/org/"); ok {
		_, after, ok := strings.Cut(rest, "/")
		return ok && (after == "settings/sso" || after == "settings/sso/")
	}
	if rest, ok := strings.CutPrefix(p, "/api/v1/orgs/"); ok {
		_, after, ok := strings.Cut(rest, "/")
		return ok && (after == "sso_enforcement" || after == "sso_enforcement/" || after == "sso_authorizations" ||
			strings.HasPrefix(after, "sso_authorizations/"))
	}
	return false
}

func refusal(ctx context.Context, unit int64) *Refusal {
	return &Refusal{
		Code:    http.StatusForbidden,
		Message: fmt.Sprintf("sso: rule sso_enforce: %s requires single sign-on; sign in through its identity provider", UnitName(ctx, unit)),
		Link:    Link(ctx, unit),
	}
}

// ipRefusal is the refusal by the IP allow lists (contract S47 Reading (m)); no range is named.
func ipRefusal(ctx context.Context, ownerID int64) *Refusal {
	log.Info("slithub ipallow: refused owner=%d addr=%s", ownerID, slithub_ipallow.Masked(slithub_ipallow.AddrFrom(ctx)))
	return &Refusal{
		Code:    http.StatusForbidden,
		Message: fmt.Sprintf("ip: rule ip_allow_list: your address is not in the allow list of %s", UnitName(ctx, ownerID)),
		IP:      true,
	}
}

// mayKnow reports whether the caller of a refused request may learn that the owner exists (contract S47 Reading
// (p)): a visible owner (public or limited, members, members of an ancestor, site administrators), an auditor, or
// access to the requested repository. A failed lookup counts as may not know. The credential limits all of these:
// a public-only token, or a scope that cannot be read, may know only a public owner (amendment r7, A-242).
func mayKnow(ctx context.Context, r Request) bool {
	owner, err := user_model.GetUserByID(ctx, r.OwnerID)
	if err != nil {
		log.Error("slithub ipallow: disclosure of owner %d: %v", r.OwnerID, err)
		return false
	}
	if raw, has := r.Data["ApiTokenScope"]; has && !owner.Visibility.IsPublic() {
		scope, ok := raw.(auth.AccessTokenScope)
		if !ok {
			return false
		}
		if publicOnly, err := scope.PublicOnly(); err != nil || publicOnly {
			return false
		}
	}
	if organization.HasOrgOrUserVisible(ctx, owner, r.Doer) || slithub_userclass_model.AuditorMayRead(ctx, r.Doer) {
		return true
	}
	if r.Repo == nil {
		return false
	}
	perm, err := access_model.GetDoerRepoPermission(ctx, r.Repo, r.Doer)
	if err != nil {
		log.Error("slithub ipallow: disclosure of repository %d: %v", r.Repo.ID, err)
		return false
	}
	return perm.HasAnyUnitAccess()
}

// Refuse is the access gate of organisation resources. It decides on the client address (IP allow lists,
// BR-ORG-04-018) and on SSO enforcement. Site administrators are exempt from SSO only, never from the address check
// outside the guarded pages of ipallow.GuardedPath; keep the address check first. It answers nil when the request
// may proceed and the refusal otherwise; a lookup error refuses (fail closed).
func Refuse(ctx context.Context, r Request) *Refusal {
	if slithub_ipallow.Refused(ctx, r.OwnerID, r.Doer, r.Path) { // slithub: BR-ORG-04-018
		ref := ipRefusal(ctx, r.OwnerID) // slithub: BR-ORG-04-018: also logs a concealed refusal
		if r.Conceal && !mayKnow(ctx, r) { // slithub: BR-ORG-04-018
			return &Refusal{Code: http.StatusNotFound, Message: http.StatusText(http.StatusNotFound), Hidden: true} // slithub: BR-ORG-04-018
		} // slithub: BR-ORG-04-018
		return ref // slithub: BR-ORG-04-018
	} // slithub: BR-ORG-04-018
	if r.Doer == nil {
		return nil
	}
	if rr := refuseRevoked(ctx, r); rr != nil { // BR-IAM-06-029: also where nothing enforces SSO
		return rr
	}
	if !slithub_ssoenforce_model.AnyEnforced(ctx) || r.Doer.IsAdmin {
		return nil
	}
	if m, _ := r.Data["LoginMethod"].(string); m == actionTokenMethod {
		return nil
	}
	owners := append([]int64{0, r.OwnerID}, grouptree.Ancestors(r.OwnerID)...)
	units, err := slithub_ssoenforce_model.EnforcingUnits(ctx, owners)
	if err != nil {
		log.Error("ssoenforce units of %d: %v", r.OwnerID, err)
		return refusal(ctx, r.OwnerID)
	}
	if len(units) == 0 || exemptPath(r.Path) {
		return nil
	}
	for _, u := range units {
		bound, err := Binds(ctx, r.Doer, u.OwnerID)
		if err != nil {
			log.Error("ssoenforce member %d of %d: %v", r.Doer.ID, u.OwnerID, err)
			return refusal(ctx, u.OwnerID)
		}
		if !bound {
			continue
		}
		ok, err := satisfied(ctx, r, u)
		if err != nil {
			log.Error("ssoenforce check %d on %d: %v", r.Doer.ID, u.OwnerID, err)
		}
		if !ok {
			return refusal(ctx, u.OwnerID)
		}
	}
	return nil
}

// satisfied evaluates the request credential against one enforcing unit (section 4, 007 #1 step 4).
func satisfied(ctx context.Context, r Request, u *slithub_ssoenforce_model.Enforcement) (bool, error) {
	if id, checked := tokenscope.CheckedCredential(r.Data); checked {
		if id != 0 {
			return slithub_ssoenforce_model.IsAuthorized(ctx, u.OwnerID, slithub_ssoenforce_model.KindToken, id)
		}
		srcs, err := ServingSources(ctx, u.OwnerID) // an OAuth2 grant: a session newer than the enforcement
		if err != nil {
			return false, err
		}
		return slithub_ssoenforce_model.ActiveSession(ctx, r.Doer.ID, srcs, u.EnforcedUnix)
	}
	if r.SSHKeyID != 0 {
		return slithub_ssoenforce_model.IsAuthorized(ctx, u.OwnerID, slithub_ssoenforce_model.KindSSHKey, r.SSHKeyID)
	}
	srcs, err := ServingSources(ctx, u.OwnerID)
	if err != nil {
		return false, err
	}
	if r.Data["SlithubSignedContent"] == true { // a signed content link has no session (contract S50 D13)
		return slithub_ssoenforce_model.ActiveSession(ctx, r.Doer.ID, srcs, 0)
	}
	if r.Session != nil {
		uid, _ := r.Session.Get(session.KeySlithubSSOUID).(int64)
		src, _ := r.Session.Get(session.KeySlithubSSOSource).(int64)
		until, _ := r.Session.Get(session.KeySlithubSSOUntil).(int64)
		if uid != r.Doer.ID || !slices.Contains(srcs, src) || until <= int64(timeutil.TimeStampNow()) {
			return false, nil
		}
		// the keys count only while the user holds the link to that source: an unlink in one browser ends SSO in
		// every browser at its next request (contract X17 4.3, P13)
		return db.Exist[user_model.ExternalLoginUser](ctx, user_model.FindExternalUserOptions{UserID: r.Doer.ID, LoginSourceID: src}.ToConds())
	}
	return slithub_ssoenforce_model.ActiveSession(ctx, r.Doer.ID, srcs, 0)
}

// PrivateContext is the part of the private (SSH) request context RefuseServ writes to.
type PrivateContext interface {
	context.Context
	PrivateUserErrorf(status int, format string, args ...any)
}

// RefuseServ refuses Git over SSH from a client address addr outside the IP allow lists of ownerName, deploy keys
// included (BR-ORG-04-018), and with a user key that is revoked at instance scope (BR-IAM-06-029), revoked for
// ownerName or not authorized for an enforcing unit of ownerName (008 extra #3); deploy keys are exempt from SSO.
// It writes the error and returns true.
func RefuseServ(ctx PrivateContext, key *asymkey_model.PublicKey, u *user_model.User, ownerName, addr string) bool {
	actx := slithub_ipallow.WithAddr(ctx, addr)
	if slithub_ipallow.AnyList(ctx) {
		owner, err := user_model.GetUserByName(ctx, ownerName)
		if err != nil && !user_model.IsErrUserNotExist(err) {
			ctx.PrivateUserErrorf(http.StatusForbidden, "ip: rule ip_allow_list: the owner %s could not be checked", ownerName)
			return true
		}
		if err == nil {
			if r := Refuse(actx, Request{OwnerID: owner.ID}); r != nil {
				ctx.PrivateUserErrorf(r.Code, "%s", r.Message)
				return true
			}
		}
	}
	if key == nil || key.Type == asymkey_model.KeyTypeDeploy || u == nil {
		return false
	}
	if RevokedKey(ctx, key) {
		ctx.PrivateUserErrorf(http.StatusUnauthorized, "%s", RevokedMessage)
		return true
	}
	owner, err := user_model.GetUserByName(ctx, ownerName)
	if err != nil {
		if user_model.IsErrUserNotExist(err) {
			return false
		}
		ctx.PrivateUserErrorf(http.StatusForbidden, "sso: rule sso_enforce: the owner %s could not be checked", ownerName)
		return true
	}
	if r := Refuse(actx, Request{Doer: u, OwnerID: owner.ID, SSHKeyID: key.ID, SSHFingerprint: key.Fingerprint}); r != nil {
		ctx.PrivateUserErrorf(r.Code, "%s %s", r.Message, r.Link)
		return true
	}
	return false
}

// BeginSSO records a SAML sign-in through sourceID (005 #2): the session keys and the slithub_sso_session row end at
// the earlier of now + SESSION_LIFE_TIME and notOnOrAfter (zero: absent).
func BeginSSO(ctx context.Context, sess session.RawStore, u *user_model.User, sourceID int64, notOnOrAfter time.Time) error {
	until := SSOUntil(time.Now(), notOnOrAfter)
	if sess != nil {
		_ = sess.Set(session.KeySlithubSSOUID, u.ID)
		_ = sess.Set(session.KeySlithubSSOSource, sourceID)
		_ = sess.Set(session.KeySlithubSSOUntil, until)
	}
	return slithub_ssoenforce_model.UpsertSession(ctx, u.ID, sourceID, until)
}

// SSOUntil is the end of an SSO session that starts at now (section 2, 005 #2).
func SSOUntil(now, notOnOrAfter time.Time) int64 {
	until := now.Unix() + setting.SessionConfig.Maxlifetime
	if !notOnOrAfter.IsZero() && notOnOrAfter.Unix() < until {
		until = notOnOrAfter.Unix()
	}
	return until
}
