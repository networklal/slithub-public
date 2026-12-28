// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package recovery runs the setup account of the instance: its creation at the first start, the sign-in with a
// recovery code, the panel of /-/admin/auths and the switch of every SSO sign-in source (contract S46, BR-IAM-03-023).
package recovery

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_recovery_model "gitea.dev/models/slithub/recovery"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_mail "gitea.dev/services/slithub/mail"
	slithub_ratelimit "gitea.dev/services/slithub/ratelimit"
)

// Audit actions of contract S46 section 3.3.
var (
	ActionCodesGenerate = audit_model.Define("recovery_codes_generate", "Generated recovery codes.")
	ActionCodeUse       = audit_model.Define("recovery_code_use", "Signed in with a recovery code.")
	ActionCodeRefuse    = audit_model.Define("recovery_code_refuse", "Refused a recovery code sign-in.")
	ActionSSODisable    = audit_model.Define("sso_sources_disable", "Switched SSO sign-in sources off.")
	ActionSSOEnable     = audit_model.Define("sso_sources_enable", "Switched SSO sign-in sources on again.")
)

// ErrNoSetup refuses Generate when the instance has no setup account (422, slithub.recovery.no_setup).
var ErrNoSetup = util.ErrorWrap(util.ErrUnprocessableContent, "no setup account")

// setupPasswordLength is the length of the random password the setup account gets and never uses (Reading (d)).
const setupPasswordLength = 64

const (
	tplAlert          = "mail/slithub/recovery_code_alert"
	subjectUsed       = "slithub.mail.recovery_code_used"
	subjectRefused    = "slithub.mail.recovery_code_refused"
	surfaceRecovery   = slithub_ratelimit.Surface("recovery_code")
	setupNameSuffix   = "_admin"
	shortcodeSection  = "slithub"
	shortcodeIniKey   = "SSO_SHORTCODE"
	shortcodeRuleText = "3 to 8 letters a-z and digits"
)

var instance = registry.Scope{Kind: registry.ScopeInstance}

var timeNow = time.Now

func mayAdminister(doer *user_model.User) error {
	if doer == nil || !doer.IsAdmin {
		return util.ErrPermissionDenied
	}
	return nil
}

// InitSetup picks the shortcode and creates the setup account at the first start (Readings (c), (d)); it never
// fails the start: a problem is a startup problem and leaves no row.
func InitSetup(ctx context.Context) error {
	configured := ""
	if setting.CfgProvider != nil {
		configured = strings.ToLower(strings.TrimSpace(setting.CfgProvider.Section(shortcodeSection).Key(shortcodeIniKey).String()))
	}
	s, err := slithub_recovery_model.GetSetup(ctx)
	if err != nil {
		log.Error("slithub recovery: setup read: %v", err)
		return nil
	}
	if s != nil {
		if configured != "" && configured != s.Shortcode {
			log.Warn("slithub recovery: [slithub] SSO_SHORTCODE %q differs from the stored shortcode %q and is ignored", configured, s.Shortcode)
		}
		return nil
	}
	code := configured
	if code == "" {
		code = slithub_recovery_model.DeriveShortcode(setting.AppName)
	}
	if !slithub_recovery_model.ValidShortcode(code) {
		setting.LogStartupProblem(1, log.ERROR, "slithub: [slithub] SSO_SHORTCODE %q breaks the rule %s; no setup account was created", code, shortcodeRuleText)
		return nil
	}
	name := code + setupNameSuffix
	if _, err := user_model.GetUserByName(ctx, name); err == nil {
		setting.LogStartupProblem(1, log.ERROR, "slithub: the setup account name %s is taken; no setup account was created", name)
		return nil
	} else if !user_model.IsErrUserNotExist(err) {
		log.Error("slithub recovery: name check: %v", err)
		return nil
	}
	err = db.WithTx(ctx, func(ctx context.Context) error {
		u := &user_model.User{
			Name:     name,
			Email:    name + "@" + setting.Service.NoReplyAddress,
			IsAdmin:  true,
			IsActive: true,
			Type:     user_model.UserTypeIndividual,
		}
		if err := u.SetPassword(util.CryptoRandomString(setupPasswordLength)); err != nil {
			return err
		}
		// AdminCreateUser: the system creates it, so the sign-up mail domain lists do not apply
		if err := user_model.AdminCreateUser(ctx, u, &user_model.Meta{}, &user_model.CreateUserOverwriteOptions{
			IsActive: optional.Some(true), IsRestricted: optional.Some(false),
		}); err != nil {
			return err
		}
		return slithub_recovery_model.InsertSetup(ctx, &slithub_recovery_model.Setup{Shortcode: code, UserID: u.ID})
	})
	if err != nil {
		setting.LogStartupProblem(1, log.ERROR, "slithub: the setup account %s could not be created: %v", name, err)
		return nil
	}
	log.Info("slithub recovery: created the setup account %s (shortcode %s)", name, code)
	return nil
}

// setupUser returns the setup account or nil.
func setupUser(ctx context.Context) (*slithub_recovery_model.Setup, *user_model.User, error) {
	s, err := slithub_recovery_model.GetSetup(ctx)
	if err != nil || s == nil || s.UserID == 0 {
		return s, nil, err
	}
	u, err := user_model.GetUserByID(ctx, s.UserID)
	if user_model.IsErrUserNotExist(err) {
		return s, nil, nil
	}
	return s, u, err
}

// window holds the refused code attempts per client address of the last hour (Reading (h)).
// shortcut: one process holds the window; a second instance would need a table.
var window = struct {
	sync.Mutex
	m map[string][]time.Time
}{m: map[string][]time.Time{}}

// pruneLocked drops refusals older than an hour; caller holds the lock.
func pruneLocked(now time.Time) {
	for k, ts := range window.m {
		i := 0
		for i < len(ts) && now.Sub(ts[i]) >= time.Hour {
			i++
		}
		if i == len(ts) {
			delete(window.m, k)
		} else if i > 0 {
			window.m[k] = ts[i:]
		}
	}
}

// limited returns the wait until the oldest refusal of key is an hour old, or 0 when key may try.
func limited(key string) time.Duration {
	limit := registry.Int(registry.KeyAuthRecoveryAttemptsPerHour, instance)
	now := timeNow()
	window.Lock()
	defer window.Unlock()
	pruneLocked(now)
	ts := window.m[key]
	if limit <= 0 || int64(len(ts)) < limit {
		return 0
	}
	return time.Hour - now.Sub(ts[0])
}

// refuse records one refusal of key and reports whether it is the first of a run.
func refuse(key string) bool {
	now := timeNow()
	window.Lock()
	defer window.Unlock()
	pruneLocked(now)
	first := len(window.m[key]) == 0
	window.m[key] = append(window.m[key], now)
	return first
}

func hostOf(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

// SignInForm is the password check of the web sign-in form: the setup account signs in with a recovery code, every
// other name goes to next unchanged (Readings (g), (h), (j)). Nothing of the typed value is logged.
func SignInForm(ctx context.Context, addr, name, password string,
	next func(context.Context, string, string) (*user_model.User, *auth_model.Source, error),
) (*user_model.User, *auth_model.Source, error) {
	_, u, err := setupUser(ctx)
	if err != nil || u == nil || !isSetupName(u, name) {
		if err != nil {
			log.Error("slithub recovery: setup read: %v", err)
		}
		return next(ctx, name, password)
	}
	if err := useCode(ctx, addr, u, password, nil); err != nil {
		return nil, nil, err
	}
	source, err := auth_model.GetSourceByID(ctx, u.LoginSource)
	if err != nil {
		return nil, nil, err
	}
	return u, source, nil
}

// EmergencySignIn is the code check of the emergency page (contract X17p): only the setup account of the setup row,
// by its current name, and only while it is an active, local, individual site administrator allowed to sign in. Every
// other name and an ineligible account get the form's generic refusal; no ordinary password is ever checked. A setup
// read error fails closed.
func EmergencySignIn(ctx context.Context, addr, name, code string) (*user_model.User, error) {
	_, u, err := setupUser(ctx)
	if err != nil {
		return nil, err
	}
	if u == nil || !isSetupName(u, name) {
		return nil, slithub_recovery_model.ErrSetupPassword
	}
	if err := useCode(ctx, addr, u, code, emergencyEligible); err != nil {
		return nil, err
	}
	return u, nil
}

func isSetupName(u *user_model.User, name string) bool {
	return strings.ToLower(strings.TrimSpace(name)) == u.LowerName
}

// emergencyEligible: the emergency page admits only an account that can act as a local site administrator now.
func emergencyEligible(u *user_model.User) bool {
	return u.IsActive && u.IsAdmin && !u.ProhibitLogin && u.Type == user_model.UserTypeIndividual &&
		u.LoginSource == 0 && (u.LoginType == auth_model.NoType || u.LoginType == auth_model.Plain)
}

// useCode is the one code check of both pages: the per-address window, then eligible (nil on the sign-in form) and
// the sign-in prohibition before anything is consumed, then the single use with its audit event in one transaction,
// the refusal audit and mail, and the use mail (Readings (g), (h), (j)). Nothing of the typed value is logged.
func useCode(ctx context.Context, addr string, u *user_model.User, code string, eligible func(*user_model.User) bool) error {
	host := hostOf(addr)
	key := slithub_ratelimit.ClientKey(nil, addr)
	if wait := limited(key); wait > 0 {
		recordRefusal(ctx, u, host, true)
		return &slithub_ratelimit.RefusedError{Surface: surfaceRecovery, RetryAfter: wait}
	}
	var err error
	if eligible != nil && !eligible(u) {
		err = errRefused // refused like a wrong code, so the answer tells nothing about the account
	} else if u.ProhibitLogin {
		return user_model.ErrUserProhibitLogin{UID: u.ID, Name: u.Name}
	} else {
		err = consumeCode(ctx, u, host, code, eligible)
	}
	if errors.Is(err, errRefused) {
		recordRefusal(ctx, u, host, false)
		if refuse(key) {
			mailAdmins(ctx, u, subjectRefused, "slithub.mail.recovery_code_refused_body", host)
		}
		return slithub_recovery_model.ErrSetupPassword
	}
	if err != nil {
		return err
	}
	mailAdmins(ctx, u, subjectUsed, "slithub.mail.recovery_code_used_body", host)
	return nil
}

var errRefused = errors.New("refused")

// consumeCode is the transaction of useCode. The setup user is read again here, row-locked outside SQLite, and
// eligible is checked on that fresh row before the code row is updated (user read first, code update second, on both
// pages). A vanished or no longer eligible account consumes nothing and is refused like a wrong code.
func consumeCode(ctx context.Context, u *user_model.User, host, code string, eligible func(*user_model.User) bool) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		sess := db.GetEngine(ctx).ID(u.ID)
		if !setting.Database.Type.IsSQLite3() { // SQLite has one writer per database and no FOR UPDATE
			sess = sess.ForUpdate()
		}
		fresh := new(user_model.User)
		if has, err := sess.Get(fresh); err != nil {
			return err
		} else if !has {
			return errRefused
		}
		if eligible != nil && !eligible(fresh) {
			return errRefused
		}
		if fresh.ProhibitLogin {
			return user_model.ErrUserProhibitLogin{UID: fresh.ID, Name: fresh.Name}
		}
		ok, err := slithub_recovery_model.UseCode(ctx, fresh.ID, code)
		if err != nil {
			return err
		}
		if !ok {
			return errRefused
		}
		return slithub_audit.RecordTx(ctx, fresh, ActionCodeUse, audit.ScopeFromUser(fresh), nil, map[string]any{"address": host})
	})
}

func recordRefusal(ctx context.Context, setup *user_model.User, host string, isLimited bool) {
	if err := db.WithTx(ctx, func(ctx context.Context) error {
		return slithub_audit.RecordTx(ctx, user_model.NewGhostUser(), ActionCodeRefuse, audit.ScopeFromUser(setup), nil,
			map[string]any{"address": host, "limited": isLimited})
	}); err != nil {
		log.Error("slithub recovery: refusal audit: %v", err)
	}
}

// mailAdmins mails every other active individual site administrator; a mail error is logged only.
func mailAdmins(ctx context.Context, setup *user_model.User, subjectKey, bodyKey, host string) {
	admins, _, err := user_model.SearchUsers(ctx, user_model.SearchUserOptions{
		Actor: &user_model.User{IsAdmin: true}, // slithub: BR-ADMIN-03-005
		Types: []user_model.UserType{user_model.UserTypeIndividual}, IsAdmin: optional.Some(true), IsActive: optional.Some(true),
		ListOptions: db.ListOptionsAll,
	})
	if err != nil {
		log.Error("slithub recovery: mail recipients: %v", err)
		return
	}
	when := timeNow().UTC().Format(time.RFC3339)
	for _, a := range admins {
		if a.ID == setup.ID {
			continue
		}
		if err := slithub_mail.SendUser(ctx, a, tplAlert, subjectKey, map[string]any{
			"DisplayName": a.DisplayName(), "BodyKey": bodyKey, "Account": setup.Name, "Time": when, "Address": host, "SubjectArg": setup.Name,
		}); err != nil {
			log.Error("slithub recovery: mail to user %d: %v", a.ID, err)
		}
	}
}

// Generate replaces every code of the setup account with a new set and audits it (Rule 3, Rule 4).
func Generate(ctx context.Context, doer *user_model.User, download bool) ([]string, error) {
	if err := mayAdminister(doer); err != nil {
		return nil, err
	}
	_, u, err := setupUser(ctx)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return nil, ErrNoSetup
	}
	n := registry.Int(registry.KeyAuthRecoveryCodeCount, instance)
	length := registry.Int(registry.KeyAuthRecoveryCodeLength, instance)
	codes := make([]string, n)
	for i := range codes {
		codes[i] = util.CryptoRandomString(length)
	}
	err = db.WithTx(ctx, func(ctx context.Context) error {
		if err := slithub_recovery_model.ReplaceCodes(ctx, u.ID, codes); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionCodesGenerate, audit.ScopeSystem(), nil, map[string]any{"count": n, "download": download})
	})
	if err != nil {
		return nil, err
	}
	return codes, nil
}

// PanelData feeds templates/slithub/admin/recovery_panel.tmpl.
type PanelData struct {
	Shortcode       string
	SetupUser       string
	Unused          int64
	CreatedAt       timeutil.TimeStamp
	DisabledSources []string
	NewCodes        []string
}

// Panel returns the recovery panel of /-/admin/auths.
func Panel(ctx context.Context, doer *user_model.User) (*PanelData, error) {
	if err := mayAdminister(doer); err != nil {
		return nil, err
	}
	s, u, err := setupUser(ctx)
	if err != nil {
		return nil, err
	}
	p := &PanelData{}
	if s == nil {
		return p, nil
	}
	p.Shortcode, p.CreatedAt = s.Shortcode, s.CodesCreatedUnix
	if u != nil {
		p.SetupUser = u.Name
		if p.Unused, err = slithub_recovery_model.CountUnused(ctx, u.ID); err != nil {
			return nil, err
		}
	}
	for _, id := range s.DisabledSourceIDs() {
		src, err := auth_model.GetSourceByID(ctx, id)
		if err != nil {
			continue // a deleted source is left out
		}
		p.DisabledSources = append(p.DisabledSources, src.Name)
	}
	return p, nil
}

func isSSO(s *auth_model.Source) bool { return s.IsOAuth2() || s.IsSAML() }

// DisableSSO switches every active OAuth2 and SAML source off and remembers them (Reading (i)); it returns how many it switched off.
func DisableSSO(ctx context.Context, doer *user_model.User) (changed int, err error) {
	if err := mayAdminister(doer); err != nil {
		return 0, err
	}
	err = db.WithTx(ctx, func(ctx context.Context) error {
		s, err := slithub_recovery_model.GetSetup(ctx)
		if err != nil {
			return err
		}
		if s == nil {
			return ErrNoSetup
		}
		sources, err := db.Find[auth_model.Source](ctx, auth_model.FindSourcesOptions{IsActive: optional.Some(true)})
		if err != nil {
			return err
		}
		var ids []int64
		for _, src := range sources {
			if !isSSO(src) {
				continue
			}
			src.IsActive = false
			if err := auth_model.UpdateSource(ctx, src); err != nil {
				return err
			}
			ids = append(ids, src.ID)
		}
		if len(ids) == 0 {
			return nil
		}
		stored := s.DisabledSourceIDs()
		for _, id := range ids {
			if !slices.Contains(stored, id) {
				stored = append(stored, id)
			}
		}
		if err := slithub_recovery_model.SetDisabledSources(ctx, stored); err != nil {
			return err
		}
		changed = len(ids)
		return slithub_audit.RecordTx(ctx, doer, ActionSSODisable, audit.ScopeSystem(), map[string]any{"active": ids}, map[string]any{"disabled": stored})
	})
	if err != nil {
		return 0, err
	}
	return changed, nil
}

// EnableSSO switches the stored sources that still exist and are inactive back on and empties the set; it returns how many.
func EnableSSO(ctx context.Context, doer *user_model.User) (changed int, err error) {
	if err := mayAdminister(doer); err != nil {
		return 0, err
	}
	err = db.WithTx(ctx, func(ctx context.Context) error {
		s, err := slithub_recovery_model.GetSetup(ctx)
		if err != nil {
			return err
		}
		if s == nil {
			return ErrNoSetup
		}
		stored := s.DisabledSourceIDs()
		if len(stored) == 0 {
			return nil
		}
		enabled := []int64{}
		for _, id := range stored {
			src, err := auth_model.GetSourceByID(ctx, id)
			if errors.Is(err, util.ErrNotExist) || auth_model.IsErrSourceNotExist(err) {
				continue
			}
			if err != nil {
				return err
			}
			if src.IsActive {
				continue
			}
			src.IsActive = true
			if err := auth_model.UpdateSource(ctx, src); err != nil {
				return err
			}
			enabled = append(enabled, id)
		}
		if err := slithub_recovery_model.SetDisabledSources(ctx, nil); err != nil {
			return err
		}
		changed = len(enabled)
		return slithub_audit.RecordTx(ctx, doer, ActionSSOEnable, audit.ScopeSystem(), map[string]any{"disabled": stored}, map[string]any{"enabled": enabled})
	})
	if err != nil {
		return 0, err
	}
	return changed, nil
}
