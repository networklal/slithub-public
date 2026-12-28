// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"
	"strings"

	slithub_recovery_model "gitea.dev/models/slithub/recovery"
	"gitea.dev/modules/log"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	slithub_recovery "gitea.dev/services/slithub/recovery"
)

// dataRecoveryNewCodes carries a freshly generated set from Generate to the panel of the same response (never the
// session, contract S46 section 2).
const dataRecoveryNewCodes = "SlithubRecoveryNewCodes"

// recoveryResult is what the panel says about the action this response answers; a refusal sets none.
type recoveryResult struct {
	Kind  string // generate, disable or enable
	Count int    // sources switched off or on
}

const dataRecoveryResult = "SlithubRecoveryResult"

// RecoveryPanel feeds the recovery panel of /-/admin/auths (BR-IAM-03-023); a failure hides the panel.
func RecoveryPanel(ctx *context.Context) {
	p, err := slithub_recovery.Panel(ctx, ctx.Doer)
	if err != nil {
		log.Error("recovery panel: %v", err)
		return
	}
	if codes, ok := ctx.Data[dataRecoveryNewCodes].([]string); ok {
		p.NewCodes = codes
	}
	ctx.Data["SlithubRecovery"] = p
}

// recoveryError writes the refusal of a recovery or SSO action; true when written.
func recoveryError(ctx *context.Context, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, util.ErrPermissionDenied):
		ctx.HTTPError(http.StatusForbidden)
	case errors.Is(err, slithub_recovery.ErrNoSetup):
		ctx.HTTPError(http.StatusUnprocessableEntity, ctx.Locale.TrString("slithub.recovery.no_setup"))
	default:
		ctx.ServerError("slithub recovery", err)
	}
	return true
}

// RecoveryGeneratePost makes a new set and leaves the page to admin.Authentications in the same response.
func RecoveryGeneratePost(ctx *context.Context) {
	codes, err := slithub_recovery.Generate(ctx, ctx.Doer, false)
	if recoveryError(ctx, err) {
		return
	}
	ctx.Data[dataRecoveryNewCodes] = codes
	ctx.Data[dataRecoveryResult] = recoveryResult{Kind: "generate"}
	ctx.Resp.Header().Set("Cache-Control", "no-store")
}

// RecoveryDownloadPost makes a new set and answers it as a text attachment (claim "downloadable").
func RecoveryDownloadPost(ctx *context.Context) {
	codes, err := slithub_recovery.Generate(ctx, ctx.Doer, true)
	if recoveryError(ctx, err) {
		return
	}
	shortcode := "slithub"
	if s, err := slithub_recovery_model.GetSetup(ctx); err == nil && s != nil {
		shortcode = s.Shortcode
	}
	h := ctx.Resp.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Content-Disposition", `attachment; filename="`+shortcode+`-recovery-codes.txt"`)
	h.Set("Cache-Control", "no-store")
	ctx.Resp.WriteHeader(http.StatusOK)
	_, _ = ctx.Resp.Write([]byte(strings.Join(codes, "\n") + "\n"))
}

// SSODisablePost switches every SSO sign-in source off (BR-IAM-03-023 #2).
func SSODisablePost(ctx *context.Context) {
	changed, err := slithub_recovery.DisableSSO(ctx, ctx.Doer)
	if recoveryError(ctx, err) {
		return
	}
	ctx.Data[dataRecoveryResult] = recoveryResult{Kind: "disable", Count: changed}
	ctx.Resp.Header().Set("Cache-Control", "no-store")
}

// SSOEnablePost switches the sources Disable switched off back on.
func SSOEnablePost(ctx *context.Context) {
	changed, err := slithub_recovery.EnableSSO(ctx, ctx.Doer)
	if recoveryError(ctx, err) {
		return
	}
	ctx.Data[dataRecoveryResult] = recoveryResult{Kind: "enable", Count: changed}
	ctx.Resp.Header().Set("Cache-Control", "no-store")
}

// RefuseSetupAccountGrant answers 403 when the setup account asks for an OAuth2 grant (contract S46 4.4).
func RefuseSetupAccountGrant(ctx *context.Context) bool {
	if ctx.Doer != nil && slithub_recovery_model.IsSetupUser(ctx, ctx.Doer.ID) {
		ctx.HTTPError(http.StatusForbidden, ctx.Locale.TrString("slithub.recovery.no_grant"))
		return true
	}
	return false
}
