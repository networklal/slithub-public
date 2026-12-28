// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"archive/zip"
	"errors"
	"net/http"
	"regexp"
	"strings"

	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/egress"
	"gitea.dev/modules/slithub/logfmt"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/context"
	slithub_obs "gitea.dev/services/slithub/obs"
	slithub_setting "gitea.dev/services/slithub/setting"
)

const tplObsLogs templates.TplName = "slithub/admin/obs_logs"

// LoggingSettingsForm is the log level form of the settings page (BR-ADMIN-07-003 #1).
type LoggingSettingsForm struct {
	middleware.FormDefaultValidator
	Level string // logs.level is an Enum registry entry: slithub_setting.Set refuses any other value
}

// LoggingSettingsData fills the log level form (hook 18).
func LoggingSettingsData(ctx *context.Context) {
	ctx.Data["SlithubLogging"] = struct{ Level string }{registry.String("logs.level", registry.Scope{Kind: registry.ScopeInstance})}
}

// LoggingSettingsPost saves logs.level through F3's service (setting_set) and applies it at once (POST /-/admin/config/settings/logging).
func LoggingSettingsPost(ctx *context.Context) {
	form := web.GetForm[*LoggingSettingsForm](ctx)
	back := setting.AppSubURL + "/-/admin/config/settings"
	if _, err := slithub_setting.Set(ctx, ctx.Doer, registry.Scope{Kind: registry.ScopeInstance}, "logs.level", form.Level); err != nil {
		ctx.Flash.Error(err.Error())
		ctx.Redirect(back)
		return
	}
	logfmt.ApplyLevel(form.Level)
	ctx.Flash.Success(ctx.Tr("slithub.obs.saved"))
	ctx.Redirect(back)
}

// LogforwardSettingsForm is the CA bundle form of the settings page (BR-ADMIN-07-004, contract S48 4.5).
type LogforwardSettingsForm struct {
	middleware.FormDefaultValidator
	Bundle string
}

// flashLogforwardCA marks the flash of a CA bundle save, so that the section of the form shows the result itself.
const flashLogforwardCA = "slithub_logforward_ca"

// badCABlock finds the block number in the parse refusal of registry.ParseCABundle, for a plain first line.
var badCABlock = regexp.MustCompile(`: block (\d+) is not a CA certificate`)

func caBlockNumber(errText string) string {
	if m := badCABlock.FindStringSubmatch(errText); m != nil {
		return m[1]
	}
	return ""
}

// LogforwardSettingsData fills the CA bundle form: the stored bundle, its fingerprints, the tls receivers and the switch (hook 4.5).
func LogforwardSettingsData(ctx *context.Context) {
	bundle := registry.String(registry.KeyLogforwardCABundle, registry.Scope{Kind: registry.ScopeInstance})
	var errText, saved string
	if flash, ok := ctx.Data["Flash"].(*middleware.Flash); ok && flash != nil && flash.Get(flashLogforwardCA) != "" {
		errText, saved = flash.ErrorMsg, flash.SuccessMsg
	}
	ctx.Data["SlithubLogforward"] = struct {
		Bundle       string
		Fingerprints []string
		Receivers    []egress.TLSReceiver
		SwitchOn     bool
		Error, Saved string
		Block        string
	}{bundle, egress.CABundleFingerprints(bundle), egress.TLSReceivers(), egress.DestLogForward.On(), errText, saved, caBlockNumber(errText)}
}

// LogforwardSettingsPost saves logforward.ca_bundle through F3's service, which checks it against the tls receivers
// while forwarding is on (POST /-/admin/config/settings/logforward); an empty field unsets the key.
func LogforwardSettingsPost(ctx *context.Context) {
	form := web.GetForm[*LogforwardSettingsForm](ctx)
	back := setting.AppSubURL + "/-/admin/config/settings"
	bundle := strings.TrimSpace(form.Bundle)
	ctx.Flash.Set(flashLogforwardCA, "1")
	var err error
	checkCtx, report := registry.WithCABundleReport(ctx)
	if bundle == "" {
		err = slithub_setting.Unset(ctx, ctx.Doer, slithub_setting.ScopeInstance(), registry.KeyLogforwardCABundle)
	} else {
		_, err = slithub_setting.Set(checkCtx, ctx.Doer, slithub_setting.ScopeInstance(), registry.KeyLogforwardCABundle, bundle)
	}
	if err != nil {
		ctx.Flash.Error(err.Error())
		ctx.Redirect(back)
		return
	}
	switch {
	case bundle == "":
		ctx.Flash.Success(ctx.Tr("slithub.logforward.cleared"))
	case report.Off:
		ctx.Flash.Success(ctx.Tr("slithub.logforward.saved_off"))
	case report.Checked == 0:
		ctx.Flash.Success(ctx.Tr("slithub.logforward.saved_none"))
	default:
		ctx.Flash.Success(ctx.Tr("slithub.logforward.saved_checked", report.Checked))
	}
	ctx.Redirect(back)
}

// Logs shows the last logs.view_lines lines of each current log file (GET /-/admin/slithub/logs, BR-ADMIN-07-003 #4).
func Logs(ctx *context.Context) {
	files, err := slithub_obs.Tail(ctx, ctx.Doer, int(registry.Int("logs.view_lines", registry.Scope{Kind: registry.ScopeInstance})))
	if errors.Is(err, slithub_obs.ErrNotFound) {
		ctx.NotFound(nil)
		return
	} else if err != nil {
		ctx.ServerError("slithub logs", err)
		return
	}
	ctx.Data["Title"] = ctx.Tr("slithub.obs.logs_title")
	ctx.Data["PageIsAdminSlithubLogs"] = true
	ctx.Data["LogFiles"] = files
	ctx.HTML(http.StatusOK, tplObsLogs)
}

// DiagnosisGuard validates a support bundle request and takes the single-flight lock before any header is
// written (hook 16, BR-ADMIN-07-019 #5); false when it has answered.
func DiagnosisGuard(ctx *context.Context) (func(), bool) {
	kind := "standard"
	if ctx.FormBool("extended") {
		kind = "extended"
	}
	if err := slithub_obs.CheckBundle(kind, ctx.FormInt("days")); err != nil {
		ctx.PlainText(http.StatusUnprocessableEntity, err.Error())
		return nil, false
	}
	release, ok := slithub_obs.Acquire()
	if !ok {
		ctx.PlainText(http.StatusConflict, slithub_obs.ErrBusy.Error())
		return nil, false
	}
	return release, true
}

// DiagnosisExtra appends the slithub files of a standard bundle to the diagnosis zip (hook 17).
func DiagnosisExtra(ctx *context.Context, zw *zip.Writer) {
	if err := slithub_obs.WriteBundle(ctx, ctx.Doer, zw, "standard", ctx.FormInt("days")); errors.Is(err, util.ErrNotExist) {
		ctx.NotFound(err)
	} else if err != nil {
		log.Error("slithub support bundle: %v", err)
	}
}
