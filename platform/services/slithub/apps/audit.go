// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package apps

import audit_model "gitea.dev/models/audit"

// Audit actions of installable apps (contract S34 section 4, R7, R8).
var (
	ActionAppCreate                = audit_model.Define("app_create", "Registered app {app} of {scope}.")
	ActionAppUpdate                = audit_model.Define("app_update", "Changed app {app} of {scope}.")
	ActionAppDelete                = audit_model.Define("app_delete", "Deleted app {app} of {scope}.")
	ActionAppKeyCreate             = audit_model.Define("app_key_create", "Added a private key to app {app}.")
	ActionAppKeyDelete             = audit_model.Define("app_key_delete", "Deleted a private key of app {app}.")
	ActionAppInstall               = audit_model.Define("app_install", "Installed app {app} on {scope}.")
	ActionAppUninstall             = audit_model.Define("app_uninstall", "Uninstalled app {app} from {scope}.")
	ActionAppInstallRequest        = audit_model.Define("app_install_request", "Requested app {app} in {scope}.")
	ActionAppInstallRequestApprove = audit_model.Define("app_install_request_approve", "Approved the request for app {app} in {scope}.")
	ActionAppInstallRequestDeny    = audit_model.Define("app_install_request_deny", "Denied the request for app {app} in {scope}.")
	ActionAppPermissionsApprove    = audit_model.Define("app_permissions_approve", "Approved the updated permissions of app {app} on {scope}.")
	ActionAppTokenCreate           = audit_model.Define("app_token_create", "App {app} minted an installation token for {scope}.")
)
