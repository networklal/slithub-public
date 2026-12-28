// Copyright 2014 The Gogs Authors. All rights reserved.
// Copyright 2018 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package setting

import (
	"errors"
	"net/http"

	asymkey_model "gitea.dev/models/asymkey"
	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util" // slithub: BR-REPO-06-027
	"gitea.dev/modules/web"
	slithub_web "gitea.dev/routers/web/slithub" // slithub: BR-ADMIN-01-023
	asymkey_service "gitea.dev/services/asymkey"
	"gitea.dev/services/audit"
	"gitea.dev/services/context"
	"gitea.dev/services/forms"
	slithub_gpgkey "gitea.dev/services/slithub/gpgkey" // slithub: BR-REPO-06-027
	slithub_sshkey "gitea.dev/services/slithub/sshkey" // slithub: BR-IAM-05-022
)

const (
	tplSettingsKeys templates.TplName = "user/settings/keys"
)

// Keys render user's SSH/GPG public keys page
func Keys(ctx *context.Context) {
	if user_model.IsFeatureDisabledWithLoginType(ctx.Doer, setting.UserFeatureManageSSHKeys, setting.UserFeatureManageGPGKeys) {
		ctx.NotFound(errors.New("keys setting is not allowed to be changed"))
		return
	}

	ctx.Data["Title"] = ctx.Tr("settings.ssh_gpg_keys")
	ctx.Data["PageIsSettingsKeys"] = true
	ctx.Data["DisableSSH"] = setting.SSH.Disabled
	ctx.Data["BuiltinSSH"] = setting.SSH.StartBuiltinServer
	ctx.Data["AllowPrincipals"] = setting.SSH.AuthorizedPrincipalsEnabled

	loadKeysData(ctx)

	ctx.HTML(http.StatusOK, tplSettingsKeys)
}

// KeysPost response for change user's SSH/GPG keys
func KeysPost(ctx *context.Context) {
	form := web.GetForm[*forms.AddKeyForm](ctx)
	ctx.Data["Title"] = ctx.Tr("settings_title")
	ctx.Data["PageIsSettingsKeys"] = true
	ctx.Data["DisableSSH"] = setting.SSH.Disabled
	ctx.Data["BuiltinSSH"] = setting.SSH.StartBuiltinServer
	ctx.Data["AllowPrincipals"] = setting.SSH.AuthorizedPrincipalsEnabled

	if ctx.HasError() {
		loadKeysData(ctx)

		ctx.HTML(http.StatusOK, tplSettingsKeys)
		return
	}
	switch form.Type {
	case "principal":
		content, err := asymkey_model.CheckPrincipalKeyString(ctx, ctx.Doer, form.Content)
		if err != nil {
			if db.IsErrSSHDisabled(err) {
				ctx.Flash.Info(ctx.Tr("settings.ssh_disabled"))
			} else {
				ctx.Flash.Error(ctx.Tr("form.invalid_ssh_principal", err.Error()))
			}
			ctx.Redirect(setting.AppSubURL + "/user/settings/keys")
			return
		}
		key, err := asymkey_service.AddPrincipalKey(ctx, ctx.Doer.ID, content, 0)
		if err != nil {
			ctx.Data["HasPrincipalError"] = true
			switch {
			case asymkey_model.IsErrKeyAlreadyExist(err), asymkey_model.IsErrKeyNameAlreadyUsed(err):
				loadKeysData(ctx)

				ctx.Data["Err_Content"] = true
				ctx.RenderWithErrDeprecated(ctx.Tr("settings.ssh_principal_been_used"), tplSettingsKeys, &form)
			default:
				ctx.ServerError("AddPrincipalKey", err)
			}
			return
		}

		audit.Record(ctx, audit_model.UserKeyPrincipalAdd, ctx.Doer, "key", key.Name)

		ctx.Flash.Success(ctx.Tr("settings.add_principal_success", form.Content))
		ctx.Redirect(setting.AppSubURL + "/user/settings/keys")
	case "gpg":
		if user_model.IsFeatureDisabledWithLoginType(ctx.Doer, setting.UserFeatureManageGPGKeys) {
			ctx.NotFound(errors.New("gpg keys setting is not allowed to be visited"))
			return
		}

		token := asymkey_model.VerificationToken(ctx.Doer, 1)
		lastToken := asymkey_model.VerificationToken(ctx.Doer, 0)

		keys, outcome, err := slithub_gpgkey.Add(ctx, ctx.Doer, ctx.Doer, form.Content, token, form.Signature) // slithub: BR-REPO-06-027
		if err != nil && asymkey_model.IsErrGPGInvalidTokenSignature(err) {
			keys, outcome, err = slithub_gpgkey.Add(ctx, ctx.Doer, ctx.Doer, form.Content, lastToken, form.Signature) // slithub: BR-REPO-06-027
		}
		if err != nil {
			ctx.Data["HasGPGError"] = true
			var errInvalidTokenSignature asymkey_model.ErrGPGInvalidTokenSignature
			var errNoEmailFound asymkey_model.ErrGPGNoEmailFound
			switch {
			case asymkey_model.IsErrGPGKeyParsing(err):
				ctx.Flash.Error(ctx.Tr("form.invalid_gpg_key", err.Error()))
				ctx.Redirect(setting.AppSubURL + "/user/settings/keys")
			case asymkey_model.IsErrGPGKeyIDAlreadyUsed(err):
				loadKeysData(ctx)

				ctx.Data["Err_Content"] = true
				ctx.RenderWithErrDeprecated(ctx.Tr("settings.gpg_key_id_used"), tplSettingsKeys, &form)
			case errors.As(err, &errInvalidTokenSignature):
				loadKeysData(ctx)
				ctx.Data["Err_Content"] = true
				ctx.Data["Err_Signature"] = true
				keyID := errInvalidTokenSignature.ID
				ctx.Data["KeyID"] = keyID
				ctx.Data["PaddedKeyID"] = asymkey_model.PaddedKeyID(keyID)
				ctx.RenderWithErrDeprecated(ctx.Tr("settings.gpg_invalid_token_signature"), tplSettingsKeys, &form)
			case errors.As(err, &errNoEmailFound):
				loadKeysData(ctx)

				ctx.Data["Err_Content"] = true
				ctx.Data["Err_Signature"] = true
				keyID := errNoEmailFound.ID
				ctx.Data["KeyID"] = keyID
				ctx.Data["PaddedKeyID"] = asymkey_model.PaddedKeyID(keyID)
				ctx.RenderWithErrDeprecated(ctx.Tr("settings.gpg_no_key_email_found"), tplSettingsKeys, &form)
			default:
				ctx.ServerError("AddPublicKey", err)
			}
			return
		}
		if outcome != slithub_gpgkey.Added { // slithub: BR-REPO-06-027
			ctx.Flash.Success(ctx.Tr(util.Iif(outcome == slithub_gpgkey.KeyRevoked, "slithub.gpg.revoked_flash", "slithub.gpg.subkeys_revoked_flash"))) // slithub: BR-REPO-06-027
			ctx.Redirect(setting.AppSubURL + "/user/settings/keys")                                                                                     // slithub: BR-REPO-06-027
			return                                                                                                                                      // slithub: BR-REPO-06-027
		} // slithub: BR-REPO-06-027
		keyIDs := ""
		for _, key := range keys {
			keyIDs += key.KeyID
			keyIDs += ", "
		}
		if len(keyIDs) > 0 {
			keyIDs = keyIDs[:len(keyIDs)-2]
		}
		ctx.Flash.Success(ctx.Tr("settings.add_gpg_key_success", keyIDs))
		ctx.Redirect(setting.AppSubURL + "/user/settings/keys")
	case "verify_gpg":
		token := asymkey_model.VerificationToken(ctx.Doer, 1)
		lastToken := asymkey_model.VerificationToken(ctx.Doer, 0)

		keyID, err := asymkey_model.VerifyGPGKey(ctx, ctx.Doer.ID, form.KeyID, token, form.Signature)
		if err != nil && asymkey_model.IsErrGPGInvalidTokenSignature(err) {
			keyID, err = asymkey_model.VerifyGPGKey(ctx, ctx.Doer.ID, form.KeyID, lastToken, form.Signature)
		}
		if err != nil {
			ctx.Data["HasGPGVerifyError"] = true
			var errInvalidTokenSignature asymkey_model.ErrGPGInvalidTokenSignature
			switch {
			case errors.As(err, &errInvalidTokenSignature):
				loadKeysData(ctx)
				ctx.Data["VerifyingID"] = form.KeyID
				ctx.Data["Err_Signature"] = true
				keyID := errInvalidTokenSignature.ID
				ctx.Data["KeyID"] = keyID
				ctx.Data["PaddedKeyID"] = asymkey_model.PaddedKeyID(keyID)
				ctx.RenderWithErrDeprecated(ctx.Tr("settings.gpg_invalid_token_signature"), tplSettingsKeys, &form)
			default:
				ctx.ServerError("VerifyGPG", err)
			}
			return
		}
		ctx.Flash.Success(ctx.Tr("settings.verify_gpg_key_success", keyID))
		ctx.Redirect(setting.AppSubURL + "/user/settings/keys")
	case "ssh":
		if user_model.IsFeatureDisabledWithLoginType(ctx.Doer, setting.UserFeatureManageSSHKeys) {
			ctx.NotFound(errors.New("ssh keys setting is not allowed to be visited"))
			return
		}

		content, err := asymkey_model.CheckPublicKeyString(form.Content)
		if err != nil {
			if db.IsErrSSHDisabled(err) {
				ctx.Flash.Info(ctx.Tr("settings.ssh_disabled"))
			} else if asymkey_model.IsErrKeyUnableVerify(err) {
				ctx.Flash.Info(ctx.Tr("form.unable_verify_ssh_key"))
			} else if err == asymkey_model.ErrKeyIsPrivate {
				ctx.Flash.Error(ctx.Tr("form.must_use_public_key"))
			} else {
				ctx.Flash.Error(ctx.Tr("form.invalid_ssh_key", err.Error()))
			}
			ctx.Redirect(setting.AppSubURL + "/user/settings/keys")
			return
		}

		expiry, ok := slithub_web.FormExpiry(ctx, form.ExpiresAt) // slithub: BR-ADMIN-01-023
		if !ok {                                                  // slithub: BR-ADMIN-01-023
			return // slithub: BR-ADMIN-01-023
		} // slithub: BR-ADMIN-01-023
		_, err = slithub_sshkey.AddUserKey(ctx, ctx.Doer, ctx.Doer.ID, form.Title, content, expiry, ctx.FormString("slithub_usage")) // slithub: BR-IAM-05-022, BR-GOV-02-001
		if err != nil {
			ctx.Data["HasSSHError"] = true
			switch {
			case slithub_web.CredentialRefused(ctx, err, setting.AppSubURL+"/user/settings/keys"): // slithub: BR-ADMIN-01-023
			case asymkey_model.IsErrKeyAlreadyExist(err):
				loadKeysData(ctx)

				ctx.Data["Err_Content"] = true
				ctx.RenderWithErrDeprecated(ctx.Tr("settings.ssh_key_been_used"), tplSettingsKeys, &form)
			case asymkey_model.IsErrKeyNameAlreadyUsed(err):
				loadKeysData(ctx)

				ctx.Data["Err_Title"] = true
				ctx.RenderWithErrDeprecated(ctx.Tr("settings.ssh_key_name_used"), tplSettingsKeys, &form)
			case asymkey_model.IsErrKeyUnableVerify(err):
				ctx.Flash.Info(ctx.Tr("form.unable_verify_ssh_key"))
				ctx.Redirect(setting.AppSubURL + "/user/settings/keys")
			default:
				ctx.ServerError("AddPublicKey", err)
			}
			return
		}

		ctx.Flash.Success(ctx.Tr("settings.add_key_success", form.Title))
		ctx.Redirect(setting.AppSubURL + "/user/settings/keys")
	case "verify_ssh":
		if user_model.IsFeatureDisabledWithLoginType(ctx.Doer, setting.UserFeatureManageSSHKeys) {
			ctx.NotFound(errors.New("ssh keys setting is not allowed to be visited"))
			return
		}

		token := asymkey_model.VerificationToken(ctx.Doer, 1)
		lastToken := asymkey_model.VerificationToken(ctx.Doer, 0)

		fingerprint, err := asymkey_model.VerifySSHKey(ctx, ctx.Doer.ID, form.Fingerprint, token, form.Signature)
		if err != nil && asymkey_model.IsErrSSHInvalidTokenSignature(err) {
			fingerprint, err = asymkey_model.VerifySSHKey(ctx, ctx.Doer.ID, form.Fingerprint, lastToken, form.Signature)
		}
		if err != nil {
			ctx.Data["HasSSHVerifyError"] = true
			var errInvalidTokenSignature asymkey_model.ErrSSHInvalidTokenSignature
			switch {
			case errors.As(err, &errInvalidTokenSignature):
				loadKeysData(ctx)
				ctx.Data["Err_Signature"] = true
				ctx.Data["Fingerprint"] = errInvalidTokenSignature.Fingerprint
				ctx.RenderWithErrDeprecated(ctx.Tr("settings.ssh_invalid_token_signature"), tplSettingsKeys, &form)
			default:
				ctx.ServerError("VerifySSH", err)
			}
			return
		}
		ctx.Flash.Success(ctx.Tr("settings.verify_ssh_key_success", fingerprint))
		ctx.Redirect(setting.AppSubURL + "/user/settings/keys")

	default:
		ctx.Flash.Warning("Function not implemented")
		ctx.Redirect(setting.AppSubURL + "/user/settings/keys")
	}
}

// DeleteKey response for delete user's SSH/GPG key
func DeleteKey(ctx *context.Context) {
	switch ctx.FormString("type") {
	case "gpg":
		if user_model.IsFeatureDisabledWithLoginType(ctx.Doer, setting.UserFeatureManageGPGKeys) {
			ctx.JSONError("gpg keys setting is not allowed to be visited")
			return
		}
		key, err := asymkey_model.GetGPGKeyForUserByID(ctx, ctx.Doer.ID, ctx.FormInt64("id"))
		if err != nil && !asymkey_model.IsErrGPGKeyNotExist(err) {
			ctx.ServerError("GetGPGKeyForUserByID", err)
			return
		}
		if err := asymkey_model.DeleteGPGKey(ctx, ctx.Doer, ctx.FormInt64("id")); err != nil {
			ctx.JSONError("Failed to delete PGP key")
			return
		}
		if key != nil {
			audit.Record(ctx, audit_model.UserKeyGPGRemove, ctx.Doer, "gpg_key_id", key.KeyID)
		}
		ctx.Flash.Success(ctx.Tr("settings.gpg_key_deletion_success"))
	case "ssh":
		if user_model.IsFeatureDisabledWithLoginType(ctx.Doer, setting.UserFeatureManageSSHKeys) {
			ctx.JSONError("ssh keys setting is not allowed to be visited")
			return
		}

		keyID := ctx.FormInt64("id")
		if !slithubOwnKey(ctx, keyID, false, "Failed to delete SSH key") { // slithub: BR-IAM-04-001
			return // slithub: BR-IAM-04-001
		} // slithub: BR-IAM-04-001
		external, err := asymkey_model.PublicKeyIsExternallyManaged(ctx, keyID)
		if err != nil {
			ctx.ServerError("sshKeysExternalManaged", err)
			return
		}
		if external {
			ctx.JSONError(ctx.Tr("settings.ssh_externally_managed"))
			return
		}
		if err := asymkey_service.DeletePublicKey(ctx, ctx.Doer, keyID); err != nil {
			ctx.JSONError("Failed to delete SSH key")
			return
		}
		ctx.Flash.Success(ctx.Tr("settings.ssh_key_deletion_success"))
	case "principal":
		if !slithubOwnKey(ctx, ctx.FormInt64("id"), true, "Failed to delete SSH principal key") { // slithub: BR-IAM-04-001
			return // slithub: BR-IAM-04-001
		} // slithub: BR-IAM-04-001
		if err := asymkey_service.DeletePublicKey(ctx, ctx.Doer, ctx.FormInt64("id")); err != nil {
			ctx.JSONError("Failed to delete SSH principal key")
			return
		}
		ctx.Flash.Success(ctx.Tr("settings.ssh_principal_deletion_success"))
	default:
		ctx.JSONError("unsupported key type")
		return
	}
	ctx.JSONRedirect(setting.AppSubURL + "/user/settings/keys")
}

// slithubOwnKey reports whether the key is the doer's and of the form's type; every other key gets the answer of a missing one, msg. // slithub: BR-IAM-04-001
func slithubOwnKey(ctx *context.Context, keyID int64, principal bool, msg string) bool { // slithub: BR-IAM-04-001
	key, err := asymkey_model.GetPublicKeyByID(ctx, keyID)  // slithub: BR-IAM-04-001
	if err != nil && !asymkey_model.IsErrKeyNotExist(err) { // slithub: BR-IAM-04-001
		ctx.ServerError("GetPublicKeyByID", err) // slithub: BR-IAM-04-001
		return false                             // slithub: BR-IAM-04-001
	} // slithub: BR-IAM-04-001
	if err != nil || key.OwnerID != ctx.Doer.ID || (key.Type == asymkey_model.KeyTypePrincipal) != principal { // slithub: BR-IAM-04-001
		ctx.JSONError(msg) // slithub: BR-IAM-04-001
		return false       // slithub: BR-IAM-04-001
	} // slithub: BR-IAM-04-001
	return true // slithub: BR-IAM-04-001
} // slithub: BR-IAM-04-001

func loadKeysData(ctx *context.Context) {
	ctx.Data["SlithubExpiryDefault"] = slithub_web.KeyExpiryDefault() // slithub: BR-ADMIN-01-023
	ctx.Data["SlithubSSO"] = slithub_web.SSOAuthData(ctx)             // slithub: BR-IAM-03-008
	keys, err := db.Find[asymkey_model.PublicKey](ctx, asymkey_model.FindPublicKeyOptions{
		OwnerID:    ctx.Doer.ID,
		NotKeytype: asymkey_model.KeyTypePrincipal,
	})
	if err != nil {
		ctx.ServerError("ListPublicKeys", err)
		return
	}
	ctx.Data["Keys"] = keys
	ctx.Data["SlithubKeyFlags"] = slithub_sshkey.Flags(ctx, keys) // slithub: BR-IAM-05-022

	externalKeys, err := asymkey_model.PublicKeysAreExternallyManaged(ctx, keys)
	if err != nil {
		ctx.ServerError("ListPublicKeys", err)
		return
	}
	ctx.Data["ExternalKeys"] = externalKeys

	gpgkeys, err := db.Find[asymkey_model.GPGKey](ctx, asymkey_model.FindGPGKeyOptions{
		ListOptions: db.ListOptionsAll,
		OwnerID:     ctx.Doer.ID,
	})
	if err != nil {
		ctx.ServerError("ListGPGKeys", err)
		return
	}
	if err := asymkey_model.GPGKeyList(gpgkeys).LoadSubKeys(ctx); err != nil {
		ctx.ServerError("LoadSubKeys", err)
		return
	}
	ctx.Data["GPGKeys"] = gpgkeys
	ctx.Data["SlithubRevokedGPG"] = slithub_gpgkey.RevokedIDs(ctx, gpgkeys) // slithub: BR-REPO-06-027
	tokenToSign := asymkey_model.VerificationToken(ctx.Doer, 1)

	// generate a new aes cipher using the token
	ctx.Data["TokenToSign"] = tokenToSign

	principals, err := db.Find[asymkey_model.PublicKey](ctx, asymkey_model.FindPublicKeyOptions{
		ListOptions: db.ListOptionsAll,
		OwnerID:     ctx.Doer.ID,
		KeyTypes:    []asymkey_model.KeyType{asymkey_model.KeyTypePrincipal},
	})
	if err != nil {
		ctx.ServerError("ListPrincipalKeys", err)
		return
	}
	ctx.Data["Principals"] = principals

	ctx.Data["VerifyingID"] = ctx.FormString("verify_gpg")
	ctx.Data["VerifyingFingerprint"] = ctx.FormString("verify_ssh")
}
