// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"time"

	slithub_credential_model "gitea.dev/models/slithub/credential"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web"
	"gitea.dev/routers/api/v1/utils"
	"gitea.dev/services/context"
	slithub_credential "gitea.dev/services/slithub/credential"
)

func credentialTime(t timeutil.TimeStamp) *time.Time {
	if t == 0 {
		return nil
	}
	v := t.AsTime().UTC()
	return &v
}

func toAPICredential(r *slithub_credential_model.InventoryRow) *api.SlithubCredential {
	return &api.SlithubCredential{
		Type: r.Type, ID: r.ID, OwnerID: r.OwnerID, Owner: r.OwnerName, Name: r.Name, Scopes: r.Scope,
		Fingerprint: r.Fingerprint, ClientID: r.ClientID, CreatedAt: r.CreatedUnix.AsTime().UTC(),
		LastUsedAt: credentialTime(r.LastUsedUnix), ExpiresAt: credentialTime(r.ExpiresUnix), RevokedAt: credentialTime(r.RevokedUnix),
	}
}

// AdminListCredentials lists the credentials of one type
func AdminListCredentials(ctx *context.APIContext) {
	// swagger:operation GET /admin/credentials admin adminListCredentials
	// ---
	// summary: List the credentials of one type in the instance inventory
	// produces:
	// - application/json
	// parameters:
	// - name: type
	//   in: query
	//   description: access_token, ssh_key, deploy_key, gpg_key or oauth2_application
	//   type: string
	//   required: true
	// - name: owner
	//   in: query
	//   description: user name of the owner
	//   type: string
	// - name: page
	//   in: query
	//   description: page number of results to return (1-based)
	//   type: integer
	// - name: limit
	//   in: query
	//   description: page size of results
	//   type: integer
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubCredentialList"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	opts := utils.GetListOptions(ctx)
	rows, total, err := slithub_credential.List(ctx, ctx.Doer, slithub_credential.ListOptions{
		Type: ctx.FormTrim("type"), Owner: ctx.FormTrim("owner"), ListOptions: opts,
	})
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	out := make([]*api.SlithubCredential, len(rows))
	for i, r := range rows {
		out[i] = toAPICredential(r)
	}
	ctx.SetLinkHeader(total, opts.PageSize)
	ctx.SetTotalCountHeader(total)
	ctx.JSON(http.StatusOK, out)
}

// AdminCredentialCounts returns the number of credentials per type
func AdminCredentialCounts(ctx *context.APIContext) {
	// swagger:operation GET /admin/credentials/counts admin adminCredentialCounts
	// ---
	// summary: Count the credentials of the instance per type
	// produces:
	// - application/json
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubCredentialCounts"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	counts, _, err := slithub_credential.Counts(ctx, ctx.Doer)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.JSON(http.StatusOK, &api.SlithubCredentialCounts{
		AccessToken: counts[slithub_credential_model.TypeAccessToken], SSHKey: counts[slithub_credential_model.TypeSSHKey],
		DeployKey: counts[slithub_credential_model.TypeDeployKey], GPGKey: counts[slithub_credential_model.TypeGPGKey],
		OAuth2Application: counts[slithub_credential_model.TypeOAuth2App],
	})
}

// AdminExportCredentials exports the inventory as CSV
func AdminExportCredentials(ctx *context.APIContext) {
	// swagger:operation GET /admin/credentials/export admin adminExportCredentials
	// ---
	// summary: Export the credential inventory as CSV, without any token value
	// produces:
	// - text/csv
	// responses:
	//   "200":
	//     description: the inventory as CSV
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	if !ctx.Doer.IsAdmin { // the header goes out before the service checks
		ctx.APIErrorAuto(util.ErrPermissionDenied)
		return
	}
	start := func() {
		ctx.SetServeHeaders(context.ServeHeaderOptions{ContentType: "text/csv; charset=utf-8", Filename: "credentials.csv"})
	}
	if err := slithub_credential.WriteCSV(ctx, ctx.Doer, ctx.Resp, start); err != nil {
		ctx.APIErrorAuto(err)
	}
}

// AdminBulkDeleteCredentials queues a bulk deletion of tokens and SSH keys
func AdminBulkDeleteCredentials(ctx *context.APIContext) {
	// swagger:operation POST /admin/credentials/bulk_delete admin adminBulkDeleteCredentials
	// ---
	// summary: Permanently delete the access tokens and SSH keys of one user or all users, in the background
	// consumes:
	// - application/json
	// parameters:
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubCredentialBulkDeleteOption"
	// responses:
	//   "202":
	//     "$ref": "#/responses/empty"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	form := web.GetForm[*api.SlithubCredentialBulkDeleteOption](ctx)
	err := slithub_credential.BulkDelete(ctx, ctx.Doer, slithub_credential.BulkOptions{Owner: form.Owner, Types: form.Types, AllUsers: form.AllUsers})
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.Status(http.StatusAccepted)
}

// AdminRevokeCredential revokes an access token or deletes a user SSH key
func AdminRevokeCredential(ctx *context.APIContext) {
	// swagger:operation DELETE /admin/credentials/{type}/{id} admin adminRevokeCredential
	// ---
	// summary: Revoke an access token or delete a user SSH key from the inventory; the owner is notified
	// parameters:
	// - name: type
	//   in: path
	//   description: access_token or ssh_key
	//   type: string
	//   required: true
	// - name: id
	//   in: path
	//   description: ID of the credential
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	if _, err := slithub_credential.Revoke(ctx, ctx.Doer, ctx.PathParam("type"), ctx.PathParamInt64("id")); err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.Status(http.StatusNoContent)
}
