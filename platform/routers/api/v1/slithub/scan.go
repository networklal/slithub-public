// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"

	api "gitea.dev/modules/structs"
	"gitea.dev/services/context"
	slithub_scanresult "gitea.dev/services/slithub/scanresult"
)

// ImportScanResults stores the findings of a SARIF file for a commit (BR-CR-02-019).
func ImportScanResults(ctx *context.APIContext) {
	// swagger:operation POST /repos/{owner}/{repo}/code_scanning/sarifs/{sha} repository slithubImportScanResults
	// ---
	// summary: Import the results of a code scanner (SARIF 2.1.0) for a commit
	// consumes:
	// - application/sarif+json
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: owner
	//   in: path
	//   description: owner of the repo
	//   type: string
	//   required: true
	// - name: repo
	//   in: path
	//   description: name of the repo
	//   type: string
	//   required: true
	// - name: sha
	//   in: path
	//   description: full ID of the scanned commit
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   required: true
	//   schema:
	//     type: object
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubScanImport"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	//   "423":
	//     "$ref": "#/responses/repoArchivedError"

	// a form type must not pass: a form parser could read the body first
	media, _, err := mime.ParseMediaType(ctx.Req.Header.Get("Content-Type"))
	if err != nil || (media != "application/json" && media != "application/sarif+json") {
		ctx.APIError(http.StatusUnprocessableEntity, "Content-Type: rule media_type: use application/sarif+json or application/json")
		return
	}
	maxMiB := slithub_scanresult.MaxFileMiB()
	body, err := io.ReadAll(http.MaxBytesReader(ctx.Resp, ctx.Req.Body, int64(maxMiB)<<20))
	if _, tooLarge := errors.AsType[*http.MaxBytesError](err); tooLarge {
		ctx.APIError(http.StatusUnprocessableEntity, fmt.Sprintf("sarif: rule max_size: the file is larger than scan.max_sarif_mb (%d MiB)", maxMiB))
		return
	} else if err != nil {
		ctx.APIError(http.StatusBadRequest, "sarif: rule read: the body could not be read")
		return
	}
	sha := ctx.PathParam("sha")
	done, err := slithub_scanresult.Import(ctx, ctx.Doer, ctx.Repo.Repository, ctx.Repo.Permission, sha, body)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.JSON(http.StatusCreated, &api.SlithubScanImport{CommitSHA: sha, Findings: done.Findings, Skipped: done.Skipped})
}
