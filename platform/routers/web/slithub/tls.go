// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub // slithub: BR-ADMIN-08-001

import (
	"errors"
	"io"
	"net/http"
	"strings"

	slithub_egress "gitea.dev/modules/slithub/egress"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	slithub_setting "gitea.dev/services/slithub/setting"
	slithub_tlscert "gitea.dev/services/slithub/tlscert"
)

const (
	tplTLS templates.TplName = "slithub/admin/tls"
	// maxPEMUpload bounds one uploaded certificate or key file.
	maxPEMUpload = 256 << 10
)

// TLSCertificates shows the certificate of the listener and the trusted CAs (GET /-/admin/tls).
func TLSCertificates(ctx *context.Context) {
	renderTLS(ctx)
}

func renderTLS(ctx *context.Context) {
	ctx.Data["Title"] = ctx.Tr("slithub.tls.title")
	ctx.Data["PageIsAdminSlithubTLS"] = true
	info, err := slithub_tlscert.View(ctx, ctx.Doer)
	if err != nil {
		ctx.ServerError("slithub tlscert View", err)
		return
	}
	ctx.Data["TLS"] = info
	bundle := registry.String(registry.KeyEgressCABundle, registry.Scope{Kind: registry.ScopeInstance})
	ctx.Data["TLSBundle"] = bundle
	ctx.Data["TLSFingerprints"] = slithub_egress.CABundleFingerprints(bundle)
	ctx.HTML(http.StatusOK, tplTLS)
}

// tlsResult renders the page with the outcome; only refusals made for the reader are shown, never a driver's text.
func tlsResult(ctx *context.Context, section, done string, err error) {
	switch {
	case err == nil:
		ctx.Data["TLSDone"+section] = ctx.Tr(done)
	case errors.Is(err, util.ErrInvalidArgument), errors.Is(err, util.ErrAlreadyExist), errors.Is(err, util.ErrUnprocessableContent):
		ctx.Data["TLSError"+section] = err.Error()
	default:
		ctx.ServerError("slithub tls", err)
		return
	}
	renderTLS(ctx)
}

// uploadedPEM reads one uploaded file within the bound; a missing field is empty.
func uploadedPEM(ctx *context.Context, field string) ([]byte, error) {
	file, _, err := ctx.Req.FormFile(field)
	if errors.Is(err, http.ErrMissingFile) || errors.Is(err, http.ErrNotMultipart) {
		return nil, nil
	} else if err != nil {
		return nil, util.NewInvalidArgumentErrorf("the upload could not be read")
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxPEMUpload+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxPEMUpload {
		return nil, util.NewInvalidArgumentErrorf("a file is larger than %d KiB", maxPEMUpload>>10)
	}
	return data, nil
}

// TLSCertificatePost installs the uploaded chain and key (POST /-/admin/tls/certificate).
func TLSCertificatePost(ctx *context.Context) {
	chain, err := uploadedPEM(ctx, "chain")
	var key []byte
	if err == nil {
		key, err = uploadedPEM(ctx, "key")
	}
	if err == nil {
		err = slithub_tlscert.Install(ctx, ctx.Doer, chain, key)
	}
	tlsResult(ctx, "Certificate", "slithub.tls.installed", err)
}

// TLSCSRPost creates a signing request (POST /-/admin/tls/csr).
func TLSCSRPost(ctx *context.Context) {
	tlsResult(ctx, "Certificate", "slithub.tls.csr_created", slithub_tlscert.CreateCSR(ctx, ctx.Doer))
}

// TLSTrustPost saves or removes the trusted CAs (POST /-/admin/tls/trust); it works in every listener mode.
func TLSTrustPost(ctx *context.Context) {
	scope := registry.Scope{Kind: registry.ScopeInstance}
	// an unread form must not look like an emptied field, which removes the stored CAs
	if err := ctx.Req.ParseForm(); err != nil || !ctx.Req.PostForm.Has("bundle") {
		tlsResult(ctx, "Trust", "", util.NewInvalidArgumentErrorf("the form could not be read"))
		return
	}
	var err error
	if bundle := ctx.Req.PostForm.Get("bundle"); strings.TrimSpace(bundle) == "" {
		err = slithub_setting.Unset(ctx, ctx.Doer, scope, registry.KeyEgressCABundle)
	} else {
		_, err = slithub_setting.Set(ctx, ctx.Doer, scope, registry.KeyEgressCABundle, bundle)
	}
	tlsResult(ctx, "Trust", "slithub.tls.trust_saved", err)
}
