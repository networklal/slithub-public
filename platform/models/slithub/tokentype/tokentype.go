// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package tokentype names the catalogue type of a stored access token (contract S39, BR-IAM-05-001): the type a
// rotation keeps and the prefix an audit entry shows.
package tokentype

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_apps_model "gitea.dev/models/slithub/apps"
	slithub_scim_model "gitea.dev/models/slithub/scim"
	"gitea.dev/models/slithub/tokenscope"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/credtype"
)

// credentialPrefix is the request credential of an access token (tokenscope.CredentialTokenID parses the same form).
const credentialPrefix = "access-token:"

// Of returns the catalogue key of t: installation for an app installation token, scim for the SCIM token, else the
// token-policy type of its owner with fine_grained mapped to personal.
func Of(ctx context.Context, t *auth_model.AccessToken) (string, error) {
	e := db.GetEngine(ctx)
	if has, err := e.Where("token_id = ?", t.ID).Exist(new(slithub_apps_model.Token)); err != nil {
		return "", err
	} else if has {
		return credtype.KeyInstallation, nil
	}
	if has, err := e.Where("token_id = ?", t.ID).Exist(new(slithub_scim_model.Mapping)); err != nil {
		return "", err
	} else if has {
		return credtype.KeySCIM, nil
	}
	owner, err := user_model.GetUserByID(ctx, t.UID)
	if err != nil {
		return "", err
	}
	typ, err := tokenscope.TokenType(ctx, owner, t.ID)
	if err != nil {
		return "", err
	}
	if typ == tokenscope.TypeFineGrained {
		return credtype.KeyPersonal, nil
	}
	return typ, nil
}

// LabelCredential appends the type prefix to an access token credential: "access-token:12" becomes
// "access-token:12 (slpat_)". Any other credential, an unknown ID or a lookup error leaves it unchanged.
func LabelCredential(ctx context.Context, credential string) string {
	if !strings.HasPrefix(credential, credentialPrefix) {
		return credential
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(credential, credentialPrefix), 10, 64)
	if err != nil || id <= 0 {
		return credential
	}
	t := &auth_model.AccessToken{}
	has, err := db.GetEngine(ctx).ID(id).Get(t)
	if err != nil || !has {
		return credential
	}
	typ, err := Of(ctx, t)
	if err != nil {
		log.Warn("slithub tokentype %d: %v", id, err)
		return credential
	}
	p := credtype.Prefix(typ)
	if p == "" {
		return credential
	}
	return fmt.Sprintf("%s (%s_)", credential, p)
}
