// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registrygate // slithub: BR-ORG-04-018

import (
	"errors"
	"net/http"
	"strings"

	slithub_tokenscope_model "gitea.dev/models/slithub/tokenscope"
	user_model "gitea.dev/models/user"
	"gitea.dev/services/context"
	slithub_oauthapproval "gitea.dev/services/slithub/oauthapproval"
	slithub_ssoenforce "gitea.dev/services/slithub/ssoenforce"
)

// Source is the one image a blob mount may read: the blob lookup takes exactly this owner and image.
type Source struct {
	OwnerID int64
	Image   string
}

// SourceRefusal says that the access rules of a source the caller may know refuse the request. The answer names
// nothing of the source.
type SourceRefusal struct{}

// The lookups of MountSource; tests replace them to make one fail.
var (
	ownerByName      = user_model.GetUserByName
	ownerOutside     = slithub_tokenscope_model.OwnerOutside
	readDisclosed    = context.PackageReadDisclosed
	sourceRefuse     = slithub_ssoenforce.Refuse
	SourceOAuthCheck = slithub_oauthapproval.PackageRefusal
)

// MountSource decides which image a blob mount with the form value from may read (contract S47 4.11): the caller
// must be able to read it as in a direct package read, under the source owner's rules. All results nil means no
// source: the upload then goes on as without a mount. Concealment is settled before the first step that can refuse.
func MountSource(ctx *context.Context, from string) (*Source, *SourceRefusal, error) {
	from = strings.TrimSpace(from)
	if from == "" { // only a blob the destination image already holds; a deploy token needs from (S43b P24)
		if _, isKey := user_model.GetDeployKeyUserDeployKeyID(ctx.Doer); isKey {
			return nil, nil, nil
		}
		return &Source{OwnerID: ctx.Package.Owner.ID, Image: ctx.PathParam("image")}, nil, nil
	}
	ownerName, image, _ := strings.Cut(from, "/")
	if ownerName == "" || image == "" { // an empty field would widen the blob search
		return nil, nil, nil
	}
	owner, err := ownerByName(ctx, ownerName)
	if user_model.IsErrUserNotExist(err) {
		return nil, nil, nil
	} else if err != nil {
		return nil, nil, err
	}
	if ownerOutside(ctx, ctx.Data, owner.ID, true) {
		return nil, nil, nil
	}
	disclosed, err := readDisclosed(ctx.Base, owner, ctx.Doer)
	if err != nil || !disclosed {
		return nil, nil, err
	}
	if sourceRefuse(ctx, slithub_ssoenforce.Request{Data: ctx.Data, Doer: ctx.Doer, OwnerID: owner.ID}) != nil {
		return nil, &SourceRefusal{}, nil
	}
	switch code, msg := SourceOAuthCheck(ctx, ctx.Data, ctx.Doer, owner, true); code {
	case 0:
		return &Source{OwnerID: owner.ID, Image: image}, nil, nil
	case http.StatusForbidden:
		return nil, &SourceRefusal{}, nil
	case http.StatusNotFound:
		return nil, nil, nil
	default:
		return nil, nil, errors.New(msg)
	}
}
