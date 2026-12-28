// Copyright 2021 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auth

import (
	"context"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	user_model "gitea.dev/models/user"
	"gitea.dev/services/audit"

	slithub_directory "gitea.dev/services/slithub/directory" // slithub: BR-IAM-02-011
)

// CreateSource creates a AuthSource record in DB.
func CreateSource(ctx context.Context, source *auth.Source) error {
	if err := slithub_directory.CheckSourceName(source); err != nil { // slithub: BR-IAM-03-002
		return err // slithub: BR-IAM-03-002
	} // slithub: BR-IAM-03-002
	after := slithub_directory.SnapshotOf(source) // slithub: BR-ADMIN-01-016
	if err := auth.CreateSource(ctx, source); err != nil {
		return err
	}
	slithub_directory.RecordSourceChange(ctx, nil, after) // slithub: BR-ADMIN-01-016

	audit.Record(ctx, audit_model.SystemAuthenticationSourceAdd, nil,
		"auth_source", source.Name, "auth_source_type", source.Type.String(), "is_active", source.IsActive)

	return nil
}

// UpdateSource updates a AuthSource record in DB.
func UpdateSource(ctx context.Context, source *auth.Source) error {
	if err := slithub_directory.CheckSourceName(source); err != nil { // slithub: BR-IAM-03-002
		return err // slithub: BR-IAM-03-002
	} // slithub: BR-IAM-03-002
	prev := slithub_directory.BindSnapshot(ctx, source.ID)                                                  // slithub: BR-IAM-02-011
	before, after := slithub_directory.SourceSnapshot(ctx, source.ID), slithub_directory.SnapshotOf(source) // slithub: BR-ADMIN-01-016
	if err := auth.UpdateSource(ctx, source); err != nil {
		return err
	}
	slithub_directory.RecordBindRotation(ctx, prev)          // slithub: BR-IAM-02-011
	slithub_directory.RecordSourceChange(ctx, before, after) // slithub: BR-ADMIN-01-016

	audit.Record(ctx, audit_model.SystemAuthenticationSourceUpdate, nil,
		"auth_source", source.Name, "auth_source_type", source.Type.String(), "is_active", source.IsActive)

	return nil
}

// DeleteSource deletes a AuthSource record in DB.
func DeleteSource(ctx context.Context, source *auth.Source) error {
	count, err := db.GetEngine(ctx).Count(&user_model.User{LoginSource: source.ID})
	if err != nil {
		return err
	} else if count > 0 {
		return auth.ErrSourceInUse{
			ID: source.ID,
		}
	}

	count, err = db.GetEngine(ctx).Count(&user_model.ExternalLoginUser{LoginSourceID: source.ID})
	if err != nil {
		return err
	} else if count > 0 {
		return auth.ErrSourceInUse{
			ID: source.ID,
		}
	}

	if registerableSource, ok := source.Cfg.(auth.RegisterableSource); ok {
		if err := registerableSource.UnregisterSource(); err != nil {
			return err
		}
	}

	if _, err = db.GetEngine(ctx).ID(source.ID).Delete(new(auth.Source)); err != nil {
		return err
	}
	if err := slithub_directory.DeleteOptions(ctx, source.ID); err != nil { // slithub: BR-IAM-02-033
		return err // slithub: BR-IAM-02-033
	} // slithub: BR-IAM-02-033
	slithub_directory.RecordSourceChange(ctx, slithub_directory.SnapshotOf(source), nil) // slithub: BR-ADMIN-01-016

	audit.Record(ctx, audit_model.SystemAuthenticationSourceRemove, nil, "auth_source", source.Name)

	return nil
}
