// Copyright 2022 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package convert

import (
	"context"

	repo_model "gitea.dev/models/repo"
	slithub_mirror_model "gitea.dev/models/slithub/mirror" // slithub: BR-REPO-03-029
	api "gitea.dev/modules/structs"
)

// ToPushMirror convert from repo_model.PushMirror and remoteAddress to api.TopicResponse
func ToPushMirror(ctx context.Context, pm *repo_model.PushMirror) (*api.PushMirror, error) {
	repo := pm.GetRepository(ctx)
	res := &api.PushMirror{ // slithub: BR-REPO-03-029
		RepoName:       repo.Name,
		RemoteName:     pm.RemoteName,
		RemoteAddress:  pm.RemoteAddress,
		CreatedUnix:    pm.CreatedUnix.AsTime(),
		LastUpdateUnix: pm.LastUpdateUnix.AsTimePtr(),
		LastError:      pm.LastError,
		Interval:       pm.Interval.String(),
		SyncOnCommit:   pm.SyncOnCommit,
	} // slithub: BR-REPO-03-029
	row, err := slithub_mirror_model.Get(ctx, pm.ID) // slithub: BR-REPO-03-029
	if err != nil {                                  // slithub: BR-REPO-03-029
		return nil, err // slithub: BR-REPO-03-029
	} // slithub: BR-REPO-03-029
	if row != nil { // slithub: BR-REPO-03-029
		res.SSHPublicKey, res.HostKeyFingerprint = row.PublicKey, row.Fingerprint  // slithub: BR-REPO-03-029
		res.HostKeySource, res.HostKeyAccepted = row.Source, row.AcceptedUnix != 0 // slithub: BR-REPO-03-029
	} // slithub: BR-REPO-03-029
	return res, nil // slithub: BR-REPO-03-029
}
