// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package groupdeletion

import (
	"context"
	"errors"
	"fmt"
	"io/fs"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	slithub_apps_model "gitea.dev/models/slithub/apps"
	slithub_group_model "gitea.dev/models/slithub/group"
	"gitea.dev/models/slithub/grouprole"
	slithub_oauthapproval_model "gitea.dev/models/slithub/oauthapproval"
	slithub_scim_model "gitea.dev/models/slithub/scim"
	"gitea.dev/models/slithub/tokenscope"
	system_model "gitea.dev/models/system"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/storage"
	"gitea.dev/modules/timeutil"
	"gitea.dev/services/audit"
	org_service "gitea.dev/services/org"
	packages_service "gitea.dev/services/packages"
	repo_service "gitea.dev/services/repository"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_credential "gitea.dev/services/slithub/credential"
	slithub_group "gitea.dev/services/slithub/group"
)

// RunDue purges every group whose retention period has passed, or restores it when its deleter lost access
// (BR-ORG-01-028 #3 and rule 2); one failure does not stop the others.
func RunDue(ctx context.Context, doer *user_model.User) error {
	if doer == nil {
		doer = user_model.NewGhostUser()
	}
	due, err := slithub_group_model.DueDeletions(ctx, timeutil.TimeStampNow())
	if err != nil {
		return err
	}
	var errs []error
	for _, d := range due {
		if err := runOne(ctx, doer, d.OrgID); err != nil {
			errs = append(errs, fmt.Errorf("group %d: %w", d.OrgID, err))
		}
	}
	return errors.Join(errs...)
}

func runOne(ctx context.Context, doer *user_model.User, orgID int64) error {
	d, has, err := slithub_group_model.GetDeletion(ctx, orgID)
	if err != nil || !has { // an ancestor purge dropped it meanwhile
		return err
	}
	org, err := organization.GetOrgByID(ctx, orgID)
	if user_model.IsErrUserNotExist(err) {
		return slithub_group_model.DropDeletions(ctx, []int64{orgID})
	} else if err != nil {
		return err
	}
	if _, has, err := pendingAncestor(ctx, orgID); err != nil || has { // it goes with the ancestor
		return err
	}
	lost := d.DeletedBy == 0
	if !lost {
		deleter, err := user_model.GetUserByID(ctx, d.DeletedBy)
		if user_model.IsErrUserNotExist(err) {
			lost = true
		} else if err != nil {
			return err
		} else if ok, err := grouprole.IsOwner(ctx, deleter, orgID); err != nil {
			return err
		} else {
			lost = !ok
		}
	}
	if lost {
		return restore(ctx, doer, org, "deleter_lost_access")
	}
	return purge(ctx, doer, org, "retention")
}

// snapshot is the before of group_purge: what Recreate needs (BR-ORG-01-030 #2).
type snapshot struct {
	OrgID        int64  `json:"org_id"`
	Name         string `json:"name"`
	FullName     string `json:"full_name"`
	Description  string `json:"description"`
	Website      string `json:"website"`
	Location     string `json:"location"`
	Visibility   string `json:"visibility"`
	FullPath     string `json:"full_path"`
	ParentID     int64  `json:"parent_id"`
	Subgroups    int64  `json:"subgroups"`
	Repositories int64  `json:"repositories"`
	Teams        int64  `json:"teams"`
	DeletedBy    int64  `json:"deleted_by"`
	DeletedAt    string `json:"deleted_at"`
}

func takeSnapshot(ctx context.Context, org *organization.Organization, ids []int64) (*snapshot, error) {
	s := &snapshot{
		OrgID: org.ID, Name: org.Name, FullName: org.FullName, Description: org.Description, Website: org.Website,
		Location: org.Location, Visibility: org.Visibility.String(), FullPath: slithub_group.FullPath(org),
		Subgroups: int64(len(ids) - 1),
	}
	if anc := grouptree.Ancestors(org.ID); len(anc) > 0 {
		s.ParentID = anc[0]
	}
	if d, has, err := slithub_group_model.GetDeletion(ctx, org.ID); err != nil {
		return nil, err
	} else if has {
		s.DeletedBy, s.DeletedAt = d.DeletedBy, rfc3339(d.DeletedUnix)
	}
	var err error
	if s.Repositories, err = db.GetEngine(ctx).Table("repository").In("owner_id", ids).Count(); err != nil {
		return nil, err
	}
	if s.Teams, err = db.GetEngine(ctx).Table("team").In("org_id", ids).Count(); err != nil {
		return nil, err
	}
	return s, nil
}

// shortcut: test seam, nil in production; the regression tests of A-183 (4a) fail the purge with it.
var afterNestedOrgDelete func(orgID int64) error

// purge removes the group, its subgroups, repositories and packages, deepest first (BR-ORG-01-028 #3, -029 #2).
func purge(ctx context.Context, doer *user_model.User, org *organization.Organization, trigger string) error {
	ids, err := slithub_group_model.SubtreeIDs(ctx, org.ID)
	if err != nil {
		return err
	}
	snap, err := takeSnapshot(ctx, org, ids)
	if err != nil {
		return err
	}
	orgs := make([]*organization.Organization, 0, len(ids))
	for i := len(ids) - 1; i >= 0; i-- { // deepest first
		o, err := organization.GetOrgByID(ctx, ids[i])
		if err != nil {
			return err
		}
		orgs = append(orgs, o)
	}
	for _, o := range orgs { // X15-18: a purge that cannot finish does not start; DeleteOrganization refuses the same later
		if err := slithub_apps_model.RefuseOwnerWithApps(ctx, o.ID, slithub_group.FullPath(o)); err != nil {
			return err
		}
	}
	for _, id := range ids { // X11-33: the bots of the groups and their repositories lose their tokens first
		bots, err := tokenscope.ListByOrg(ctx, id)
		if err != nil {
			return err
		}
		if err := slithub_credential.DropTargetTokens(ctx, doer, bots, trigger); err != nil {
			return err
		}
	}
	// each owns its transactions, as upstream's purge does
	for _, o := range orgs {
		if err := repo_service.DeleteOwnerRepositoriesDirectly(ctx, o.AsUser()); err != nil {
			return err
		}
		if _, err := packages_service.RemoveAllPackages(ctx, o.ID); err != nil {
			return err
		}
	}
	// shortcut: upstream removes the organisation's local directory inside DeleteOrganization before the outer
	// commit; a later rollback leaves an empty directory gone, nothing else.
	if err := db.WithTx(ctx, func(ctx context.Context) error {
		for _, o := range orgs {
			if _, err := slithub_scim_model.DeleteGroupRowsOfOrg(ctx, o.ID); err != nil {
				return err
			}
			if err := slithub_oauthapproval_model.DeleteByOrg(ctx, o.ID); err != nil { // BR-IAM-05-015 D7
				return err
			}
			// Avatar storage is cleaned only after the outer transaction commits.
			orgToDelete := *o
			orgToDelete.Avatar = ""
			if err := org_service.DeleteOrganization(ctx, &orgToDelete, false); err != nil {
				return err
			}
			if afterNestedOrgDelete != nil {
				if err := afterNestedOrgDelete(o.ID); err != nil {
					return err
				}
			}
		}
		if err := slithub_group_model.DropDeletions(ctx, ids); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionGroupPurge, audit.ScopeFromUser(org.AsUser()), snap,
			map[string]any{"state": "deleted", "trigger": trigger})
	}); err != nil {
		return err
	}
	slithub_group_model.Reload(ctx)
	var cleanupErrors []error
	for _, o := range orgs {
		if o.Avatar == "" {
			continue
		}
		if err := storage.Avatars.Delete(o.CustomAvatarRelativePath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
			cleanupErrors = append(cleanupErrors, fmt.Errorf("avatar cleanup failed for organisation %d", o.ID))
			if err := system_model.CreateNotice(context.WithoutCancel(ctx), system_model.NoticeTask,
				"Manual avatar cleanup required for purged organisation %d", o.ID); err != nil {
				cleanupErrors = append(cleanupErrors, fmt.Errorf("avatar cleanup notice failed for organisation %d", o.ID))
			}
		}
	}
	return errors.Join(cleanupErrors...)
}
