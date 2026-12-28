// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package grouptransfer

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	slithub_group_model "gitea.dev/models/slithub/group"
	grouptransfer_model "gitea.dev/models/slithub/grouptransfer"
	slithub_share "gitea.dev/models/slithub/share"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_group "gitea.dev/services/slithub/group"
	slithub_setting "gitea.dev/services/slithub/setting"
	user_service "gitea.dev/services/user"
)

const secondsPerMinute = 60 // unit constant (R9, A-50)

// Steps of a job (contract S44 4.4); the job row records the last one done.
const (
	stepRenamed  = 1 // top-level group renamed to its internal name
	stepTree     = 2 // tree row, redirects, secrets, consents, audit
	stepTopLevel = 3 // former subgroup renamed to its top-level name
)

// RenameToSubgroupName renames the organisation u to its internal name sg-<id> through every step of RenameUser;
// the context marker lets exactly that name pass the username check (contract S44 section 2, A-172 (1)).
func RenameToSubgroupName(ctx context.Context, u, doer *user_model.User) error {
	return user_service.RenameUser(grouptree.WithInternalRename(ctx, u.ID), u, grouptree.InternalName(u.ID), doer)
}

// RunDue fails jobs left running too long, then runs the queued jobs one by one, oldest first.
func RunDue(ctx context.Context) error {
	stale := registry.Int(registry.KeyGroupsTransferStaleMinutes, slithub_setting.ScopeInstance())
	if _, err := grouptransfer_model.FailStale(ctx, timeutil.TimeStampNow()-timeutil.TimeStamp(stale*secondsPerMinute)); err != nil {
		return err
	}
	ids, err := grouptransfer_model.QueuedIDs(ctx)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if ok, err := grouptransfer_model.Claim(ctx, id); err != nil {
			return err
		} else if !ok {
			continue
		}
		if err := runClaimed(ctx, id); err != nil {
			log.Error("slithub group transfer %d: %v", id, err)
		}
	}
	return nil
}

// runClaimed runs one claimed job and records its end.
func runClaimed(ctx context.Context, id int64) error {
	job, err := grouptransfer_model.Get(ctx, id)
	if err != nil || job == nil {
		return err
	}
	if err := run(ctx, job); err != nil {
		rule, msg := ruleOf(id, err)
		return grouptransfer_model.Finish(ctx, id, grouptransfer_model.StatusFailed, rule, msg)
	}
	return grouptransfer_model.Finish(ctx, id, grouptransfer_model.StatusDone, "", "")
}

// ruleOf names the rule of a failed check or step.
func ruleOf(id int64, err error) (string, string) {
	var re *slithub_group.RuleError
	switch {
	case errors.As(err, &re):
		return re.Rule, re.Msg
	case errors.Is(err, util.ErrNotExist):
		return "not_found", "transfer: rule not_found: the group, the new parent or the requester no longer exists"
	case errors.Is(err, util.ErrPermissionDenied):
		return "move", "transfer: rule move: the requester may no longer transfer this group"
	}
	log.Error("slithub group transfer %d: step failed", id)
	return "step", fmt.Sprintf("transfer: rule step: the step failed, see the server log of job %d", id)
}

func run(ctx context.Context, job *grouptransfer_model.Job) error {
	doer, err := user_model.GetUserByID(ctx, job.DoerID)
	if job.DoerID <= 0 || user_model.IsErrUserNotExist(err) {
		return ruleErr(util.ErrNotExist, "doer", "transfer: rule doer: the requester no longer exists; an administrator may retry the transfer")
	} else if err != nil {
		return err
	}
	group, err := organization.GetOrgByID(ctx, job.OrgID)
	if slithub_group.IsGone(err) {
		return util.ErrNotExist
	} else if err != nil {
		return err
	}
	var target *organization.Organization
	if job.NewParentID != 0 {
		if target, err = organization.GetOrgByID(ctx, job.NewParentID); slithub_group.IsGone(err) {
			return util.ErrNotExist
		} else if err != nil {
			return err
		}
	}
	if job.Step == stepTree && target != nil {
		return checkCommittedTree(ctx, group, target, job)
	}
	oldParent := job.OldParentID
	if job.Step == 0 {
		plan, err := slithub_group.CheckTransfer(ctx, doer, group, target, job.NewName)
		if err != nil {
			return err
		}
		oldParent = plan.OldParentID
	} else if err := slithub_group.CheckResume(ctx, job); err != nil {
		return err
	}
	switch {
	case target == nil:
		return toTopLevel(ctx, doer, group, job)
	case oldParent == 0:
		return toSubgroup(ctx, doer, group, target, job)
	}
	return toParent(ctx, doer, group, target, job)
}

// treeChange is step 2 of every direction: write fn, the redirects, secrets, consents, audit and the step, in one
// transaction, then reload the tree.
func treeChange(ctx context.Context, doer *user_model.User, group *organization.Organization, job *grouptransfer_model.Job,
	oldPath, newPath string, newParentID int64, fn func(ctx context.Context) error,
) error {
	var newAncestors []int64
	if newParentID != 0 {
		newAncestors = append([]int64{newParentID}, grouptree.Ancestors(newParentID)...)
	}
	err := db.WithTx(ctx, func(ctx context.Context) error {
		if err := fn(ctx); err != nil {
			return err
		}
		subtree, err := slithub_group_model.SubtreeIDs(ctx, group.ID)
		if err != nil {
			return err
		}
		if newParentID != 0 {
			if _, err := organization.GetOrgByID(ctx, newParentID); err != nil {
				return err
			}
			if err := slithub_group_model.DeleteRedirect(ctx, strings.ToLower(newPath)); err != nil {
				return err
			}
		}
		if grouptree.IsSubgroup(group.ID) && !strings.EqualFold(oldPath, newPath) { // a subgroup's old path redirects
			if err := slithub_group_model.AddRedirect(ctx, strings.ToLower(oldPath), group.ID); err != nil {
				return err
			}
		}
		secrets, err := slithub_group_model.DeleteOwnerSecrets(ctx, subtree)
		if err != nil {
			return err
		}
		consents, err := slithub_group_model.DeleteLostConsents(ctx, subtree, newAncestors)
		if err != nil {
			return err
		}
		removed, err := removePreventedShares(ctx, subtree, newAncestors)
		if err != nil {
			return err
		}
		if err := slithub_audit.RecordTx(ctx, doer, ActionGroupTransfer, audit.ScopeFromUser(group.AsUser()),
			map[string]any{"full_path": oldPath, "parent_id": job.OldParentID},
			map[string]any{"full_path": newPath, "parent_id": newParentID, "secrets_deleted": secrets, "consents_deleted": consents, "removed_share_ids": removed}); err != nil {
			return err
		}
		return grouptransfer_model.SetStep(ctx, job.ID, stepTree)
	})
	if err != nil {
		return err
	}
	return slithub_group_model.Load(ctx)
}

// removePreventedShares deletes the shares of the moved projects and groups when a new ancestor prevents sharing, and
// returns their IDs (BR-ORG-02-027 #2).
func removePreventedShares(ctx context.Context, subtree, newAncestors []int64) ([]int64, error) {
	removed := make([]int64, 0)
	if len(newAncestors) == 0 {
		return removed, nil
	}
	by, err := slithub_share.PreventingOrg(ctx, newAncestors)
	if err != nil || by == 0 {
		return removed, err
	}
	shares, err := slithub_share.SharesOfOrgs(ctx, subtree)
	if err != nil {
		return nil, err
	}
	for _, s := range shares {
		if err := slithub_share.DeleteShareByID(ctx, s.ID); err != nil {
			return nil, err
		}
		removed = append(removed, s.ID)
	}
	return removed, nil
}

// checkCommittedTree ends a job whose step 2 committed under target: it reloads the tree and confirms the recorded
// row, never moving, redirecting, cleaning or auditing again (BR-ORG-01-034).
func checkCommittedTree(ctx context.Context, group, target *organization.Organization, job *grouptransfer_model.Job) error {
	if err := slithub_group_model.Load(ctx); err != nil {
		return err
	}
	if err := slithub_group.CheckWritable(group.ID); err != nil {
		return err
	}
	if err := slithub_group.CheckWritable(target.ID); err != nil {
		return err
	}
	for _, n := range grouptree.Children(target.ID) {
		if n.OrgID == group.ID && n.ParentID == target.ID && n.Segment == job.NewName {
			return nil
		}
	}
	return ruleErr(util.ErrAlreadyExist, "transfer_changed", "transfer: rule transfer_changed: the group is no longer where this transfer placed it; nothing was moved again")
}

// toSubgroup makes a top-level group a subgroup of target: rename to sg-<id> (step 1), then the tree row (step 2).
func toSubgroup(ctx context.Context, doer *user_model.User, group, target *organization.Organization, job *grouptransfer_model.Job) error {
	if job.Step < stepRenamed {
		if group.Name != grouptree.InternalName(group.ID) {
			if err := RenameToSubgroupName(ctx, group.AsUser(), doer); err != nil {
				return err
			}
		}
		if err := grouptransfer_model.SetStep(ctx, job.ID, stepRenamed); err != nil {
			return err
		}
	}
	newPath := slithub_group.FullPath(target) + "/" + job.NewName
	return treeChange(ctx, doer, group, job, job.OldPath, newPath, target.ID, func(ctx context.Context) error {
		return slithub_group_model.Attach(ctx, group.ID, target.ID, job.NewName, grouptree.Depth(target.ID)+1)
	})
}

// toParent gives a subgroup a new parent (step 2 only).
func toParent(ctx context.Context, doer *user_model.User, group, target *organization.Organization, job *grouptransfer_model.Job) error {
	oldPath := slithub_group.FullPath(group)
	newPath := slithub_group.FullPath(target) + "/" + job.NewName
	return treeChange(ctx, doer, group, job, oldPath, newPath, target.ID, func(ctx context.Context) error {
		return slithub_group_model.Move(ctx, group.ID, target.ID, job.NewName, grouptree.Depth(target.ID)+1)
	})
}

// toTopLevel makes a subgroup a top-level group: the tree row goes (step 2), then the rename (step 3).
func toTopLevel(ctx context.Context, doer *user_model.User, group *organization.Organization, job *grouptransfer_model.Job) error {
	if job.Step < stepTree && grouptree.IsSubgroup(group.ID) {
		if err := treeChange(ctx, doer, group, job, slithub_group.FullPath(group), job.NewName, 0, func(ctx context.Context) error {
			return slithub_group_model.Detach(ctx, group.ID)
		}); err != nil {
			return err
		}
	}
	if group.Name != job.NewName {
		if err := user_service.RenameUser(ctx, group.AsUser(), job.NewName, doer); err != nil {
			return err
		}
	}
	return grouptransfer_model.SetStep(ctx, job.ID, stepTopLevel)
}
