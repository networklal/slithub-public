// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package groupdeletion

import (
	"context"
	"strconv"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	slithub_group_model "gitea.dev/models/slithub/group"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
)

// rule names of Recreate's refusals
const (
	RuleEvent = "event"
	RuleRoot  = "root"
	RuleTaken = "taken"
)

// Recreate brings back an organisation from a group_purge event as an empty shell owned by the administrator
// (BR-ORG-01-030 #2).
func Recreate(ctx context.Context, doer *user_model.User, eventID int64) (*organization.Organization, error) {
	if doer == nil || !doer.IsAdmin {
		return nil, util.ErrPermissionDenied
	}
	ev := &audit_model.Event{}
	has, err := db.GetEngine(ctx).ID(eventID).Get(ev)
	if err != nil {
		return nil, err
	}
	if !has || ev.Action != ActionGroupPurge {
		return nil, refuse(util.ErrNotExist, RuleEvent, "event: rule event: no group_purge event with ID "+strconv.FormatInt(eventID, 10))
	}
	var md struct {
		Before *snapshot `json:"before"`
	}
	if err := json.Unmarshal([]byte(ev.Metadata), &md); err != nil || md.Before == nil || md.Before.Name == "" {
		return nil, refuse(util.ErrUnprocessableContent, RuleEvent, "event: rule event: the event holds no readable organization snapshot")
	}
	s := md.Before
	if s.ParentID != 0 {
		return nil, refuse(util.ErrUnprocessableContent, RuleRoot, "event: rule root: only an organization (top-level group) can be recreated")
	}
	if exist, err := user_model.IsUserExist(ctx, 0, s.Name); err != nil {
		return nil, err
	} else if exist {
		return nil, refuse(util.ErrAlreadyExist, RuleTaken, "name: rule taken: "+s.Name+" is in use")
	}
	vis, ok := structs.VisibilityModes[structs.VisibilityString(s.Visibility)]
	if !ok {
		vis = structs.VisibleTypePrivate
	}
	org := &organization.Organization{
		Name: s.Name, FullName: s.FullName, Description: s.Description, Website: s.Website, Location: s.Location,
		Visibility: vis, IsActive: true, Type: user_model.UserTypeOrganization,
	}
	if err := db.WithTx(ctx, func(ctx context.Context) error {
		if err := organization.CreateOrganization(ctx, org, doer); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionGroupRecreate, audit.ScopeFromUser(org.AsUser()), nil,
			map[string]any{"org_id": org.ID, "name": org.Name, "from_event_id": eventID})
	}); err != nil {
		return nil, err
	}
	slithub_group_model.Reload(ctx)
	return org, nil
}
