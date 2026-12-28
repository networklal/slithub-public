// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package scim

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	slithub_scim_model "gitea.dev/models/slithub/scim"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
	"gitea.dev/services/audit"
	org_service "gitea.dev/services/org"
	slithub_audit "gitea.dev/services/slithub/audit"

	"xorm.io/builder"
)

// A SCIM Group links an existing team named <org>/<team> (D14); the slice never creates teams.

func toGroup(ctx context.Context, team *organization.Team, m *slithub_scim_model.Mapping) (*structs.SlithubSCIMGroup, error) {
	if err := team.LoadMembers(ctx); err != nil {
		return nil, err
	}
	id := strconv.FormatInt(team.ID, 10)
	g := &structs.SlithubSCIMGroup{
		Schemas: []string{SchemaGroup}, ID: id, ExternalID: m.ExternalID, DisplayName: m.UserName,
		Members: make([]structs.SlithubSCIMMember, 0, len(team.Members)),
		Meta:    &structs.SlithubSCIMMeta{ResourceType: "Group", Location: Endpoint() + "/Groups/" + id},
	}
	for _, u := range team.Members {
		g.Members = append(g.Members, structs.SlithubSCIMMember{Value: strconv.FormatInt(u.ID, 10), Display: u.Name})
	}
	return g, nil
}

// teamOf resolves displayName <org>/<team>.
func teamOf(ctx context.Context, displayName string) (*organization.Team, error) {
	orgName, teamName, ok := strings.Cut(displayName, "/")
	notFound := newErr(http.StatusBadRequest, scimTypeValue, "displayName: rule team_exists: no team %q (displayName is <org>/<team> of an existing team)", displayName)
	if !ok || orgName == "" || teamName == "" {
		return nil, notFound
	}
	org, err := organization.GetOrgByName(ctx, orgName)
	if err != nil {
		if organization.IsErrOrgNotExist(err) || user_model.IsErrUserNotExist(err) {
			return nil, notFound
		}
		return nil, err
	}
	team, err := organization.GetTeam(ctx, org.ID, teamName)
	if err != nil {
		if organization.IsErrTeamNotExist(err) {
			return nil, notFound
		}
		return nil, err
	}
	return team, nil
}

// loadGroup returns a linked team; a link whose team is gone is deleted, recorded as scim_group_unlink with reason
// team_gone, and not found (D14, D18, contract X11a section 4.2).
func loadGroup(ctx context.Context, doer *user_model.User, id int64) (*organization.Team, *slithub_scim_model.Mapping, error) {
	m, err := slithub_scim_model.Get(ctx, slithub_scim_model.KindGroup, id)
	if err != nil {
		return nil, nil, err
	}
	if m == nil {
		return nil, nil, errNotFound()
	}
	team, err := organization.GetTeamByID(ctx, id)
	if organization.IsErrTeamNotExist(err) {
		if err := db.WithTx(ctx, func(ctx context.Context) error {
			if err := slithub_scim_model.Delete(ctx, m.ID); err != nil {
				return err
			}
			return slithub_audit.RecordTxWith(ctx, doer, ActionGroupUnlink, audit.ScopeSystem(),
				map[string]any{"team_id": id, "external_id": m.ExternalID}, nil,
				map[string]any{"team": strconv.FormatInt(id, 10), "reason": "team_gone"})
		}); err != nil {
			return nil, nil, err
		}
		return nil, nil, errNotFound()
	}
	return team, m, err
}

// memberUsers resolves member values to mapped SCIM users (D14).
func memberUsers(ctx context.Context, members []structs.SlithubSCIMMember) ([]*user_model.User, error) {
	out := make([]*user_model.User, 0, len(members))
	for _, mem := range members {
		id, err := strconv.ParseInt(mem.Value, 10, 64)
		if err != nil || id <= 0 || !slithub_scim_model.IsSCIMUser(ctx, id) {
			return nil, newErr(http.StatusBadRequest, scimTypeValue, "members: rule mapped_user: %q is not a SCIM user id", mem.Value)
		}
		u, err := user_model.GetUserByID(ctx, id)
		if err != nil {
			if user_model.IsErrUserNotExist(err) {
				return nil, newErr(http.StatusBadRequest, scimTypeValue, "members: rule mapped_user: %q is not a SCIM user id", mem.Value)
			}
			return nil, err
		}
		out = append(out, u)
	}
	return out, nil
}

func teamFields(team *organization.Team) map[string]any {
	return map[string]any{"team": team.Name}
}

// addMember and removeMember change one membership with its audit event in the caller's transaction.
func addMember(ctx context.Context, doer *user_model.User, team *organization.Team, u *user_model.User) error {
	is, err := organization.IsTeamMember(ctx, team.OrgID, team.ID, u.ID)
	if err != nil || is {
		return err
	}
	if err := org_service.AddTeamMember(ctx, team, u); err != nil {
		return err
	}
	return slithub_audit.RecordTxWith(ctx, doer, ActionGroupMemberAdd, audit.ScopeFromUserID(ctx, team.OrgID), nil,
		map[string]any{"team_id": team.ID, "user_id": u.ID}, teamFields(team))
}

func removeMember(ctx context.Context, doer *user_model.User, team *organization.Team, u *user_model.User) error {
	is, err := organization.IsTeamMember(ctx, team.OrgID, team.ID, u.ID)
	if err != nil || !is {
		return err
	}
	if err := org_service.RemoveTeamMember(ctx, team, u); err != nil {
		if organization.IsErrLastOrgOwner(err) {
			return newErr(http.StatusConflict, scimTypeUnique, "members: rule last_owner: the last owner cannot be removed")
		}
		return err
	}
	return slithub_audit.RecordTxWith(ctx, doer, ActionGroupMemberRemove, audit.ScopeFromUserID(ctx, team.OrgID),
		map[string]any{"team_id": team.ID, "user_id": u.ID}, nil, teamFields(team))
}

// mayLinkTeam refuses an Owners team or a team with administrator access unless scim.link_admin_teams (D-81).
func mayLinkTeam(team *organization.Team) error {
	if !registry.Bool(registry.KeySCIMLinkAdminTeams, instance) && (team.IsOwnerTeam() || team.AccessMode >= perm.AccessModeAdmin) {
		return newErr(http.StatusForbidden, scimTypeMissing, "displayName: rule admin_team: an Owners team or a team with administrator access is not linked (scim.link_admin_teams)")
	}
	return nil
}

// setMembers makes the SCIM-mapped members of the team exactly users; other members stay (X11-26).
func setMembers(ctx context.Context, doer *user_model.User, team *organization.Team, users []*user_model.User) error {
	if err := team.LoadMembers(ctx); err != nil {
		return err
	}
	want := map[int64]bool{}
	for _, u := range users {
		want[u.ID] = true
		if err := addMember(ctx, doer, team, u); err != nil {
			return err
		}
	}
	for _, u := range team.Members {
		if !want[u.ID] && slithub_scim_model.IsSCIMUser(ctx, u.ID) {
			if err := removeMember(ctx, doer, team, u); err != nil {
				return err
			}
		}
	}
	return nil
}

// ListGroups lists linked teams (018 #2); filter displayName eq "x".
func ListGroups(ctx context.Context, doer *user_model.User, filter string, startIndex, count int) (*structs.SlithubSCIMListResponse, error) {
	if err := mayProvision(doer); err != nil {
		return nil, err
	}
	var cond builder.Cond
	if filter != "" {
		attr, value, err := parseFilter(filter)
		if err != nil {
			return nil, err
		}
		switch attr {
		case "displayname":
			cond = builder.Eq{"user_name": value}
		case "externalid":
			cond = builder.Eq{"external_id": value}
		default:
			return nil, newErr(http.StatusBadRequest, scimTypeFilter, "filter: rule supported: attribute %q cannot be filtered", attr)
		}
	}
	start, n := page(startIndex, count)
	rows, total, err := slithub_scim_model.List(ctx, slithub_scim_model.KindGroup, cond, start, n)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(rows))
	for _, m := range rows {
		team, err := organization.GetTeamByID(ctx, m.LocalID)
		if err != nil {
			if organization.IsErrTeamNotExist(err) {
				continue
			}
			return nil, err
		}
		g, err := toGroup(ctx, team, m)
		if err != nil {
			return nil, err
		}
		res = append(res, g)
	}
	return listResponse(total, start, res), nil
}

// GetGroup returns the SCIM Group id.
func GetGroup(ctx context.Context, doer *user_model.User, id int64) (*structs.SlithubSCIMGroup, error) {
	if err := mayProvision(doer); err != nil {
		return nil, err
	}
	team, m, err := loadGroup(ctx, doer, id)
	if err != nil {
		return nil, err
	}
	return toGroup(ctx, team, m)
}

// CreateGroup links an existing team and adds the members (018 #2 groups claim, D14).
func CreateGroup(ctx context.Context, doer *user_model.User, in *structs.SlithubSCIMGroup) (*structs.SlithubSCIMGroup, error) {
	if err := mayProvision(doer); err != nil {
		return nil, err
	}
	team, err := teamOf(ctx, in.DisplayName)
	if err != nil {
		return nil, err
	}
	existing, err := slithub_scim_model.Get(ctx, slithub_scim_model.KindGroup, team.ID)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		return nil, newErr(http.StatusConflict, scimTypeUnique, "displayName: rule unique: the team is already linked")
	}
	users, err := memberUsers(ctx, in.Members)
	if err != nil {
		return nil, err
	}
	if err := mayLinkTeam(team); err != nil {
		return nil, err
	}
	m := &slithub_scim_model.Mapping{Kind: slithub_scim_model.KindGroup, LocalID: team.ID, ExternalID: in.ExternalID, UserName: in.DisplayName}
	err = db.WithTx(ctx, func(ctx context.Context) error {
		if err := slithub_scim_model.Insert(ctx, m); err != nil {
			return err
		}
		if err := slithub_audit.RecordTxWith(ctx, doer, ActionGroupLink, audit.ScopeFromUserID(ctx, team.OrgID), nil,
			map[string]any{"team_id": team.ID, "external_id": in.ExternalID}, teamFields(team)); err != nil {
			return err
		}
		for _, u := range users {
			if err := addMember(ctx, doer, team, u); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return toGroup(ctx, team, m)
}

// ReplaceGroup applies a SCIM PUT: the members become the request's (D14).
func ReplaceGroup(ctx context.Context, doer *user_model.User, id int64, in *structs.SlithubSCIMGroup) (*structs.SlithubSCIMGroup, error) {
	if err := mayProvision(doer); err != nil {
		return nil, err
	}
	team, m, err := loadGroup(ctx, doer, id)
	if err != nil {
		return nil, err
	}
	users, err := memberUsers(ctx, in.Members)
	if err != nil {
		return nil, err
	}
	if err := mayLinkTeam(team); err != nil {
		return nil, err
	}
	if err := db.WithTx(ctx, func(ctx context.Context) error {
		if in.ExternalID != m.ExternalID {
			old := m.ExternalID
			m.ExternalID = in.ExternalID
			if err := slithub_scim_model.Update(ctx, m, "external_id"); err != nil {
				return err
			}
			if err := slithub_audit.RecordTxWith(ctx, doer, ActionGroupUpdate, audit.ScopeFromUserID(ctx, team.OrgID),
				map[string]any{"team_id": team.ID, "external_id": old},
				map[string]any{"team_id": team.ID, "external_id": in.ExternalID}, teamFields(team)); err != nil {
				return err
			}
		}
		return setMembers(ctx, doer, team, users)
	}); err != nil {
		return nil, err
	}
	return toGroup(ctx, team, m)
}

var memberPathRe = regexp.MustCompile(`(?i)^members\[\s*value\s+eq\s+"([^"]*)"\s*\]$`)

func membersOf(raw json.RawMessage) ([]structs.SlithubSCIMMember, error) {
	var list []structs.SlithubSCIMMember
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	if json.Unmarshal(raw, &list) != nil {
		return nil, newErr(http.StatusBadRequest, scimTypeValue, "members: rule type: members is a list of {\"value\": \"<id>\"}")
	}
	return list, nil
}

// PatchGroup applies a SCIM PATCH: add, remove or replace members (D14).
func PatchGroup(ctx context.Context, doer *user_model.User, id int64, ops []structs.SlithubSCIMPatchOp) (*structs.SlithubSCIMGroup, error) {
	if err := mayProvision(doer); err != nil {
		return nil, err
	}
	team, m, err := loadGroup(ctx, doer, id)
	if err != nil {
		return nil, err
	}
	if err := mayLinkTeam(team); err != nil {
		return nil, err
	}
	err = db.WithTx(ctx, func(ctx context.Context) error {
		for _, op := range ops {
			kind := strings.ToLower(op.Op)
			if kind != "add" && kind != "remove" && kind != "replace" {
				return newErr(http.StatusBadRequest, scimTypeSyntax, "op: rule supported: op must be add, replace or remove")
			}
			path, raw := op.Path, op.Value
			if path == "" { // pathless: {"members": [...]} (other attributes are not mapped)
				var obj map[string]json.RawMessage
				if json.Unmarshal(op.Value, &obj) != nil {
					return newErr(http.StatusBadRequest, scimTypeSyntax, "value: rule object: a pathless operation needs an object value")
				}
				for k, v := range obj {
					if strings.EqualFold(k, "members") {
						path, raw = "members", v
					}
				}
				if path == "" {
					continue
				}
			}
			if sm := memberPathRe.FindStringSubmatch(path); sm != nil && kind == "remove" {
				users, err := memberUsers(ctx, []structs.SlithubSCIMMember{{Value: sm[1]}})
				if err != nil {
					return err
				}
				if err := removeMember(ctx, doer, team, users[0]); err != nil {
					return err
				}
				continue
			}
			if !strings.EqualFold(path, "members") {
				continue // shortcut: displayName is the team link and is not renamed through SCIM
			}
			list, err := membersOf(raw)
			if err != nil {
				return err
			}
			users, err := memberUsers(ctx, list)
			if err != nil {
				return err
			}
			switch {
			case kind == "replace":
				err = setMembers(ctx, doer, team, users)
			case kind == "remove" && list == nil:
				err = setMembers(ctx, doer, team, nil)
			default:
				for _, u := range users {
					if kind == "add" {
						err = addMember(ctx, doer, team, u)
					} else {
						err = removeMember(ctx, doer, team, u)
					}
					if err != nil {
						break
					}
				}
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return toGroup(ctx, team, m)
}

// DeleteGroup removes the link only; the team and its members stay (D14).
func DeleteGroup(ctx context.Context, doer *user_model.User, id int64) error {
	if err := mayProvision(doer); err != nil {
		return err
	}
	team, m, err := loadGroup(ctx, doer, id)
	if err != nil {
		return err
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		if err := slithub_scim_model.Delete(ctx, m.ID); err != nil {
			return err
		}
		return slithub_audit.RecordTxWith(ctx, doer, ActionGroupUnlink, audit.ScopeFromUserID(ctx, team.OrgID),
			map[string]any{"team_id": team.ID}, nil, teamFields(team))
	})
}
