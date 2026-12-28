// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package invite

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/grouprole"
	slithub_role_model "gitea.dev/models/slithub/role"
	slithub_share "gitea.dev/models/slithub/share"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	api "gitea.dev/modules/structs"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_setting "gitea.dev/services/slithub/setting"
)

// ShareObject is the shared repository or group (organisation or subgroup).
type ShareObject struct {
	Repo  *repo_model.Repository
	Group *organization.Organization
}

func (o ShareObject) kind() (string, int64) {
	if o.Repo != nil {
		return slithub_share.KindRepo, o.Repo.ID
	}
	return slithub_share.KindGroup, o.Group.ID
}

func (o ShareObject) name() string {
	if o.Repo != nil {
		return o.Repo.FullName()
	}
	return groupName(o.Group.ID, o.Group.Name)
}

// owningOrg is the group whose policy covers the object, 0 for a personal repository.
func (o ShareObject) owningOrg(ctx context.Context) (int64, error) {
	if o.Group != nil {
		return o.Group.ID, nil
	}
	if err := o.Repo.LoadOwner(ctx); err != nil {
		return 0, err
	}
	if o.Repo.Owner.IsOrganization() {
		return o.Repo.OwnerID, nil
	}
	return 0, nil
}

func groupName(id int64, name string) string {
	if p, ok := grouptree.PathOf(id); ok {
		return p
	}
	return name
}

func mayShare(ctx context.Context, doer *user_model.User, o ShareObject) error {
	if o.Repo != nil {
		ok, err := isRepoAdmin(ctx, doer, o.Repo)
		if err != nil || ok {
			return err
		}
		return refuse(http.StatusForbidden, "share", "owner", "only repository administrators share the project")
	}
	ok, err := grouprole.IsOwner(ctx, doer, o.Group.ID)
	if err != nil || ok {
		return err
	}
	return refuse(http.StatusForbidden, "share", "owner", "only owners share the group")
}

// FindGroup resolves a receiving group by organisation name or subgroup path; 404 when the doer may not see it.
func FindGroup(ctx context.Context, doer *user_model.User, name string) (*organization.Organization, error) {
	org, err := organization.GetOrgByName(ctx, grouptree.OwnerName(strings.Trim(strings.TrimSpace(name), "/")))
	if err != nil || !organization.HasOrgOrUserVisible(ctx, org.AsUser(), doer) {
		return nil, refuse(http.StatusNotFound, "group", "exists", "group not found")
	}
	return org, nil
}

func shareAPI(ctx context.Context, doer *user_model.User, o ShareObject, s *slithub_share.Share) *api.SlithubShare {
	res := &api.SlithubShare{ID: s.ID, Kind: s.Kind, Target: o.name(), GroupID: s.GroupID, MaxRole: s.MaxRole,
		ExpiresAt: timeOf(s.ExpiresUnix), CreatedAt: time.Unix(s.CreatedUnix, 0).UTC()}
	if g, err := organization.GetOrgByID(ctx, s.GroupID); err == nil && organization.HasOrgOrUserVisible(ctx, g.AsUser(), doer) {
		res.Group = groupName(g.ID, g.Name)
	}
	return res
}

func shareFields(s *slithub_share.Share) map[string]any {
	m := map[string]any{"share_id": s.ID, "kind": s.Kind, "target_id": s.TargetID, "group_id": s.GroupID, "max_role": s.MaxRole, "expires_at": ""}
	if s.ExpiresUnix > 0 {
		m["expires_at"] = DateOf(s.ExpiresUnix)
	}
	return m
}

func scopeRef(o ShareObject) audit_model.EntityRef {
	if o.Repo != nil {
		return audit.ScopeFromRepository(o.Repo)
	}
	return audit.ScopeFromUser(o.Group.AsUser())
}

// Share shares the object with group at a maximum role (BR-ORG-02-027 #1, 4.3); an existing share is updated.
func Share(ctx context.Context, doer *user_model.User, o ShareObject, group *organization.Organization, maxRole string, expires time.Time) (*api.SlithubShare, error) {
	if err := checkAuditor(ctx, doer); err != nil {
		return nil, err
	}
	if err := mayShare(ctx, doer, o); err != nil {
		return nil, err
	}
	if group == nil || !organization.HasOrgOrUserVisible(ctx, group.AsUser(), doer) {
		return nil, refuse(http.StatusNotFound, "group", "exists", "group not found")
	}
	if o.Group != nil && (group.ID == o.Group.ID || slices.Contains(grouptree.Ancestors(o.Group.ID), group.ID) || slices.Contains(grouptree.Ancestors(group.ID), o.Group.ID)) {
		return nil, refuse(http.StatusUnprocessableEntity, "group", "hierarchy", "a group is not shared with itself, a parent or a subgroup")
	}
	maxRole = strings.ToLower(strings.TrimSpace(maxRole))
	if _, ok := slithub_role_model.Predefined(maxRole); !ok {
		return nil, refuse(http.StatusUnprocessableEntity, "max_role", "max_role", "one of the predefined role keys")
	}
	if o.Repo != nil { // BR-ORG-02-027 Rule 4 at share time (Reading D-6, A-167)
		rank, err := repoVisibilityRank(ctx, o.Repo)
		if err != nil {
			return nil, err
		}
		if rank > int(group.Visibility) {
			return nil, refuse(http.StatusUnprocessableEntity, "group", "visibility", "a project is not shared with a group whose visibility is less restrictive than the project")
		}
	}
	owning, err := o.owningOrg(ctx)
	if err != nil {
		return nil, err
	}
	if owning > 0 {
		by, err := slithub_share.PreventingOrg(ctx, append([]int64{owning}, grouptree.Ancestors(owning)...))
		if err != nil {
			return nil, err
		}
		if by > 0 {
			name := ""
			if g, err := organization.GetOrgByID(ctx, by); err == nil {
				name = groupName(g.ID, g.Name)
			}
			return nil, refuse(http.StatusConflict, "share", "prevent_sharing", "sharing is prevented by %s", name)
		}
		if !withinHierarchy(ctx, owning, group.ID) {
			return nil, refuse(http.StatusUnprocessableEntity, "group", "within_hierarchy", "sharing is limited to groups within the hierarchy of the owning group")
		}
	}
	kind, target := o.kind()
	var res *slithub_share.Share
	if err := db.WithTx(ctx, func(ctx context.Context) error {
		cur, err := slithub_share.GetShare(ctx, kind, target, group.ID)
		if err != nil {
			return err
		}
		var before any
		if cur != nil {
			before = shareFields(cur)
			cur.MaxRole, cur.ExpiresUnix = maxRole, unixOf(expires)
			res = cur
		} else {
			res = &slithub_share.Share{Kind: kind, TargetID: target, GroupID: group.ID, MaxRole: maxRole, ExpiresUnix: unixOf(expires), CreatedBy: doer.ID, CreatedUnix: time.Now().Unix()}
		}
		if err := slithub_share.SaveShare(ctx, res); err != nil {
			return err
		}
		return slithub_audit.RecordTxWith(ctx, doer, ActionShareCreate, scopeRef(o), before, shareFields(res), map[string]any{"target": o.name()})
	}); err != nil {
		return nil, err
	}
	return shareAPI(ctx, doer, o, res), nil
}

// repoVisibilityRank ranks a repository as the visibility types rank a group (structs.VisibleType): private (2) when the
// repository or its owner is private, limited (1) when its owner is limited, else public (0) (Reading D-6).
func repoVisibilityRank(ctx context.Context, repo *repo_model.Repository) (int, error) {
	if err := repo.LoadOwner(ctx); err != nil {
		return 0, err
	}
	return rankOf(repo.IsPrivate, repo.Owner.Visibility), nil
}

// rankOf is the rank of a repository that is private or not and whose direct owner has ownerVisibility (Reading D-6).
func rankOf(private bool, ownerVisibility api.VisibleType) int {
	switch {
	case private || ownerVisibility.IsPrivate():
		return int(api.VisibleTypePrivate)
	case ownerVisibility.IsLimited():
		return int(api.VisibleTypeLimited)
	}
	return int(api.VisibleTypePublic)
}

// shareVisibilityRefusal names a share that a change would break (BR-ORG-02-027 Rule 4, contract X17 4.6); names
// the doer may not see are masked (Rule 2).
func shareVisibilityRefusal(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, groupID int64) error {
	project, group := "a project you cannot see", "a group you cannot see"
	if p, err := access_model.GetDoerRepoPermission(ctx, repo, doer); err == nil && p.HasAnyUnitAccessOrPublicAccess() {
		project = repo.FullName()
	}
	if g, err := organization.GetOrgByID(ctx, groupID); err == nil && organization.HasOrgOrUserVisible(ctx, g.AsUser(), doer) {
		group = groupName(g.ID, g.Name)
	}
	err := refuse(http.StatusUnprocessableEntity, "share", "share_visibility", "%s is shared with %s, which is less restrictive; remove the share first", project, group)
	if e, ok := AsError(err); ok {
		e.Project = repo
	}
	return err
}

// activeRepoShares keeps the unexpired project shares of rows (an expired share grants nothing).
func activeRepoShares(rows []*slithub_share.Share) []*slithub_share.Share {
	now := time.Now().Unix()
	return slices.DeleteFunc(rows, func(s *slithub_share.Share) bool {
		return s.Kind != slithub_share.KindRepo || (s.ExpiresUnix > 0 && s.ExpiresUnix <= now)
	})
}

// breaks reports the first share of repo, at its new rank, with a group less restrictive than that rank; a share
// already broken at the old rank is not this change's doing and is left alone.
func breaks(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, oldRank, newRank int) error {
	if newRank <= oldRank {
		return nil
	}
	shares, err := slithub_share.ActiveShares(ctx, slithub_share.KindRepo, repo.ID)
	if err != nil {
		return err
	}
	for _, s := range shares {
		g, err := user_model.GetUserByID(ctx, s.GroupID)
		if err != nil {
			return err
		}
		if newRank > int(g.Visibility) && oldRank <= int(g.Visibility) {
			return shareVisibilityRefusal(ctx, doer, repo, s.GroupID)
		}
	}
	return nil
}

// CheckRepoVisibilityChange refuses making a shared public project private when a share would break Rule 4 (case a).
func CheckRepoVisibilityChange(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, private bool) error {
	if !private || repo.IsPrivate {
		return nil
	}
	if err := repo.LoadOwner(ctx); err != nil {
		return err
	}
	return breaks(ctx, doer, repo, rankOf(false, repo.Owner.Visibility), rankOf(true, repo.Owner.Visibility))
}

// CheckGroupVisibilityChange refuses a visibility change of owner (an organisation, subgroup or user) to v when it
// would make a project owner owns more restrictive than a group it is shared with (case b), or make owner as a
// receiving group less restrictive than a project shared with it (case c).
func CheckGroupVisibilityChange(ctx context.Context, doer *user_model.User, owner *user_model.User, v api.VisibleType) error {
	if v == owner.Visibility {
		return nil
	}
	owned, err := slithub_share.SharesOfOrgs(ctx, []int64{owner.ID})
	if err != nil {
		return err
	}
	for _, s := range activeRepoShares(owned) {
		repo, err := repo_model.GetRepositoryByID(ctx, s.TargetID)
		if err != nil {
			return err
		}
		g, err := user_model.GetUserByID(ctx, s.GroupID)
		if err != nil {
			return err
		}
		oldRank, newRank := rankOf(repo.IsPrivate, owner.Visibility), rankOf(repo.IsPrivate, v)
		if newRank > oldRank && newRank > int(g.Visibility) && oldRank <= int(g.Visibility) {
			return shareVisibilityRefusal(ctx, doer, repo, s.GroupID)
		}
	}
	if !owner.IsOrganization() || v >= owner.Visibility {
		return nil
	}
	received, err := slithub_share.ListReceived(ctx, owner.ID)
	if err != nil {
		return err
	}
	for _, s := range activeRepoShares(received) {
		repo, err := repo_model.GetRepositoryByID(ctx, s.TargetID)
		if err != nil {
			return err
		}
		rank, err := repoVisibilityRank(ctx, repo)
		if err != nil {
			return err
		}
		if rank > int(v) && rank <= int(owner.Visibility) {
			return shareVisibilityRefusal(ctx, doer, repo, s.GroupID)
		}
	}
	return nil
}

// CheckTransfer refuses a transfer of a shared project to an owner whose visibility would break Rule 4 (case d).
// newOwner nil is an accept: the recipient of the pending transfer, nil when there is none or the doer may not accept.
func CheckTransfer(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, newOwner *user_model.User) error {
	if newOwner == nil {
		t, err := repo_model.GetPendingRepositoryTransfer(ctx, repo)
		if err != nil {
			if repo_model.IsErrNoPendingTransfer(err) {
				return nil
			}
			return err
		}
		if !t.CanUserAcceptOrRejectTransfer(ctx, doer) {
			return nil
		}
		if err := t.LoadRecipient(ctx); err != nil {
			return err
		}
		newOwner = t.Recipient
	}
	if err := repo.LoadOwner(ctx); err != nil {
		return err
	}
	if err := prevented(ctx, repo, newOwner); err != nil {
		return err
	}
	return breaks(ctx, doer, repo, rankOf(repo.IsPrivate, repo.Owner.Visibility), rankOf(repo.IsPrivate, newOwner.Visibility))
}

// prevented refuses moving a shared project under an organisation that prevents sharing (BR-ORG-02-027 #2); the
// organisation that does is not named, the doer may not see it.
func prevented(ctx context.Context, repo *repo_model.Repository, newOwner *user_model.User) error {
	if !newOwner.IsOrganization() {
		return nil
	}
	shares, err := slithub_share.ActiveShares(ctx, slithub_share.KindRepo, repo.ID)
	if err != nil || len(shares) == 0 {
		return err
	}
	by, err := slithub_share.PreventingOrg(ctx, append([]int64{newOwner.ID}, grouptree.Ancestors(newOwner.ID)...))
	if err != nil || by == 0 {
		return err
	}
	return refuse(http.StatusConflict, "share", "prevent_sharing", "sharing is prevented for the new owner; remove the share first")
}

// withinHierarchy is BR-ORG-02-027 Rule 3 option 2 (Reading D-8): when sharing.within_hierarchy is on for the owning
// organisation (resolved through its ancestors and locks), the receiving group must be the root of the owning
// organisation's hierarchy or lie below it.
func withinHierarchy(ctx context.Context, owning, groupID int64) bool {
	owner, err := user_model.GetUserByID(ctx, owning)
	if err != nil || !registry.Bool(registry.KeySharingWithinHierarchy, slithub_setting.ScopeOfOrg(owner)) {
		return err == nil
	}
	root := owning
	for _, id := range grouptree.Ancestors(owning) {
		if id != 0 {
			root = id
		}
	}
	return groupID == root || slices.Contains(grouptree.Ancestors(groupID), root)
}

// Unshare removes the share of the object with the group; 404 when none.
func Unshare(ctx context.Context, doer *user_model.User, o ShareObject, groupID int64) error {
	if err := checkAuditor(ctx, doer); err != nil {
		return err
	}
	if err := mayShare(ctx, doer, o); err != nil {
		return err
	}
	kind, target := o.kind()
	return db.WithTx(ctx, func(ctx context.Context) error {
		cur, err := slithub_share.GetShare(ctx, kind, target, groupID)
		if err != nil {
			return err
		}
		if cur == nil {
			return refuse(http.StatusNotFound, "share", "exists", "share not found")
		}
		if err := slithub_share.DeleteShareByID(ctx, cur.ID); err != nil {
			return err
		}
		return slithub_audit.RecordTxWith(ctx, doer, ActionShareDelete, scopeRef(o), shareFields(cur), map[string]any{"reason": "removed"}, map[string]any{"target": o.name()})
	})
}

// ListShares lists the shares of the object to those who may share it.
func ListShares(ctx context.Context, doer *user_model.User, o ShareObject) ([]*api.SlithubShare, error) {
	if err := mayShare(ctx, doer, o); err != nil {
		return nil, err
	}
	kind, target := o.kind()
	rows, err := slithub_share.ListShares(ctx, kind, target)
	if err != nil {
		return nil, err
	}
	res := make([]*api.SlithubShare, 0, len(rows))
	for _, s := range rows {
		res = append(res, shareAPI(ctx, doer, o, s))
	}
	return res, nil
}

// ListReceived lists the shares a group received, to its members; objects the doer may not see are masked.
func ListReceived(ctx context.Context, doer *user_model.User, group *organization.Organization) ([]*api.SlithubShare, error) {
	if ok, err := grouprole.IsMember(ctx, doer, group.ID); err != nil {
		return nil, err
	} else if !ok && !doer.IsAdmin {
		return nil, refuse(http.StatusForbidden, "group", "member", "only members see the shares the group received")
	}
	rows, err := slithub_share.ListReceived(ctx, group.ID)
	if err != nil {
		return nil, err
	}
	res := make([]*api.SlithubShare, 0, len(rows))
	for _, s := range rows {
		item := &api.SlithubShare{ID: s.ID, Kind: s.Kind, GroupID: s.GroupID, Group: groupName(group.ID, group.Name), MaxRole: s.MaxRole,
			ExpiresAt: timeOf(s.ExpiresUnix), CreatedAt: time.Unix(s.CreatedUnix, 0).UTC()}
		if s.Kind == slithub_share.KindRepo {
			// the name is masked unless the doer can read some unit or the repository is public to them (contract 4.3);
			// a 'minimal' or expired share grants nothing, and restricted accounts get no public access
			if r, err := repo_model.GetRepositoryByID(ctx, s.TargetID); err == nil {
				if p, err := access_model.GetDoerRepoPermission(ctx, r, doer); err == nil && p.HasAnyUnitAccessOrPublicAccess() {
					item.Target = r.FullName()
				}
			}
		} else if g, err := organization.GetOrgByID(ctx, s.TargetID); err == nil && organization.HasOrgOrUserVisible(ctx, g.AsUser(), doer) {
			item.Target = groupName(g.ID, g.Name)
		}
		res = append(res, item)
	}
	return res, nil
}

// descendants is orgID and every subgroup below it.
func descendants(orgID int64) []int64 {
	res := []int64{orgID}
	for i := 0; i < len(res); i++ {
		for _, c := range grouptree.Children(res[i]) {
			res = append(res, c.OrgID)
		}
	}
	return res
}

// SetPreventSharing turns "prevent sharing" of an organisation on or off; turning it on removes every share of the
// projects and groups of the organisation and its subgroups in the same transaction (BR-ORG-02-027 #2).
func SetPreventSharing(ctx context.Context, doer *user_model.User, org *organization.Organization, on bool) ([]int64, error) {
	if err := checkAuditor(ctx, doer); err != nil {
		return nil, err
	}
	if ok, err := grouprole.IsOwner(ctx, doer, org.ID); err != nil {
		return nil, err
	} else if !ok {
		return nil, refuse(http.StatusForbidden, "organization", "owner", "only owners change the sharing policy")
	}
	cur, err := slithub_share.PreventSharing(ctx, org.ID)
	if err != nil || cur == on {
		return nil, err
	}
	removed := make([]int64, 0)
	err = db.WithTx(ctx, func(ctx context.Context) error {
		if err := slithub_share.SetPolicy(ctx, org.ID, on, doer.ID); err != nil {
			return err
		}
		if on {
			shares, err := slithub_share.SharesOfOrgs(ctx, descendants(org.ID))
			if err != nil {
				return err
			}
			for _, s := range shares {
				if err := slithub_share.DeleteShareByID(ctx, s.ID); err != nil {
					return err
				}
				removed = append(removed, s.ID)
			}
		}
		return slithub_audit.RecordTx(ctx, doer, ActionSharePolicyUpdate, audit.ScopeFromUser(org.AsUser()),
			map[string]any{"prevent_sharing": cur}, map[string]any{"prevent_sharing": on, "removed_share_ids": removed})
	})
	return removed, err
}
