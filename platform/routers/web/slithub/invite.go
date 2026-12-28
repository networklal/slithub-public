// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	slithub_role_model "gitea.dev/models/slithub/role"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/httplib"
	"gitea.dev/modules/log"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/context"
	slithub_auth "gitea.dev/services/slithub/auth"
	slithub_invite "gitea.dev/services/slithub/invite"
	slithub_role "gitea.dev/services/slithub/role"
)

const (
	tplRepoInvitations templates.TplName = "slithub/invite/repo_invitations"
	tplRepoInvite      templates.TplName = "slithub/invite/accept"
)

// flashRefusal flashes the rule text of a refusal and reports true; an internal error answers 500 and reports false.
func flashRefusal(ctx *context.Context, err error, what string) bool {
	if e, ok := slithub_invite.AsError(err); ok {
		ctx.Flash.Error(e.Msg)
		return true
	}
	for _, k := range []error{util.ErrPermissionDenied, util.ErrNotExist, util.ErrAlreadyExist, util.ErrUnprocessableContent, util.ErrInvalidArgument} {
		if errors.Is(err, k) {
			ctx.Flash.Error(err.Error())
			return true
		}
	}
	ctx.ServerError(what, err)
	return false
}

// TeamAdd handles the team page add action with a user name or an e-mail address and an optional access expiry
// (BR-ORG-02-005); it always answers and returns true.
func TeamAdd(ctx *context.Context) bool {
	link := ctx.Org.OrgLink + "/teams/" + url.PathEscape(ctx.Org.Team.LowerName)
	exp, err := slithub_invite.ParseExpiry(ctx.FormString("expires_at"))
	if err == nil {
		t := slithub_invite.Target{Org: ctx.Org.Organization, Team: ctx.Org.Team, SignUp: slithub_auth.MayCreateAccounts(ctx, ctx.Doer)}
		var r *api.SlithubInvitation
		if r, err = slithub_invite.Invite(ctx, ctx.Doer, t, ctx.FormString("uname"), "", exp); err == nil && r.Email != "" {
			ctx.Flash.Success(ctx.Tr("slithub.invite.sent", r.Email))
		} else if err == nil {
			ctx.Flash.Success(ctx.Tr("slithub.invite.added", r.Username))
		}
	}
	if err != nil && !flashRefusal(ctx, err, "slithub TeamAdd") {
		return true
	}
	ctx.Redirect(link)
	return true
}

// TeamExpiryData sets the access expiry dates of the team page (members and pending invitations).
func TeamExpiryData(ctx *context.Context) {
	members, invites, err := slithub_invite.TeamExpiries(ctx, ctx.Org.Team)
	if err != nil {
		log.Error("slithub team expiries: %v", err)
	}
	ctx.Data["SlithubAccessExpiry"] = members
	ctx.Data["SlithubInviteExpiry"] = invites
}

// AcceptTeamInvite accepts a team invitation with its expiry; it always answers and returns true.
func AcceptTeamInvite(ctx *context.Context, invite *organization.TeamInvite, org *organization.Organization, team *organization.Team) bool {
	if err := slithub_invite.AcceptTeam(ctx, ctx.Doer, invite, team); err != nil {
		if flashRefusal(ctx, err, "slithub AcceptTeam") {
			ctx.Redirect(ctx.Req.URL.RequestURI())
		}
		return true
	}
	ctx.Redirect(org.OrganisationLink() + "/teams/" + url.PathEscape(team.LowerName))
	return true
}

// RemoveTeamInvite removes a team invitation that has a side row with both rows; false lets upstream remove it.
func RemoveTeamInvite(ctx *context.Context, iid int64) bool {
	done, err := slithub_invite.RemoveTeamInvite(ctx, ctx.Doer, ctx.Org.Organization, ctx.Org.Team, iid)
	if err != nil {
		if flashRefusal(ctx, err, "slithub RemoveTeamInvite") {
			ctx.Redirect(ctx.Org.OrgLink + "/teams/" + url.PathEscape(ctx.Org.Team.LowerName))
		}
		return true
	}
	if done {
		ctx.Redirect(ctx.Org.OrgLink + "/teams/" + url.PathEscape(ctx.Org.Team.LowerName))
	}
	return done
}

// roleOption is one choice of a role select.
type roleOption struct {
	Value     string
	LocaleKey string
	Name      string
}

func predefinedOptions() []*roleOption {
	out := make([]*roleOption, 0)
	for _, r := range slithub_role_model.Matrix() {
		out = append(out, &roleOption{Value: r.Key, LocaleKey: "slithub.role." + r.Key})
	}
	return out
}

// invitationOptions are the predefined options of the invitations page: the owner row is named Admin, as on the
// collaboration page (X13-52, D-117).
func invitationOptions() []*roleOption {
	out := predefinedOptions()
	for _, o := range out {
		o.LocaleKey = projectRoleLabel(o.Value)
	}
	return out
}

// RepoInvitations renders the repository settings page "Invitations".
func RepoInvitations(ctx *context.Context) {
	repo := ctx.Repo.Repository
	ctx.Data["Title"] = ctx.Tr("slithub.invite.title")
	ctx.Data["PageIsSettingsSlithubInvitations"] = true
	ctx.Data["SlithubInviteLink"] = ctx.Repo.RepoLink + "/settings/invitations"
	invs, _, err := slithub_invite.ListInvitations(ctx, ctx.Doer, slithub_invite.Target{Repo: repo}, db.ListOptionsAll)
	if err != nil {
		if flashRefusal(ctx, err, "slithub ListInvitations") {
			ctx.Redirect(ctx.Repo.RepoLink + "/settings")
		}
		return
	}
	ctx.Data["SlithubInvitations"] = invs
	expiries, err := slithub_invite.RepoExpiries(ctx, repo)
	if err != nil {
		ctx.ServerError("slithub RepoExpiries", err)
		return
	}
	ctx.Data["SlithubExpiries"] = expiries
	opts := invitationOptions()
	customs, err := slithub_role.VisibleRoles(ctx, slithub_role.RepoScope(repo))
	if err != nil {
		log.Error("slithub invite: listing roles failed: %v", err)
	}
	for _, c := range customs {
		opts = append(opts, &roleOption{Value: "role:" + strconv.FormatInt(c.ID, 10), Name: c.Name})
	}
	ctx.Data["SlithubRoleOptions"] = opts
	ctx.HTML(http.StatusOK, tplRepoInvitations)
}

// RepoInvitationsPost invites a user name or address, or removes a pending invitation (action=remove).
func RepoInvitationsPost(ctx *context.Context) {
	link := ctx.Repo.RepoLink + "/settings/invitations"
	t := slithub_invite.Target{Repo: ctx.Repo.Repository}
	if ctx.FormString("action") == "remove" {
		if err := slithub_invite.DeleteInvitation(ctx, ctx.Doer, t, ctx.FormInt64("id")); err != nil {
			if !flashRefusal(ctx, err, "slithub DeleteInvitation") {
				return
			}
		} else {
			ctx.Flash.Success(ctx.Tr("slithub.invite.cancelled"))
		}
		ctx.Redirect(link)
		return
	}
	t.SignUp = slithub_auth.MayCreateAccounts(ctx, ctx.Doer)
	exp, err := slithub_invite.ParseExpiry(ctx.FormString("expires_at"))
	if err == nil {
		if _, err = slithub_invite.Invite(ctx, ctx.Doer, t, ctx.FormString("who"), ctx.FormString("role"), exp); err == nil {
			ctx.Flash.Success(ctx.Tr("slithub.invite.done"))
		}
	}
	if err != nil && !flashRefusal(ctx, err, "slithub Invite") {
		return
	}
	ctx.Redirect(link)
}

// RepoInvite renders the accept page of a project invitation; 404 for an unknown token.
func RepoInvite(ctx *context.Context) {
	_, repo, err := slithub_invite.RepoInvitation(ctx, ctx.PathParam("token"))
	if err != nil {
		if errors.Is(err, util.ErrNotExist) {
			ctx.NotFound(err)
		} else {
			ctx.ServerError("slithub RepoInvitation", err)
		}
		return
	}
	ctx.Data["Title"] = ctx.Tr("slithub.invite.accept_title", repo.FullName())
	ctx.Data["SlithubInviteRepo"] = repo.FullName()
	ctx.HTML(http.StatusOK, tplRepoInvite)
}

// RepoInvitePost accepts a project invitation.
func RepoInvitePost(ctx *context.Context) {
	repo, err := slithub_invite.AcceptRepo(ctx, ctx.Doer, ctx.PathParam("token"))
	if err != nil {
		if errors.Is(err, util.ErrNotExist) {
			ctx.NotFound(err)
			return
		}
		if flashRefusal(ctx, err, "slithub AcceptRepo") {
			ctx.Redirect(ctx.Req.URL.RequestURI())
		}
		return
	}
	ctx.Redirect(repo.Link())
}

// InvitedSignUp reports whether the accept link that the visitor carries (redirect_to parameter or cookie) opens the
// closed sign-up, and then stores its path for CreateUser (BR-IAM-02-001). A failed lookup refuses.
func InvitedSignUp(ctx *context.Context) bool {
	link := ctx.FormString("redirect_to")
	if link == "" {
		link = middleware.GetRedirectToCookie(ctx.Req)
	}
	target := httplib.ParseGiteaSiteURL(ctx, link)
	if target == nil {
		return false
	}
	inv, err := slithub_invite.SignUpInvitation(ctx, target.RoutePath)
	if err != nil {
		log.Error("slithub invited sign-up: %v", err) // never the path: it holds the token
		return false
	}
	if inv == nil {
		return false
	}
	ctx.Data["SlithubInvitePath"] = target.RoutePath
	if ctx.Data["email"] == nil {
		ctx.Data["email"] = inv.Email
	}
	return true
}

// CreateUser creates the account of a sign-up, through its invitation when InvitedSignUp found one.
func CreateUser(ctx *context.Context, u *user_model.User, meta *user_model.Meta, overwrites *user_model.CreateUserOverwriteOptions) error {
	if path, ok := ctx.Data["SlithubInvitePath"].(string); ok {
		return slithub_invite.CreateInvitedUser(ctx, path, u, meta, overwrites)
	}
	return user_model.CreateUser(ctx, u, meta, overwrites)
}

// InvitationRefused answers a refusal of the invited sign-up and reports true; false for any other error.
func InvitationRefused(ctx *context.Context, err error, tpl templates.TplName, form any) bool {
	e, ok := slithub_invite.AsError(err)
	if !ok {
		return false
	}
	if e.Status != http.StatusUnprocessableEntity {
		ctx.HTTPError(http.StatusForbidden)
		return true
	}
	ctx.Data["Err_Email"] = true
	ctx.RenderWithErrDeprecated(ctx.Tr("slithub.invite.signup_email"), tpl, form)
	return true
}
