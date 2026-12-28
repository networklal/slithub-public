// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations // slithub: BR-MIG-04-001

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	slithub_placeholder_model "gitea.dev/models/slithub/placeholder" // slithub: BR-MIG-04-015
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	base "gitea.dev/modules/migration"
	"gitea.dev/modules/setting"
	gitea_sdk "gitea.dev/sdk"
	slithub_migimport "gitea.dev/services/slithub/migimport" // slithub: BR-MIG-04-015
	slithub_placeholder "gitea.dev/services/slithub/placeholder"
)

// slithubSource is the address that was contacted, never an answer of the source (contract W18-MIG04a, A-414 item 2);
// nil for a dump restore or a local path.
func slithubSource(downloader base.Downloader, cloneAddr string) *url.URL {
	if retry, ok := downloader.(*base.RetryDownloader); ok {
		downloader = retry.Downloader
	}
	address := ""
	switch d := downloader.(type) {
	case *RepositoryRestorer:
		return nil
	case *GiteaDownloader:
		address = d.baseURL
	case *GitlabDownloader:
		address = d.baseURL
	case *GogsDownloader:
		address = d.baseURL
	case *GithubDownloaderV3:
		address = d.baseURL
	case *GitBucketDownloader:
		address = d.baseURL
	case *CodebaseDownloader: // contacts its API host, not the clone host
		address = d.baseURL.String()
	}
	whole := address != ""
	if !whole {
		address = cloneAddr
	}
	u, err := url.Parse(address)
	if err != nil || u.Host == "" {
		return nil
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil
	}
	out := &url.URL{Scheme: scheme, Host: strings.ToLower(u.Host)}
	if whole {
		out.Path = strings.TrimRight(u.Path, "/")
	}
	return out
}

// slithubPlaceholders attributes an import into an organisation to placeholders and records the source memberships.
func slithubPlaceholders(ctx context.Context, opts base.MigrateOptions, downloader base.Downloader, uploader base.Uploader) error {
	g, ok := uploader.(*GiteaLocalUploader)
	if !ok {
		return nil
	}
	src := slithubSource(downloader, opts.CloneAddr)
	if src == nil {
		return nil
	}
	g.sameApp = g.sameApp && src.String()+"/" == setting.AppURL
	if opts.Mirror {
		return nil
	}
	if err := g.repo.LoadOwner(ctx); err != nil {
		return err
	}
	if retry, ok := downloader.(*base.RetryDownloader); ok {
		downloader = retry.Downloader
	}
	gitea, isGitea := downloader.(*GiteaDownloader)
	var lookup func(context.Context, string) (string, error)
	if isGitea {
		lookup = gitea.slithubDisplayName
	}
	mapper, err := slithub_placeholder.NewMapper(ctx, g.repo.Owner, src.Host+src.Path, g.gitServiceType.Name(), lookup)
	if err != nil || mapper == nil {
		return err
	}
	g.slithubPH = mapper
	github, isGithub := downloader.(*GithubDownloaderV3)      // slithub: BR-MIG-01-007
	if !isGitea && !isGithub || opts.SlithubSkipMemberships { // slithub: BR-MIG-04-015 // slithub: BR-MIG-01-007
		return nil
	}
	if isGithub { // slithub: BR-MIG-01-007
		return g.slithubGithubMemberships(ctx, github, mapper) // slithub: BR-MIG-01-007
	} // slithub: BR-MIG-01-007
	return g.slithubMemberships(ctx, gitea, mapper) // slithub: BR-MIG-04-015
}

// memberRank orders the source roles. // slithub: BR-MIG-04-015
var memberRank = map[string]int{"read": 1, "write": 2, "admin": 3, "owner": 4}

// slithubMemberships imports collaborators and team members: foreign users are recorded on their placeholder, mapped
// users get the role at once. // slithub: BR-MIG-04-015
func (g *GiteaLocalUploader) slithubMemberships(ctx context.Context, gitea *GiteaDownloader, mapper *slithub_placeholder.Mapper) error {
	// every list is read before the first placeholder is made
	members, refused, err := gitea.slithubMembers(ctx)
	if err != nil || refused {
		return err
	}
	teamMembers, err := gitea.slithubTeamMembers(ctx)
	if err != nil {
		return err
	}
	members = slithubMergeMembers(append(members, teamMembers...))
	foreign, err := g.slithubForeignMembers(ctx, members)
	if err != nil {
		return err
	}
	isForeign := make(map[int64]bool, len(foreign))
	records := make([]slithub_placeholder.Member, len(foreign))
	for i, m := range foreign {
		isForeign[m.SourceID] = true
		records[i] = m
		if m.Permission == "owner" {
			records[i].Permission = "admin"
		}
	}
	if err := mapper.RecordMembers(ctx, g.repo.ID, records); err != nil {
		return err
	}
	for _, m := range members {
		userID := m.SourceID
		if isForeign[m.SourceID] {
			if userID, err = mapper.UserID(ctx, m.SourceID, m.Username); err != nil {
				return err
			}
		} else if !g.sameApp { // an external sign-in link matches a numeric ID of any server: it gives no access
			log.Info("The membership of source user %d is not imported: an external sign-in link gives no access", m.SourceID)
			continue
		}
		if err := g.slithubApplyMember(ctx, userID, m.Permission); err != nil { // slithub: BR-MIG-01-007
			return err
		}
	}
	return nil
}

// slithubApplyMember gives the account that a source member maps to its role; a placeholder gets none. // slithub: BR-MIG-01-007
func (g *GiteaLocalUploader) slithubApplyMember(ctx context.Context, userID int64, permission string) error { // slithub: BR-MIG-01-007
	user, err := g.slithubRealUser(ctx, userID) // slithub: BR-MIG-01-007
	if err != nil || user == nil {              // slithub: BR-MIG-01-007
		return err // slithub: BR-MIG-01-007
	} // slithub: BR-MIG-01-007
	return slithub_migimport.ApplyMembership(ctx, g.doer, g.repo, user, slithub_migimport.MapRole(permission)) // slithub: BR-MIG-01-007
} // slithub: BR-MIG-01-007

// slithubRealUser is the account of userID, nil for none or a placeholder. // slithub: BR-MIG-01-007
func (g *GiteaLocalUploader) slithubRealUser(ctx context.Context, userID int64) (*user_model.User, error) { // slithub: BR-MIG-01-007
	if userID <= 0 { // slithub: BR-MIG-01-007
		return nil, nil // slithub: BR-MIG-01-007
	} // slithub: BR-MIG-01-007
	user, err := user_model.GetUserByID(ctx, userID) // slithub: BR-MIG-01-007
	if user_model.IsErrUserNotExist(err) {           // slithub: BR-MIG-01-007
		return nil, nil // slithub: BR-MIG-01-007
	} else if err != nil || slithub_placeholder_model.IsAccount(user) { // slithub: BR-MIG-01-007
		return nil, err // slithub: BR-MIG-01-007
	} // slithub: BR-MIG-01-007
	return user, nil // slithub: BR-MIG-01-007
} // slithub: BR-MIG-01-007

// slithubMergeMembers keeps one entry per source user with the highest role. // slithub: BR-MIG-04-015
func slithubMergeMembers(members []slithub_placeholder.Member) []slithub_placeholder.Member {
	at := map[int64]int{}
	var out []slithub_placeholder.Member
	for _, m := range members {
		if m.SourceID <= 0 || memberRank[m.Permission] == 0 {
			continue
		}
		if i, ok := at[m.SourceID]; !ok {
			at[m.SourceID] = len(out)
			out = append(out, m)
		} else if memberRank[m.Permission] > memberRank[out[i].Permission] {
			out[i].Permission = m.Permission
		}
	}
	return out
}

// slithubRefusedCall is slithubRefused plus the SDK refusing a call itself for a source that is too old.
func slithubRefusedCall(resp *gitea_sdk.Response, err error) bool {
	return slithubRefused(resp) || resp == nil && err != nil && strings.Contains(err.Error(), " is older than ")
}

// slithubTeamMembers lists the members of the source teams of the repository. // slithub: BR-MIG-04-015
func (g *GiteaDownloader) slithubTeamMembers(ctx context.Context) ([]slithub_placeholder.Member, error) {
	teams, resp, err := g.client.Repositories.GetRepoTeams(ctx, g.repoOwner, g.repoName)
	if slithubRefusedCall(resp, err) {
		log.Info("The source does not list the teams of the repository: no team memberships are imported")
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	var members []slithub_placeholder.Member
	for _, team := range teams {
		// a team with rights per unit reports "none"; its code right counts
		role := string(team.Permission)
		if code := team.UnitsMap["repo.code"]; memberRank[code] > memberRank[role] {
			role = code
		}
		if memberRank[role] == 0 {
			log.Info("Source team %d gives no code access: its members get no membership", team.ID)
			continue
		}
		var found []slithub_placeholder.Member
		for page := 1; ; page++ {
			users, resp, err := g.client.Organizations.ListTeamMembers(ctx, team.ID,
				gitea_sdk.ListTeamMembersOptions{ListOptions: gitea_sdk.ListOptions{Page: page, PageSize: g.maxPerPage}})
			if slithubRefusedCall(resp, err) {
				log.Info("The source does not list the members of team %d", team.ID)
				found = nil
				break
			} else if err != nil {
				return nil, err
			}
			for _, u := range users {
				found = append(found, slithub_placeholder.Member{SourceID: u.ID, Username: u.UserName, Permission: role})
			}
			if !g.pagination || len(users) < g.maxPerPage {
				break
			}
		}
		members = append(members, found...)
	}
	return members, nil
}

func (g *GiteaDownloader) slithubDisplayName(ctx context.Context, username string) (string, error) {
	u, _, err := g.client.Users.GetUserInfo(ctx, username)
	if err != nil {
		return "", err
	}
	return u.FullName, nil
}

// slithubRefused reports a source that does not let the importer list collaborators (RM-4).
func slithubRefused(resp *gitea_sdk.Response) bool {
	if resp == nil {
		return false
	}
	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusMethodNotAllowed:
		return true
	}
	return false
}

func (g *GiteaDownloader) slithubMembers(ctx context.Context) ([]slithub_placeholder.Member, bool, error) {
	var members []slithub_placeholder.Member
	for page := 1; ; page++ {
		users, resp, err := g.client.Repositories.ListCollaborators(ctx, g.repoOwner, g.repoName,
			gitea_sdk.ListCollaboratorsOptions{ListOptions: gitea_sdk.ListOptions{Page: page, PageSize: g.maxPerPage}})
		if slithubRefused(resp) {
			log.Info("The source does not list its collaborators: no memberships are imported")
			return nil, true, nil
		} else if err != nil {
			return nil, false, err
		}
		for _, u := range users {
			p, resp, err := g.client.Repositories.CollaboratorPermission(ctx, g.repoOwner, g.repoName, u.UserName)
			if slithubRefused(resp) {
				log.Info("The source does not give collaborator permissions: no memberships are imported")
				return nil, true, nil
			} else if err != nil {
				return nil, false, err
			}
			if p != nil {
				members = append(members, slithub_placeholder.Member{SourceID: u.ID, Username: u.UserName, Permission: string(p.Permission)})
			}
		}
		if !g.pagination || len(users) < g.maxPerPage {
			return members, false, nil
		}
	}
}

type slithubMember slithub_placeholder.Member

func (m slithubMember) GetExternalID() int64    { return m.SourceID }
func (m slithubMember) GetExternalName() string { return m.Username }

var _ user_model.ExternalUserMigrated = slithubMember{}

// slithubForeignMembers keeps the members that the base mapping does not link to an account (RM-1).
func (g *GiteaLocalUploader) slithubForeignMembers(ctx context.Context, members []slithub_placeholder.Member) ([]slithub_placeholder.Member, error) {
	linked := g.remapExternalUser
	if g.sameApp {
		linked = g.remapLocalUser
	}
	var out []slithub_placeholder.Member
	for _, m := range members {
		id, err := linked(ctx, slithubMember(m))
		if err != nil {
			return nil, err
		}
		if id == 0 {
			out = append(out, m)
		}
	}
	return out, nil
}
