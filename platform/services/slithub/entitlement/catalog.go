// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package entitlement

import "gitea.dev/modules/structs"

func ga(key, title, description string) structs.SlithubFeature {
	return structs.SlithubFeature{Key: key, Title: title, Description: description, Lifecycle: LifecycleGA, State: StateEnabled}
}

// catalog holds every feature the build ships (contract S23 section 3, in that order). Repository units are keyed by
// their unit NameKey (models/unit/unit.go:54); TestCatalogCoversRepoUnits fails when an upstream unit has no entry.
// A slice that ships a new route group or repository unit adds its entry here in the same slice.
// TestCatalogCoversSignInSources and TestCatalogCoversRouteRows fail when a sign-in source type or a requirement row
// tagged on a route line of routers/api/v1/api.go or routers/web/web.go has no key.
var catalog = []structs.SlithubFeature{
	ga("repo.code", "Code", "Browse, clone and push the Git history, branches and tags of a repository."),
	ga("repo.issues", "Issues", "Track bugs, tasks and requests with comments, assignees and references."),
	ga("repo.pulls", "Pull requests", "Propose changes from a branch or fork and merge them after discussion."),
	ga("repo.releases", "Releases", "Publish versioned releases with notes and attached files from tags."),
	ga("repo.wiki", "Wiki", "Write and version project documentation in a Git-backed wiki."),
	ga("repo.ext_wiki", "External wiki", "Link a repository to documentation kept in an external wiki."),
	ga("repo.ext_issues", "External issue tracker", "Link a repository to issues kept in an external tracker."),
	ga("repo.projects", "Projects", "Organise issues and pull requests on project boards with columns."),
	ga("repo.packages", "Packages", "Host container images and language packages in the package registry."),
	ga("repo.actions", "Actions", "Run workflows on runners with secrets, variables and job logs."),
	ga("repo.lfs", "Git LFS", "Store large files outside the Git history through Git Large File Storage."),
	ga("repo.mirrors", "Pull and push mirrors", "Keep a repository synchronised from or to another Git server."),
	ga("repo.security_alerts", "Secret alerts", "Detect known secret patterns in pushed files and manage the resulting alerts by role."),
	ga("repo.migrations", "Repository import", "Import a repository with its history and metadata from another host."),
	ga("repo.forks", "Forks", "Copy a repository into another namespace and contribute changes back."),
	ga("repo.templates", "Template repositories", "Create new repositories from a template repository."),
	ga("repo.transfer", "Repository transfer", "Move a repository to another user or organisation."),
	ga("repo.collaborators", "Collaborators", "Give individual users read, write or admin access to a repository."),
	ga("repo.branch_protection", "Protected branches", "Restrict pushes and merges on branches and require approvals and checks."),
	ga("repo.tag_protection", "Protected tags", "Restrict who may create or delete matching tags."),
	ga("repo.push_rules", "Push rules", "Refuse pushes whose commits, branch names or files break the configured rules."),
	ga("repo.webhooks", "Webhooks", "Send repository and organisation events to external endpoints."),
	ga("repo.deploy_keys", "Deploy keys", "Grant a single SSH key read or write access to one repository."),
	ga("repo.reviews", "Code review", "Review pull requests with line comments, approvals and requested changes."),
	ga("repo.time_tracking", "Time tracking", "Record the time spent on issues and pull requests."),
	ga("repo.labels", "Labels and milestones", "Group issues and pull requests with labels and milestones."),
	ga("repo.topics", "Topics", "Tag repositories with topics to make them easier to find."),
	ga("repo.policies", "Repository policies", "Apply repository rules set by owners and administrators."),
	ga("repo.deletion", "Restorable repository deletion", "Delete a repository with a waiting period in which it can be restored."),
	ga("repo.code_search", "Code search", "Search the code of repositories by keyword."),
	ga("org.organizations", "Organisations", "Own repositories together in an organisation with shared settings."),
	ga("org.teams", "Teams", "Group organisation members into teams with repository access."),
	ga("org.subgroups", "Subgroups", "Nest groups inside an organisation to form a group tree."),
	ga("org.roles", "Roles", "Assign roles to members and teams of a group."),
	ga("org.deletion", "Restorable group deletion", "Delete a group with a waiting period in which it can be restored."),
	ga("org.resource_tokens", "Project and group access tokens", "Create tokens for one repository or group, each backed by a bot user with a chosen role."),
	ga("org.ci_policies", "Organisation CI policies", "Disable workflows or allow only selected actions for every repository of a group, and set who may start workflows with variables."),
	ga("org.sharing", "Invitations and group sharing", "Invite people by user name or e-mail with a role and expiry, and share projects and groups with other groups."),
	ga("user.ssh_keys", "SSH keys", "Authenticate Git over SSH with personal SSH keys."),
	ga("user.gpg_keys", "GPG keys", "Verify signed commits and tags with personal GPG keys."),
	ga("user.access_tokens", "Access tokens", "Call the API and Git over HTTPS with scoped personal access tokens."),
	ga("user.oauth2_apps", "OAuth2 applications", "Register applications that sign users in through OAuth2."),
	ga("user.two_factor", "Two-factor authentication", "Protect sign-in with one-time codes or security keys."),
	ga("user.sessions", "Session management", "List and end active sign-in sessions."),
	ga("user.notifications", "Notifications", "Receive and manage notifications about watched activity."),
	ga("user.stars", "Stars and watching", "Star repositories and watch them for activity."),
	ga("user.service_accounts", "Service accounts", "Run automation under accounts that belong to a group."),
	ga("user.snippets", "Snippets", "Share code as private, unlisted or internal snippets, each a Git repository that can be cloned, pushed to and forked."),
	ga("auth.ldap", "Directory sign-in", "Sign in with an account of a company directory over LDAP."),
	ga("auth.oidc", "OpenID Connect sign-in", "Sign in through an OpenID Connect identity provider."),
	ga("auth.reauth", "Re-authentication", "Confirm the identity again before sensitive actions."),
	ga("auth.saml", "SAML sign-in", "Sign in through a SAML 2.0 identity provider configured for the instance or an organisation."),
	ga("auth.sso_enforcement", "SSO enforcement", "Require single sign-on for the instance, an organisation or a group, authorize credentials and restrict managed users to the identity provider."), // slithub: BR-IAM-03-007
	ga("auth.smtp", "Mail server sign-in", "Sign in with the account of a mail server that checks the password."),
	ga("auth.oauth_provider", "OAuth 2.0 and OpenID Connect provider", "Let other applications sign users in with their account on this instance."),
	ga("auth.scim", "SCIM provisioning", "Create, update and deprovision users and link teams from an identity provider over SCIM 2.0."),
	ga("api.rest", "REST API", "Automate the instance through the versioned REST API."),
	ga("api.graphql", "GraphQL API", "Query the instance through the GraphQL API."),
	ga("audit.log", "Audit log and export", "Review and export the recorded audit events."),
	ga("audit.stream", "Audit streaming", "Send audit events to external receivers as they happen."),
	ga("admin.logs", "Structured logs", "Write JSON logs per component and read them on the administrator logs page."),
	ga("admin.metrics", "Metrics", "Expose instance metrics for a monitoring system to collect."),
	ga("admin.health_probes", "Health probes", "Answer liveness and health checks for the container platform."),
	ga("admin.alerts", "Alerts", "Warn administrators when a monitored condition is reached."),
	ga("admin.log_forwarding", "Log forwarding", "Send log streams to an external log collector."),
	ga("admin.operations_docs", "Operations documentation", "Read the sizing requirements and upgrade instructions for this instance."),
	ga("admin.support_bundle", "Support bundle", "Collect redacted logs, settings and metrics into one file for support."),
	ga("admin.credentials", "Credential inventory", "List, export and revoke the tokens and keys of all users."),
	ga("admin.identity_policy", "Identity and session policies", "Set instance rules for sign-in identities, Git sessions and account lifecycle."),
	ga("admin.instance_policies", "Instance policies", "Run instance-wide Git hooks and limit the allowed integrations."),
	ga("admin.security", "Security headers and SSH host keys", "Set the security headers of every page and rotate the SSH host keys."),
	ga("admin.user_classes", "User classes", "Mark users as external, limited to what they are given, or as auditors who read every group and project."),
	ga("admin.token_policy", "Access token policy", "Allow or block each token type for the instance and each organisation, and switch off all access tokens."),
	ga("admin.limits", "Limits", "Set and lock instance, organisation and repository limits and show the rate limit status."),
	ga("instance.features", "Feature catalog", "List every feature of the instance with its lifecycle and state."),
	ga("instance.company_links", "Company links", "Show named links to other company systems on the pages of the instance, a group or a repository."), // slithub: BR-PLANS-01-014
	ga("apps.installable", "Installable apps", "Register apps with a bot account, install them with chosen repositories and owner approval, and mint one-hour installation tokens."),
	ga("admin.admin_mode", "Administrator mode", "Administrators work as plain users until they re-authenticate for a six-hour administrator session."),
	ga("admin.backup", "Built-in backup", "Back up the database, repositories, files and configuration to a volume on demand or on a schedule, and restore with gitea restore."),
}
