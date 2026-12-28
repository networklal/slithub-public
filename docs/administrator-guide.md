# slithub administrator guide

For site administrators. Addresses are paths after your slithub address, for example `https://slithub.example.com/-/admin`.
The address `slithub.example.com` is an example; use the address of your site.

## The setup account and your own administrators

Create your own administrator with step 6 of [README](../README.md#install).

- The setup account is `<shortcode>_admin` (`setup_admin` with the shipped settings). Use it when single sign-on is down.
- It has no password. You sign in to it with a recovery code, and each code works once.
- Make the codes before you need them:
  1. Go to `/-/admin/auths`.
  2. Press `Download a new set of recovery codes`.
  3. Keep the file offline. Each new set ends all earlier codes.
- To sign in with a code:
  1. Open a private window and go to `/user/login`.
  2. Give the user name `<shortcode>_admin` and the code as the password.
  3. Make a new set of codes after each use.
- If password sign-in is turned off, use `/user/login/recovery` instead. The sign-in page does not link to it. `/-/admin/auths` does. Keep that address with the codes.
- During an outage, `Disable SSO sources` on `/-/admin/auths` switches single sign-on off. `Enable SSO sources` switches it on again.
- The setup account does not count as the last administrator. Keep two regular administrators, each with a second factor.
- The setup account needs a second factor too. Set it up at the first code sign-in and keep that authenticator with the codes.

## Why you need a second factor

An administrator account can change everything, so a password alone is not enough. Without a second factor, the administration pages show `Two-factor authentication required`. The administration API refuses you too.

1. Go to `/user/settings/security`, or press `Enrol now`.
2. Add an authenticator app or a security key.

slithub also asks you to `Confirm access` before administration pages and other sensitive actions, if you have not signed in or confirmed for two hours.

## Accounts

- List of accounts: `/-/admin/users`.
- New account: press `Create User Account`, or go to `/-/admin/users/new`.
- Change an account: `/-/admin/users/{id}/edit`.
  - `Is Administrator` makes the person a site administrator.
  - `Disable Sign-In` stops the person signing in.
  - `Block message` is a text that the blocked person sees.
  - `Is Restricted` marks an external person, who sees less.
  - `Auditor` marks a person who can read everything and change nothing. It cannot be combined with `Is Administrator` or `Is Restricted`.
  - Then press `Update User Account`.
- slithub refuses to remove the last site administrator.

## Invitations and sign-up

Sign-up is closed. Nobody can create an account on their own.

Who may invite:

- A project: its project administrators, at `/{owner}/{repo}/settings/invitations`.
- A group team: group owners, at `/org/{org}/teams/{team}`.
- On that page a team maintainer can only add people who are already members of the group. With an access token a maintainer can also invite, through `/api/v1/orgs/{org}/invitations`. This does not apply to the owners team.

The invite form on a project has `User name or e-mail`, `Role` and `Invite`.

- Only an e-mail invitation sent by a site administrator can create a new account. The person may create one account with the invited address.
- This does not work while single sign-on is enforced for the whole instance, or while password sign-in is off.
- E-mail invitations need outgoing mail. It is off until someone sets it up.
- Invitations that nobody accepts are deleted after 90 days.

## Groups and roles

- All groups: `/-/admin/orgs`.
- Group settings: `/org/{org}/settings`.
- Instance roles: `/-/admin/roles`, button `Create role`.
- Ready-made roles are: `Minimal Access`, `Guest`, `Planner`, `Reporter (Read)`, `Triage`, `Security Manager`, `Developer (Write)`, `Maintain`, `Owner (Admin)`.
- Single sign-on enforcement for one group: `/org/{org}/settings/sso`. Warning: turning it on for a group removes every member without a sign-in provider identity, from the group and from all subgroups below it. Owners and site administrators stay. Turning it off does not bring the removed members back. They get their former teams back only if they rejoin a team within 90 days (standard setting).

## Locked accounts

After 10 wrong passwords an account is locked for 10 minutes. The sign-in page only says that the name or password is wrong. It does not say "locked".

To unlock at once:

1. Go to `/-/admin/users/{id}/edit`.
2. Find `Sign-in lock and e-mail addresses`.
3. Press `Unlock account`. It shows only while the account is locked. In `/-/admin/users`, a locked account has an open-lock button in its row. Pressing it unlocks the account at once.

The two numbers are on `/-/admin/config/settings`, under `Sign-in and two-factor`.

## Security settings

The main page is `/-/admin/config/settings`. It contains, among others:

- `Sign-in and two-factor`, `Access tokens`, `Access token policy` and `Single sign-on`.

### Off by default: outside connections

slithub calls nothing outside itself until you turn a switch on. There is one switch per kind of connection.

| Switch | Allows |
|---|---|
| `egress.webhook_enabled` | webhooks |
| `egress.migration_enabled` | importers |
| `egress.git_enabled` | fetching and pushing for imports and mirrors |
| `egress.lfs_enabled` | large files for mirrors |
| `egress.openid_enabled` | OpenID sign-in |
| `egress.oauth2_enabled` | OAuth2 and OpenID Connect sign-in |
| `egress.ldap_enabled` | LDAP sign-in and sync |
| `egress.smtp_enabled` | sign-in checked by a mail server |
| `egress.mailer_enabled` | outgoing mail |
| `egress.avatar_enabled` | profile pictures from a sign-in provider |
| `egress.packages_enabled` | package forwarding |
| `egress.siem_enabled` | sending the audit log to another system |
| `egress.logforward_enabled` | sending application logs to another system |
| `egress.backup_enabled` | sending backups to a remote store |

- The switches have no page. You set them with the administration API: `/api/v1/admin/limits/{switch name}`.
- Send PUT with the body `{"value": true}`. `{"value": false}` turns it off. Opening the address in a browser does not work.
- Make a token as in "Audit log check", but set `admin` to `Read and Write`. Delete it afterwards. Example:
  `curl -X PUT -H "Authorization: token <your token>" -H "Content-Type: application/json" -d '{"value": true}' https://slithub.example.com/api/v1/admin/limits/egress.mailer_enabled`
- Many destinations also need an entry in an allow list in the server settings.

### Off by default: secret scan of pushes

1. Open `/{owner}/{repo}/security`.
2. Tick `Secret scanning of pushed files`.
3. Press `Save`.

The scan records alerts. It does not refuse the push. A push rule can refuse it: `/{owner}/{repo}/settings/push_rules`.

### Off by default: address limits

- No address list exists at first, so people can connect from any address.
- Instance list: `/-/admin/ip_allowlist`, titled `Instance IP allow list`.
- Group list: `/org/{org}/settings/ip_allowlist`.
- The instance list only adds addresses to group lists. It does not restrict a group that has no list.
- Site administrators are refused outside a group list too, except on the list page and the group settings page.
- Check `Your address as the server sees it` on the list page first.
- A wrong list locks people out. Before you enter the first range:
  - The shipped compose file already trusts one proxy on the same server. `Your address as the server sees it` must show your own address. With two proxies in a row, set `GITEA__security__REVERSE_PROXY_LIMIT=2` in `app.env` and add the range of the outer proxy to `GITEA__security__REVERSE_PROXY_TRUSTED_PROXIES` in `docker-compose.yml`.
  - Enter the runner networks and company ranges in the instance list before the first group range.

## Sign-in providers

- Go to `/-/admin/auths` and press `Add Authentication Source`.
- Turn on the matching outside connection switch. For OAuth2 and OpenID Connect, slithub does not refuse internal network addresses for these providers, so enter only provider addresses you trust. Only site administrators that you trust with access to the internal network should add sources.
- SAML is one of the source types on the same page. It can also be added on the server with the `gitea` command.
- A new OAuth2 or SAML source creates no accounts until two things are on: the server setting `ENABLE_AUTO_REGISTRATION` and the box `Create an account at first sign-in through this provider` on the source.
- Keep the recovery codes ready before you rely on single sign-on.

## Tokens and keys

- New access tokens need an expiry date. The longest life for a personal token is 365 days.
- New SSH keys need an expiry date too. The longest life is 365 days.
- Token settings: `/-/admin/config/settings`, under `Access tokens`.
- All tokens and keys: `/-/admin/credentials`. Press `Revoke` on a token. To remove one SSH key, press `Delete` in its row.
- Warning: `Delete in bulk` deletes access tokens and SSH keys for good. With `All users` ticked it deletes those of every person, yours included.
- Accounts for programs: `/-/admin/service_accounts`.
- Emergency: tick `Disable authentication with all access tokens` under `Access token policy`. Press `Save token policy`. Every token then stops working. Undo it in the browser; tokens cannot undo it.

## Audit log, notices and alerts

- Audit log: `/-/admin/monitor/audit_logs`, titled `Audit Log`. Use `Export CSV` or `Export JSON`.
- To check the log for changes, see "Audit log check" below.
- Notices and alerts: `/-/admin/notices`, titled `System Notices`. Alerts are also mailed when outgoing mail is on.
- Alerts you may see:
  - `Free disk space of the data volume is below the threshold`.
  - `Audit events could not be written`.
  - `The audit chain verification found a break`.
  - `No nightly backup has succeeded within the allowed hours`.
  - `Outbound calls were refused by the egress switches`.
- Application logs: `/-/admin/slithub/logs`.

### Audit log check

This check does not work in a browser: the answer is "token is required".

1. At `/user/settings/applications`, under `Generate New Token`, fill `Token Name` and `Expires on`, set `admin` to `Read`, press `Generate Token`. Copy the token; it is shown once.
2. In Git Bash: `curl -H "Authorization: token <your token>" https://slithub.example.com/api/v1/admin/audit/verify`
3. `"ok":true` must be in the answer. If it says `"ok":false`, change nothing and do not repair database rows. [Restore a backup to a test copy](../README.md#test-a-restore) and run the check there, to find when the change happened.
4. Delete the token.

The check finds ordinary changes to the log. A person with the database and the secret key can rebuild the chain.
After a restore the check can report a fault although nobody tampered with the log.

## Built-in backup and remote target

- Page: `/-/admin/backup`, titled `Built-in backup`.
- It has no schedule until you set `Schedule (cron)`. `Keep time` is 7 days if empty.
- `Back up now` makes one at once. `History` shows the results.
- Set a separate `Backup volume`, or the copy is lost with the data. [README](../README.md#scheduled-backups) shows how.
- Without a `Schedule (cron)` the alert `No nightly backup has succeeded within the allowed hours` never fires, or ends by itself 14 days after the last command-line backup. Do the weekly check anyway.
- `Remote target` shows whether backups are also sent to a remote store.
- The target is set in the server settings, not on the page. It also needs the switch `egress.backup_enabled`. With a target set and the switch off, every built-in backup is marked failed.
- Backups are not encrypted by slithub and contain every secret. Protect the remote store.

## Restore and update

- Restore and update only by the steps in [README](../README.md). A restore deletes the present data first, and access you removed since the backup comes back.
- Take a backup before every update. Backups contain every secret. Protect them.
- Going back to an older version needs the backup too. The old version refuses the newer database.

## Large file storage

- Git LFS keeps large files. The shipped setting allows up to 1 GB per file.
- A project: `/{owner}/{repo}/settings`, box `Enable Git LFS (large file storage) for this repository`. It is on by default.
- A group: `/org/{org}/settings`. A group can also stop its projects from changing the choice.
- The server setting must be on too, or the boxes are hidden.
- A proxy in front of slithub can set a lower upload limit. If a large file fails, raise the upload limit and the timeout of the proxy.

## Certificates

- slithub serves plain HTTP behind your proxy. The proxy has the public certificate.
- `/-/admin/tls`, titled `TLS certificates`, is for a certificate of slithub itself.
- With plain HTTP, the page says that the certificate belongs to what is in front of slithub.
- A wrong certificate installed there makes browsers refuse the site.

## What not to do

- Never run `docker compose down -v`. It deletes the database and all projects.
- Restore only by the steps in [README](../README.md#restore). Do not add a read-only mount below `/data`: a restore with `--force` would delete the data and then stop.
- Do not turn off the second factor requirement, except to recover access.
- Do not change the server's secret key. After a change, the audit log check reports a fault for older events, and stored secrets are lost.

## Routine

| When | Do this | Where |
|---|---|---|
| Every day | Read new notices and alerts | `/-/admin/notices` |
| Every week | Check the newest backup | `/-/admin/backup`, `History` |
| Every week | Check for security updates of slithub and Gitea | The slithub repository and the [Gitea releases](https://github.com/go-gitea/gitea/releases) |
| Every week | Look for locked (open-lock icon) or unexpected accounts | `/-/admin/users` |
| Every month | Run the audit log check | "Audit log check" above |
| Every month | Review administrators, tokens and keys | `/-/admin/users`, `/-/admin/credentials` |
| Every month | Run the self check | `/-/admin/self_check` |
| Every three months, and after each update | Test a restore on a test copy | [README](../README.md#test-a-restore) |
| After each update | Check sign-in, a clone and the audit log | [README](../README.md#update) |
