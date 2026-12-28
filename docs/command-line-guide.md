# slithub from the command line

For engineers who know `gh` or `glab`. Site: `https://slithub.example.com` (this address is an example; use the address of your site).
Commands are PowerShell (Windows) unless marked `bash` (macOS, Linux). Replace `OWNER`, `REPO`, `YOU` (your slithub user name), `TAG` and `NUMBER`.
`NUMBER` is the number of a pull request or issue: `tea pr create` prints it as `#2`, the API returns it as `"number"`.

Tried on a test copy of the site over `http://localhost`, on Windows with PowerShell 5.1 and Git Bash. **Not tried: macOS, Linux, the public address, downloading tea, typing at a prompt, the browser sign-in, and the Initialize Repository checkbox.**

## 1. In two minutes
1. You need a repository with a `main` branch ([user guide, section 3](user-guide.md#3-organizations-groups-and-repositories); a new empty repository has none; for a new one, tick **Initialize Repository** when you create it).
2. On the site: your picture, **Settings**, **Applications** (`/user/settings/applications`), **Generate New Token** (name and expiry date: [user guide, section 2](user-guide.md#access-token-usersettingsapplications); scopes: section 2 below). Copy it.
3. Windows: store the token for Git before the first clone. The `Token` prompt hides what you paste.
```powershell
$env:SLITHUB_URL = 'https://slithub.example.com'
$env:SLITHUB_TOKEN = [Net.NetworkCredential]::new('', (Read-Host 'Token' -AsSecureString)).Password
"protocol=https`nhost=slithub.example.com`nusername=YOU`npassword=$env:SLITHUB_TOKEN`n`n" | git credential approve
```
4. Clone. macOS and Linux: when Git asks, enter your username, and the token as the password. Windows: if a browser page opens instead, Git Credential Manager offers its own sign-in (not tried).
```powershell
git clone https://slithub.example.com/OWNER/REPO.git
cd REPO
git switch -c my-branch
```
Change your files, then:
```powershell
git add .
git commit -m "What I changed"
git push -u origin my-branch
```
5. Open the link that the push prints (`.../pulls/new/my-branch`), or use section 3 or 4.

## 2. Git over HTTPS with a token
Scopes to choose on the token page:

| Scope | Level | Needed for |
|-------|-------|------------|
| repository | Read and Write | clone, push, pull requests, releases. Git alone needs only this |
| issue | Read and Write | issues and comments |
| user | Read | `tea` sign-in. Without it: `required=[read:user], token scope=write:repository` |
| organization | Read | optional: listing organizations. No command in this guide needs it |

Store the token with a credential manager. Never put it in a URL or a file in the repository.
- Windows: Git for Windows sets the credential manager at install. If `git config credential.helper` prints nothing, run `git config --global credential.helper manager` before section 1.
- macOS: `git config --global credential.helper osxkeychain`. Linux: `libsecret` if installed, else `cache` (not tried).
- Forget a stored token (for example after you replace it). If you used `--git-credentials`, remove that Git setting first (section 4). On Windows this removes one entry for the site, whatever its user name; check with `cmdkey /list`. In `bash`: `printf 'protocol=https\nhost=slithub.example.com\n\n' | git credential reject`. PowerShell:
```powershell
"protocol=https`nhost=slithub.example.com`n`n" | git credential reject
```
Sections 3 to 5 use the token in a variable for this window only. PowerShell: the first two lines of the block in section 1. macOS and Linux (paste the token when the cursor waits, press Enter; nothing is shown):
```bash
export SLITHUB_URL=https://slithub.example.com
read -rs SLITHUB_TOKEN; export SLITHUB_TOKEN
```
- With a second factor on your account, Git refuses your password (`remote: Failed to authenticate user`). The token works.
- SSH works only when the administrator has opened the SSH port.
- A new file of 100 MB or more is refused. A proxy in front of slithub can set a lower upload limit. See [user guide, section 5](user-guide.md#5-size-limits).

## 3. A pull request with plain Git
No branch on the server is needed:
```powershell
git push origin HEAD:refs/for/main -o topic=my-change -o "title=My change" -o "description=What it does and why"
```
- `main` is the target branch. `topic` names the pull request. Without it: `(topic-branch is not set)`.
- To update it, commit and run the same command. It adds to the same pull request.
- After `commit --amend` or a rebase the push is refused: `(request `force-push` push option)`. Then run:
```powershell
git push origin HEAD:refs/for/main -o topic=my-change -o force-push=true
```

## 4. tea, the command line tool of Gitea
### Get it
Version 0.16.0, from `https://dl.gitea.com/tea/0.16.0/` or `https://gitea.com/gitea/tea/releases`.

| File | SHA-256 |
|------|---------|
| `tea-0.16.0-windows-amd64.exe` | `3f42442c77ed8fee218186376cb2bfdfc52a4d2d5ecbf08c5552a290d3d08fdd` |
| `tea-0.16.0-darwin-arm64` | `f7f70f57dac1616d17edc0d010469648222642bf3462e09c05bca26b38f3dfdb` |
| `tea-0.16.0-darwin-amd64` | `792fd7866a79ebb74d6cdbc01af0d8263e1814a0354911cf1e210fbec16f5bfb` |
| `tea-0.16.0-linux-amd64` | `9c142c8a0b31485eea2387031c1c404f12b7141075eb4ffbd7ced49441590636` |
| `tea-0.16.0-linux-arm64` | `0e14a036322eeb1fc55e266acafeb8490e523ed99f9232034ae74861e2339879` |

Rename it to `tea.exe` (or `tea`, then `chmod +x tea`) and put it in a folder on your `PATH`. Check it:
```powershell
(Get-FileHash (Get-Command tea).Source -Algorithm SHA256).Hash.ToLower()
```
```bash
sha256sum "$(command -v tea)"
```
On macOS use `shasum -a 256` in place of `sha256sum`. The Windows file has no signature, so Windows may warn. Run it only if the checksum matches.

### Sign in
```powershell
$env:GITEA_SERVER_URL = $env:SLITHUB_URL
$env:GITEA_SERVER_TOKEN = $env:SLITHUB_TOKEN
tea login add --name slithub
tea whoami
```
```bash
export GITEA_SERVER_URL="$SLITHUB_URL" GITEA_SERVER_TOKEN="$SLITHUB_TOKEN"
tea login add --name slithub
```
- `tea` saves the token **as plain text** in its `tea/config.yml` (seen on Windows). `tea logout slithub` removes it.
- To save nothing, skip `login add` and set `GITEA_INSTANCE_URL` and `GITEA_TOKEN` (tried with `tea whoami` only).
- To let `git` use this token too, run `tea logout slithub`, then `tea login add --name slithub --git-credentials`. (For a replaced token, also run `tea logout slithub` before the new `tea login add`.) `tea logout` leaves that Git setting behind, and then Git fails with `Error: no login found for host`. Remove it with:
```powershell
git config --global --remove-section credential.https://slithub.example.com
```

### Daily work
Run these inside your clone. A successful merge prints nothing. You, the author (merge after the review):
```powershell
git push -u origin my-branch
tea pr create --title "My change" --description "Why"
tea pr list
tea pr merge --style squash NUMBER
```
The reviewer (another person; nobody can approve or reject their own pull request):
```powershell
tea pr checkout -b NUMBER
tea pr approve NUMBER "Good"
```
Or ask for changes instead: `tea pr reject NUMBER "Please add a test"`.

### gh commands in tea
If `tea clone` tries SSH, use `git clone` with the HTTPS address. For `glab`, `mr` is roughly `pr`; its commands were not checked.

| gh | tea |
|--------------------------|-----|
| `gh auth login` / `status` / `logout` | `tea login add --name slithub` / `tea whoami` / `tea logout slithub` |
| `gh repo clone OWNER/REPO` | `tea clone OWNER/REPO` |
| `gh repo list` | `tea repo list` |
| `gh pr create` / `list` / `view NUMBER` | `tea pr create --title "..."` / `tea pr list` / `tea pr NUMBER` |
| `gh pr checkout NUMBER` | `tea pr checkout -b NUMBER` (without `-b`: detached HEAD) |
| `gh pr review NUMBER --approve` | `tea pr approve NUMBER "Good"` |
| `gh pr review NUMBER --request-changes` | `tea pr reject NUMBER "reason"` |
| `gh pr comment NUMBER` | `tea comment NUMBER "text"` |
| `gh pr merge NUMBER --squash` | `tea pr merge --style squash NUMBER` |
| `gh pr close` / `reopen` | `tea pr close NUMBER` / `tea pr reopen NUMBER` |
| `gh issue create` / `list` | `tea issue create --title "..."` / `tea issue list` |
| `gh issue close` / `reopen` | `tea issue close NUMBER` / `tea issue reopen NUMBER` |
| `gh release create TAG file` | `tea release create --tag TAG --target main --title TAG --note "..." --asset file` |
| `gh release list` | `tea release list` |
| `gh api` | `tea api 'repos/{owner}/{repo}/pulls'` (keep the quotes in PowerShell) |

## 5. REST API with curl
The API description is at `/api/swagger` (machine readable: `/swagger.v1.json`).
```powershell
$api = "$env:SLITHUB_URL/api/v1/repos/OWNER/REPO/pulls"
$auth = "Authorization: token $env:SLITHUB_TOKEN"
'{"title":"My change","head":"my-branch","base":"main"}' | curl.exe -sS -H $auth -H "Content-Type: application/json" --data-binary "@-" $api
curl.exe -sS -H $auth "${api}?state=open"
'{"Do":"merge"}' | curl.exe -sS -i -H $auth -H "Content-Type: application/json" --data-binary "@-" "$api/NUMBER/merge"
```
```bash
api="$SLITHUB_URL/api/v1/repos/OWNER/REPO/pulls"; auth="Authorization: token $SLITHUB_TOKEN"
curl -sS -H "$auth" -H "Content-Type: application/json" -d '{"title":"My change","head":"my-branch","base":"main"}' "$api"
curl -sS -H "$auth" "$api?state=open"
curl -sS -i -H "$auth" -H "Content-Type: application/json" -d '{"Do":"merge"}' "$api/NUMBER/merge"
```
A merge answers `200` with no body. To be safe, use plain English letters in JSON piped from PowerShell 5.1.

## 6. What does not work or differs
**gh and glab do not work with slithub.** They speak other APIs.
- `gh` with no login at all: `To get started with GitHub CLI, please run:  gh auth login`. With a github.com login the message differs (not tried).
- With `GH_HOST` set, `gh` calls `/api/v3` and `/api/graphql`. `/api/v3` does not exist (`404`), and `/api/graphql` is slithub's own interface, not GitHub's.
- `glab` was not tried. The GitLab API path `/api/v4/user` is `404`.

**Read access only.** On the web page press **Fork**, push to your copy and open the pull request from there ([user guide](user-guide.md)).

**Subgroups.** The web and Git use the path (`team/web/site`). The API and `tea` use an internal name such as `sg-7`.
- `git clone https://slithub.example.com/team/web/site.git` works, and so does `refs/for/main`.
- `tea` inside that clone says `Error: not found`. Add `--repo sg-7/site` to each command: `tea pr list --repo sg-7/site`, `tea pr create --repo sg-7/site --head my-branch --base main --title "My change"`.
- Clone with `tea clone sg-7/site`. The clone URL still has the path, so `--repo` is still needed.
- Find the internal name (first column; the first 50 repositories only; not those you reach only through a parent organization or because they are Internal or Public; PowerShell only):
```powershell
(curl.exe -sS -H "Authorization: token $env:SLITHUB_TOKEN" "$env:SLITHUB_URL/api/v1/user/repos?limit=50" | ConvertFrom-Json) | ForEach-Object { "$($_.full_name)  $($_.clone_url)" }
```

**Merging**

| You see | Meaning |
|---------|---------|
| API `405 Please try again later` | Not mergeable now: seen with a conflict. It can also appear while slithub still checks a new pull request. Wait a moment; if it stays, look for conflicts |
| tea `it has conflicting files or is otherwise not mergeable` | Conflict: merge or rebase the target branch into yours, then push |
| tea `the server refused the merge; check required status checks, ...` | A branch rule. tea hides the reason; the API or the web page shows it |
| API `Not all required status checks successful` | A required check is missing or failed |
| API `Does not have enough approvals` | A required approval is missing |
| `git push`: `Not allowed to push to protected branch main: open a pull request to change it` | Push a branch and open a pull request |

**Other messages**

| You see | Do this |
|---------|---------|
| `approve your own pull is not allowed` | Another person must approve |
| `pull review requires an interactive terminal` | Use `tea pr approve` or `tea pr reject` in scripts |
| `can't submit review for a closed or merged PR` | Review before the merge |
| `ref "my-branch" does not exist` (on `tea pr create`) | Push the branch first |
| `pull request already exists for these targets` | Push to the branch; the open pull request updates |
| `required=[write:user]` (on `tea repo create`) | Create the repository on the web |
| Git: `warning: auto-detection of host provider took too long` | Nothing; Git Credential Manager continues (seen over `http`) |
| `NOTE: no login matched this repository, falling back to login 'slithub'` (in a script) | Nothing; it works |
| `NOTE: no login matched this repository. Fall back to login 'slithub'?` (in a terminal, not tried), for example at `tea clone` outside a clone | Answer yes |
