# slithub user guide

slithub keeps the company's code, issues and reviews.
Public address: https://slithub.example.com (this address is an example; use the address of your site)
Paths such as `/user/settings` come after that address. **Bold** words are what the page shows.

Keep company work Private. Never store passwords or keys in slithub.

## 1. Sign in
Your administrator creates your account. You cannot sign up yourself.

With a password, on `/user/login`:
1. Fill in **Username or Email Address** and **Password**.
2. Press **Sign In**.
3. If slithub shows **Update your password**, choose a new one.

With a passkey you already have: on `/user/login`, press **Sign in with a passkey**, if the page shows it.
With the company provider, if it is set up: press **Sign in with** and the provider's name.
Accounts that sign in through a provider may be refused a password or passkey.
Ten wrong passwords in a row lock the account for 10 minutes (standard setting).
The page then only says that the name or password is wrong.
**Forgot password?** works only when your administrator has set up e-mail. If it does not work, ask your administrator.
slithub may show **Confirm access** before a sensitive change. Enter your password or passcode.
If you signed in through a provider, sign out and sign in again instead.

## 2. First settings
Open the menu under your picture, then **Settings**.

### Second factor (`/user/settings/security`)
1. Press **Enroll in Two-Factor Authentication**.
2. Scan the code with an authenticator app.
3. Enter the passcode.
4. Store the single-use recovery key in a safe place. It is shown only once.

On the same page you can type a **Nickname** and press **Add Security Key**. This key also works as the passkey in section 1.
The page warns that losing your security keys means losing access. Set up the authenticator app too, in case you lose the key.

### SSH key (`/user/settings/keys`)
You need this only if you use SSH (section 4).
1. Under **Manage SSH Keys**, press **Add Key**.
2. Fill in **Key Name**.
3. Paste your public key into **Content**. Never paste the private key.
4. Set **Expires on**.
5. Press **Add Key**.

### Access token (`/user/settings/applications`)
Git on your computer uses a token instead of your password.
1. Under **Manage Access Tokens**, open **Generate New Token**.
2. Fill in **Token Name**.
3. Set **Expires on**. The page says how far ahead the date may be (normally 365 days).
4. For **repository**, choose **Read and Write** (or **Read** if you only download).
5. Press **Generate Token**.
6. Copy the token now. It will not be shown again.

When a token expires, Git stops working. Make a new one before that date. If a token may have leaked, delete it on the same page.

## 3. Organizations, groups and repositories
A repository contains one project's files and history. It belongs to you or to an organization. An organization is a group of people and repositories. An organization can contain subgroups.

To create a repository:
1. Press **+** at the top, then **New Repository** (`/repo/create`).
2. Choose who owns it, and a name.
3. Tick **Make repository private** unless everyone should read it.
4. Press **Create Repository**.

To create an organization, use **+**, then **New Organization** (`/org/create`), if you see it. To create a subgroup, open the organization page and press **New subgroup**, if you see it.

Who can read a repository:

| Level | Who can read it |
|-------|-----------------|
| **Private** | People who were given access, the owners of the organization, and slithub administrators and auditors; in a subgroup also the owners, and teams with all repositories, of the organizations above it |
| **Internal** | Every signed-in employee; external users only if they were given access |
| **Public** | Every signed-in employee; external users only if they were given access |

To change the level: repository **Settings**, **Danger Zone**, then **Make private**, **Make internal** or **Make public**. Every change of level erases the stars and watchers.
**Make private** asks you to type the repository's full name. A repository cannot be more open than its organization.

Who can see an organization:
- **Public**: signed-in users; external users only if they are members.
- **Limited (Visible to authenticated users only)**: signed-in users; external users only if they are members.
- **Private (Visible only to organization members)**: members, slithub administrators and auditors; a subgroup can also be seen by the members of the organizations above it.

To give access:
- To one person: repository **Settings**, **Collaborators**.
- To many people: add them to a team at `/org/NAME/teams`. If the team does not have the repository yet,
  open the repository **Settings**, **Collaborators**, and under **Teams** press **Add Team**, if you see it.

## 4. Clone and push
Over HTTPS (use this from your own computer):
1. Open the repository.
2. Press **Code**, choose **HTTPS**, and copy the address.
3. Run `git clone ADDRESS`.
4. When Git asks, enter your username. As the password, enter your token. On Windows, Git may open a browser sign-in page instead; to use your token, first store it ([command line guide, section 1](command-line-guide.md#1-in-two-minutes)).
5. Make your changes, then run `git add`, `git commit` and `git push`.

If you know `gh` or `glab`, see the [command line guide](command-line-guide.md) (token, pull requests, `tea`, REST API).

A new, empty repository has no **Code** menu. Its page shows **HTTPS** and the address.

SSH works only when your administrator has opened the SSH port. Ask your administrator for the address to use.

## 5. Size limits
- A push with a new file of 100 MB or more is refused (standard setting). Use large file storage (LFS).
- From 50 MB, Git shows a warning (standard setting).
- A proxy in front of slithub can set a lower upload limit. This also applies to one large push.
- LFS takes up to 1 GB per file.
- If a large LFS file fails to upload, ask your administrator to raise the limit of the proxy.
  SSH does not help with these files.

To use LFS, run `git lfs install`, then `git lfs track "*.zip"` (your file type). Add `.gitattributes` and the files, commit, and push.

## 6. Issues and boards
To report a problem or a task:
1. Open the repository, then **Issues** (`/OWNER/REPOSITORY/issues`).
2. Press **New Issue**.
3. Write a title and a description.
4. Set **Assignees**, **Labels**, **Milestone** or **Projects** if you may.
5. Press **Create Issue**.

A board is called a project.
1. Open **Projects** (`/OWNER/REPOSITORY/projects`).
2. Press **New Project**, fill in **Title**, and press **Create Project**.
3. Open the project. Add columns with **New Column**.
4. To put an issue on the board, choose the project under **Projects** on the issue page.
   Then drag its card between columns.

Your issues across all repositories are at `/issues`.

## 7. Change requests: from branch to merge
The page calls a change request a **Pull Request**. Search calls it **Merge requests**.

1. Run `git switch -c my-change`.
2. Commit your work.
3. Run `git push -u origin my-change`.
4. Open the repository, then **Pull Requests**, then **New Pull Request**.
5. Choose the target branch and your branch.
6. Press **New Pull Request** again.
7. Write a title and a description.
8. Press **Create Pull Request**.

With read access only, you cannot push a branch. Press **Fork** and push to your copy instead.

Not ready yet? Start the title with `WIP:`. This stops an accidental merge. Push more commits to the same branch to update the request. Your requests across all repositories are at `/pulls`.

### Review
1. Ask people under **Reviewers**.
2. The reviewer opens **Files Changed**.
3. To comment on a line, the reviewer presses **+** beside it, writes, and picks **Add single comment** or **Start review**.
4. To finish, the reviewer presses **Review**, then **Comment**, **Approve** or **Request changes**.

You cannot approve your own request (standard setting).

### Code owners and rules
A file named `CODEOWNERS` (or `docs/CODEOWNERS`) says who owns which files. slithub can ask those people to review and require their approval.

Repository administrators set rules in **Settings**, **Branches**, **Add New Rule**. A rule can:
- refuse direct pushes, or require a number of approvals;
- require status checks to pass;
- **Require approval from code owners**;
- block a request that is behind the target branch.

### Merge and conflicts
The request shows **Ready to merge**, **Merge blocked**, **Merge conflict** or **Checking mergeability**. If it is blocked, read the reason on the page. If there is a conflict:
1. Press **Resolve conflicts**.
2. For each conflict, press **Use ours** (your branch) or **Use theirs** (target branch).
   Or press **Edit inline**, correct the text, remove every conflict marker, and press **Mark as resolved**.
3. Press **Commit merge**.

If the page says it cannot resolve them, follow **Resolve on the command line**. To merge, choose **Create merge commit**, **Create squash commit** or **Rebase, then fast-forward**, if offered.
The first press only opens a form. Check the text, then press the button again.

## 8. Comments and notifications
- Comment under any issue or pull request.
- Write `@username` to call a person.
- Your notifications are at `/notifications`.
- On a repository, press **Watch** to choose what you hear about.
  The button then reads **Watching** or **Ignoring**. After **Participating and mentions** it still reads **Watch**. It reads **Watching** if you created the repository.
- On an issue or request, use **Subscribe** or **Unsubscribe**.

E-mail works only when your administrator has set it up. Without it, check `/notifications` yourself.

## 9. Search
1. Type in the search box at the top (`/-/search`).
2. Choose a scope: **This repository**, **This group** or **Everywhere**.
   **This repository** and **This group** appear only if you start on a repository or organization page.
3. Choose a result type, such as **Code**, **Issues** or **Wikis**.

To search commits everywhere, add `repo:`, `user:` or `org:`.

## 10. Wiki and snippets
Wiki (long documents for one repository):
1. Open the repository, then **Wiki**.
2. Press **Create the First Page**, or **New Page**.
3. Fill in the page title and the text.
4. Press **Save Page**.

Snippets (short pieces of text or code) are at `/-/snippets`.
1. Press **New snippet**. Fill in **Title** and **Content**.
2. Choose **Private (only you)**, **Unlisted (anyone signed in who has the link)** or **Internal (all signed-in employees, listed)**.
3. Press **Create snippet**.

You cannot edit or delete a snippet on the page. Choose **Private (only you)** unless other people may read it. You can set it back to Private later.

## 11. Releases and packages
To publish a version (you need permission to write releases):
1. Open the repository, then **Releases**.
2. Press **New Release**.
3. Fill in **Tag name** and **Release title**.
4. Press **Publish Release**, or **Save Draft**.

Packages are build results that other projects install. If the repository shows a **Packages** tab, the packages linked to it are listed there. If you do not see it, ask your administrator.

## 12. When access is refused
| You see | What it can mean |
|---------|------------------|
| **404 Not Found** or `Repository not found` | The page does not exist, or you are not allowed to see it |
| **You do not have permission to open this page.** | Shown on administration pages: you are not an administrator |
| Git refuses your password | With a second factor on, Git does not accept it. Use a token |
| **404 Not Found** in an organization | It may require a second factor. Set one up (section 2) |
| Git worked before and now fails | Your token or SSH key may have expired |

Check the address and that you are signed in with the right account. Then ask the repository or organization owner for access.

## 13. How to ask for help
Ask your slithub administrator. Send the page address, your steps, the exact message, and the date and time.

Never send your password, token or private key. The **Help** entry in the menu opens outside documentation for the underlying software, not this guide.
