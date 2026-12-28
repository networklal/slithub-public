# slithub

slithub is an internal Git platform. It is a fork of Gitea v28.3.0. It is not affiliated with Gitea, GitHub or GitLab.

## Folders

| Folder | Content |
|---|---|
| `platform/` | The application source. Its README is the one from Gitea. |
| `deploy/` | Docker Compose file, settings and `setup.sh`. |
| `docs/` | User, command line and administrator guides. |

## What you need

- A Linux server with Docker Engine and Compose v2 (recommended). The installation was tested only with Docker Desktop on Windows. With Docker Desktop, slithub runs only while a user is signed in to Windows.
- Internet access while the image is built (Docker Hub, Alpine packages, npm, Go modules). For a server without it, build on another computer and move both images with `docker save` and `docker load`.
- About 8 GB of memory to build the image (an estimate).
- `bash` and `openssl` for `setup.sh`. On Windows, Git Bash has both.

Run all `docker compose` commands below in `deploy/`. In Git Bash on Windows, run `export MSYS_NO_PATHCONV=1` first, so that paths such as `/data` are not rewritten.

## Install

1. Clone the repository and enter `deploy/`. On Windows, clone into a short path such as `C:\src`, because some file names in `platform/` are very long.

       git clone <repository URL> slithub
       cd slithub/deploy

2. Choose the short name of this installation: `GITEA__slithub__SSO_SHORTCODE` in `app.env`, 3 to 8 letters a-z or digits. The first start creates the setup administrator `<shortcode>_admin` without a password. **You cannot change the short name after the first start.** The examples use `setup`, so the account is `setup_admin`.

3. Write `.env` with the address that people will use. It gets new random secrets.

       bash setup.sh https://slithub.example.com

   Keep a copy of `.env` in a safe place. Do not commit it.

4. Build and start.

       docker compose up -d --build

5. Check the health.

       docker compose ps
       curl http://localhost:3000/api/healthz

6. Create the first administrator. The command prints the password.

       docker compose exec -u git app gitea admin user create --admin --username NAME --email MAIL --random-password

7. Set up the HTTPS proxy (section [HTTPS](#https)) and open `https://slithub.example.com`. The next steps need it.

8. Sign in. You must choose a new password at the first sign-in. Then enrol a second factor. Administration pages do not open without it.

9. Make recovery codes for `setup_admin`. Open `/-/admin/auths`, find the panel "Recovery codes" and download a new set. Store the codes outside this server. To use the account, sign in as `setup_admin` with one unused code in place of the password. Each code works once, and a new set ends the earlier codes. Enrol a second factor for this account too.

10. Set up backups. No backup runs until you set a schedule (section [Backup](#backup)).

## Try it on one computer

    bash setup.sh http://localhost:3000
    docker compose up -d --build

Open http://localhost:3000, then do steps 6, 8 and 9. No proxy is needed. Git over SSH is on port 2222.

`setup.sh` does not overwrite an existing `.env`. To move from a trial to a real address, edit `SLITHUB_DOMAIN` and `SLITHUB_ROOT_URL` in `.env`, remove the line `SLITHUB_COOKIE_SECURE=false` for HTTPS, and run `docker compose up -d`.

## Optional settings in `.env`

| Variable | Default |
|---|---|
| `SLITHUB_HTTP_BIND` | `127.0.0.1` |
| `SLITHUB_HTTP_PORT` | `3000` |
| `SLITHUB_SSH_BIND` | `127.0.0.1` |
| `SLITHUB_SSH_PORT` | `2222` |
| `SLITHUB_SUBNET` | `10.213.29.0/24` (change it if your network uses this range) |
| `COMPOSE_PROJECT_NAME` | `slithub-server`. Set another name only for a second copy: an existing installation would start with empty volumes under a new name. |

Apply a change with `docker compose up -d`. To change the subnet of an existing installation, run `docker compose down` first. Never add `-v`: it deletes the data.

## HTTPS

The web port listens on this computer only. Put a reverse proxy with a certificate in front of it, on the same server, and keep `SLITHUB_HTTP_BIND` at its default. The application trusts the forwarding headers that arrive from the Docker network.

A Caddyfile for [Caddy](https://caddyserver.com/) installed on the server, with your own certificate. Caddy does not limit the upload size by default.

    slithub.example.com {
        tls /etc/caddy/certs/slithub.crt /etc/caddy/certs/slithub.key
        reverse_proxy 127.0.0.1:3000
    }

An nginx example (**not tested**):

    server {
        listen 80;
        server_name slithub.example.com;
        return 301 https://$host$request_uri;
    }

    server {
        listen 443 ssl;
        server_name slithub.example.com;
        ssl_certificate     /etc/nginx/certs/slithub.crt;
        ssl_certificate_key /etc/nginx/certs/slithub.key;

        client_max_body_size 1100m;   # Git LFS files may be up to 1 GiB

        location / {
            proxy_pass http://127.0.0.1:3000;
            proxy_http_version 1.1;
            proxy_set_header Upgrade           $http_upgrade;
            proxy_set_header Connection        $http_connection;
            proxy_set_header Host              $host;
            proxy_set_header X-Real-IP         $remote_addr;
            proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto $scheme;
            proxy_read_timeout 600s;
            proxy_send_timeout 600s;
        }
    }

## SSH for the network

Set `SLITHUB_SSH_BIND` in `.env` to the address of the network card that your users reach, preferably an internal one, and run `docker compose up -d`. On Linux, `ufw` and similar host firewall rules normally do not filter ports that Docker publishes. Limit access to the SSH port (default 2222) on a network firewall or in the `DOCKER-USER` chain.

## Mail

Mail is off. To turn it on:

1. Add these lines to `app.env`, with your relay and sender:

       GITEA__mailer__ENABLED=true
       GITEA__mailer__PROTOCOL=smtp+starttls
       GITEA__mailer__SMTP_ADDR=smtp.example.com
       GITEA__mailer__SMTP_PORT=587
       GITEA__mailer__FROM=<sender address>
       GITEA__service__ENABLE_NOTIFY_MAIL=true

2. Run `docker compose up -d`.
3. Enter the relay account. An editor opens with `USER=` and `PASSWD=` lines. Do not put these two values in `app.env`.

       docker compose exec -it -u git app gitea mail-credentials

4. Allow the outbound mail connection: send `PUT /api/v1/admin/limits/egress.mailer_enabled` with `{"value": true}` and an administrator token.
5. Send a test mail from `/-/admin/config`.

## Backup

**A backup holds every secret of the installation.** Keep it encrypted and readable by few people. Keep `.env` and `app.env` with it.

    mkdir -p ../backups
    docker compose exec -u git app gitea backup -f /data/git/backup.zip
    docker compose cp app:/data/git/backup.zip "../backups/slithub-$(date +%Y%m%d-%H%M%S).zip"
    docker compose exec -u git app rm /data/git/backup.zip

The database is read table by table while the platform runs, so the backup is not one single point in time. Copy the backups to another computer.

The backup does not hold the SSH host keys. Copy them once and protect them like a backup:

    docker compose cp app:/data/ssh ../backups/ssh

### Scheduled backups

The built-in backup has no schedule until you set one at `/-/admin/backup`, field `Schedule (cron)`. Give it its own volume, or its copies are lost with the data. Create `deploy/docker-compose.override.yml`:

    services:
      app:
        volumes:
          - backups:/backups
    volumes:
      backups:

Run the two commands below, then set `Backup volume` on the page to `/backups`.

    docker compose up -d
    docker compose exec app chown git:git /backups

This volume is still on the same server. Copy it to another computer regularly, for example with these two commands:

    mkdir -p ../backups/scheduled
    docker compose cp app:/backups/. ../backups/scheduled

`gitea restore` also accepts the folder of one such backup in place of a `.zip` file (see [Restore](#restore)).

## Restore

**A restore with `--force` first deletes all present data: every database table and the data directories.** Make a backup of the present state first and copy it out. A restore needs the same slithub version as the backup.

`.env` must hold the keys of the installation that made the backup, because the values in `.env` are written into the configuration at each start. On a new server, copy that `.env` and `app.env` to `deploy/`, start once with `docker compose up -d --build`, then restore.

`<FILE TO RESTORE>` is the backup that you want to get back. It is not the copy that you just made of the present state.

Run one command at a time. If one fails, do not start the application.

    docker compose stop app
    docker compose cp "../backups/<FILE TO RESTORE>.zip" app:/data/git/backup.zip
    docker compose run --rm --entrypoint sh app -c 'chown git:git /data/git/backup.zip && chmod 600 /data/git/backup.zip'
    docker compose run --rm -u git app gitea restore -f /data/git/backup.zip --force
    docker compose run --rm -u git app gitea admin regenerate keys
    docker compose up -d
    docker compose exec -u git app rm /data/git/backup.zip

A scheduled backup is a folder, not a `.zip` file. Its name is its date and time in UTC, such as `20260101-020000`. The commands below have **not been tested**. As above, run one command at a time and, if one fails, do not start the application. The folder to copy is the one that holds `manifest.json`. `<FOLDER TO RESTORE>` is one such folder in your copy of the backup volume. The second command fails if `/data/git/backup` is left from an earlier try. Then check it and delete it first.

    docker compose stop app
    docker compose run --rm --entrypoint sh app -c 'test ! -e /data/git/backup'
    docker compose cp "../backups/scheduled/<FOLDER TO RESTORE>" app:/data/git/backup
    docker compose run --rm --entrypoint sh app -c 'chown -R git:git /data/git/backup && chmod -R go-rwx /data/git/backup'
    docker compose run --rm -u git app gitea restore -f /data/git/backup --force
    docker compose run --rm -u git app gitea admin regenerate keys
    docker compose up -d
    docker compose exec -u git app rm -r /data/git/backup

On a new server, put the SSH host keys back before `docker compose up -d`, or SSH users see a changed host key: `docker compose cp ../backups/ssh/. app:/data/ssh`.

The restore output ends with a line that says `config/app.ini and the secrets sources of the archive are not installed`. With `.env` and `app.env` in place you can ignore this line and the `secrets source:` lines. After a restore, the log warns that one backup run was marked failed. This is the run that was still open when the backup was made.

The restored data is as old as the backup. Repeat every access removal, token deletion and data erasure that was made after it. The restore also clears the schedule and folder of the built-in backup, if you had set them.

## Test a restore

A test copy holds the real data and the real settings. It must not send mail, call webhooks or push to mirrors. These steps put it on a Docker network with no way to other computers, so you check it from the command line and not in a browser. You can do this on the server of the real installation, if you make the name check.

1. Clone the same version into a second folder, for example `slithub-test`, and enter its `deploy/`.
2. Copy `.env` and `app.env` of the real installation there. Copy your backup file into the `backups/` folder of the second copy (make the folder next to `deploy/`). Add these lines to the copied `.env`:

       COMPOSE_PROJECT_NAME=slithub-test
       SLITHUB_SUBNET=10.213.30.0/24
       SLITHUB_HTTP_PORT=3100
       SLITHUB_SSH_PORT=2322

3. Create `docker-compose.override.yml` there:

       networks:
         default:
           internal: true

4. Check the name. The first command must print `name: slithub-test`. The second must list no container. **If not, stop: the next commands would act on the real installation.**

       docker compose config | grep '^name:'
       docker compose ps -a

5. Run `docker compose up -d`. On the server of the real installation, never add `--build`: it replaces the image that the real installation uses. On another computer, add `--build`.
6. Run the commands of [Restore](#restore) with your backup file.
7. Check that the application is healthy, that your accounts are listed and that the repositories are intact:

       docker compose ps
       docker compose exec -u git app gitea admin user list
       docker compose exec -u git app sh -c 'for r in /data/git/repositories/*/*.git; do [ ! -d "$r" ] || git -C "$r" fsck || exit 1; done'

   The test copy publishes no port. For the [audit log check](docs/administrator-guide.md#audit-log-check), call it inside the container, with a token that you made before the backup:

       docker compose exec app curl -H "Authorization: token <your token>" http://localhost:3000/api/v1/admin/audit/verify

8. Make the name check of step 4 again (the first command), then run `docker compose down -v` and delete the folder. It holds the keys.

## Update

The site is down from step 2 until step 6, which includes the image build. The `git` commands, `docker compose build --pull` and `docker compose pull db` in this section have not been tested.

1. Tell your users. Note the present version and keep the present settings:

       git rev-parse HEAD
       mkdir -p ../backups
       cp app.env ../backups/app.env.before-update

2. Stop the application, so that nothing is written after the backup:

       docker compose stop app

3. Back up and copy out:

       docker compose run --rm -u git app gitea backup -f /data/git/backup.zip
       docker compose cp app:/data/git/backup.zip "../backups/slithub-before-update-$(date +%Y%m%d-%H%M%S).zip"
       docker compose run --rm -u git app rm /data/git/backup.zip

4. Keep the present image, because a backup can be restored only with the version that made it:

       docker image tag slithub/server:28.3.0 slithub/server:before-update

5. Get the new source. If you changed `app.env`, run `git stash` before and `git stash pop` after:

       git pull

6. Build with fresh base images and packages, then start:

       docker compose build --pull --no-cache
       docker compose pull db
       docker compose up -d

7. Check the health, sign in, clone a repository and run the [audit log check](docs/administrator-guide.md#audit-log-check).

If the build fails, `docker compose start app` starts the old version again.

A database that was upgraded cannot be used by an older version. To go back after the new version has started, you need the old source, the old `app.env`, the old image and the backup (not tested):

    docker compose stop app
    git checkout app.env
    git checkout <commit of step 1>
    cp ../backups/app.env.before-update app.env
    docker image tag slithub/server:before-update slithub/server:28.3.0

Then restore the backup of step 3 by the [Restore](#restore) steps. Do not add `--build`. A setting that only the new `app.env` added stays in `/data/gitea/conf/app.ini`; remove it there by hand. Before the next update, switch back to your branch.

## Known limits

- The acceptance tests of the original project are not part of this copy.
- Comments and messages contain codes such as BR-..., A-..., LR-... and contract numbers. They refer to records of the original project that are not part of this copy. You can ignore them.
- The image is built with the version string `28.3.0+slithub`.
- The page `/-/docs` in the application is a help page. Its install, upgrade and rollback commands were not tested with this deployment. Use the steps in this README.
- The audit record of the shutdown itself is not written when the application is stopped. The log then shows `Error writing audit event action=system:shutdown`.
- The log warns at each start that disk and backup encryption are `unattested`. After you checked the encryption, send `PUT /api/v1/admin/limits/storage.disk_encryption` with `{"value": "luks"}` or `{"value": "bitlocker"}` and an administrator token, and the same for `storage.backup_encryption`.
- A deleted repository is kept for 30 days and its name stays taken. Site administration, Repositories, `Deleted repositories` has `Delete permanently`.
- `deploy/` works only with `platform/Dockerfile`. `Dockerfile.rootless` is not tested.
- The build pins some Alpine package versions. If it stops with `breaks: world[...]`, change the pin in `platform/Dockerfile`.

## Security

Report a security problem of slithub through the private security advisory form of this repository (tab `Security`, `Report a vulnerability`). Do not send it to the Gitea project, even where `platform/SECURITY.md` or an error page names it.

## Development

Go and web tests are in `platform/`. Follow [platform/CONTRIBUTING.md](platform/CONTRIBUTING.md), which comes from Gitea.

## Licence

MIT. See [LICENSE](LICENSE) and [platform/LICENSE](platform/LICENSE).
