# mailcow-gatekeeper

A companion container for [mailcow](https://mailcow.email) that stops your server from
repeatedly sending mail to external addresses that do not exist.

Some users keep mailing addresses that bounce with "user unknown" every time. Each attempt
tells the receiving servers that you send to invalid recipients, and your sending reputation
drops. mailcow-gatekeeper watches postfix's log for those bounces.
When one comes from a sender you chose to watch, it lists the failed recipient. From then
on, mail to that address never leaves your server: depending on who sends it, it is
silently discarded or refused at once with an error.

## How it works

1. It follows the `postfix-mailcow` container's log through the Docker API.
2. It remembers which queue IDs belong to mail from a watched sender (envelope sender or SASL
   login).
3. When a remote server bounces one of those messages because the recipient does not exist,
   it lists the recipient, for as long as the policy says for that sender.
4. It writes postfix access maps to `data/conf/postfix/`, runs `postmap` and `postfix reload`
   inside the postfix container.
5. When anyone on the server sends to a listed recipient, postfix looks up the sender's
   action (`discard` or `error`) and applies it before the message is accepted.
6. Entries expire, so an address that is later created starts receiving mail again.

A bounce counts as "recipient does not exist" when:

- its status code is `5.1.1` or `5.1.10`, or
- the remote reply says so (`user unknown`, `no such user`, `does not exist`,
  `invalid mailbox`, `mailbox unavailable`, Microsoft 365's
  `Recipient address rejected: Access denied`). Replies with a `5.7.x` code (spam, policy,
  blocklists) or a code about the sender's own address (`5.1.7`, `5.1.8`) never count.

Safety rules:

- Recipients in any of your mailcow domains or alias domains (read from mailcow's database)
  are never listed.
- Only bounces from remote SMTP delivery count, never local delivery to Dovecot.
- Addresses in `invalid_recipients.never_list` are never listed.

> [!NOTE]
> The list of recipients is global. Watched senders decide who gets **listed**, but once an
> address is listed, mail to it from **any** sender on the server is stopped. The `actions`
> rules only choose how: discarded or refused.

## Requirements

- mailcow-dockerized (any recent version)
- Docker Compose v2

## Installation

All paths below are relative to your mailcow directory, usually `/opt/mailcow-dockerized`.

### 1. Create the access maps

Postfix defers all mail while a configured map file is missing, so create empty ones first:

```sh
for f in gk_senders gk_discard_rcpt gk_error_rcpt gk_default_rcpt; do
  touch data/conf/postfix/$f
  docker compose exec postfix-mailcow postmap /opt/postfix/conf/$f
done
```

### 2. Tell postfix to use them

Get mailcow's current recipient restrictions, and check whether the submission services
override them:

```sh
docker compose exec postfix-mailcow postconf -h smtpd_recipient_restrictions
docker compose exec postfix-mailcow postconf -P submission/inet/smtpd_recipient_restrictions
docker compose exec postfix-mailcow postconf -P smtps/inet/smtpd_recipient_restrictions
```

In `data/conf/postfix/extra.cf` (create it if needed), add the lines below. Put the two
checks **in front of** the value printed by the first command, so they run first:

```
# --- mailcow-gatekeeper ---
smtpd_restriction_classes = gk_discard, gk_error
gk_discard = check_recipient_access hash:/opt/postfix/conf/gk_discard_rcpt
gk_error = check_recipient_access hash:/opt/postfix/conf/gk_error_rcpt

smtpd_recipient_restrictions =
    check_sender_access hash:/opt/postfix/conf/gk_senders,
    check_recipient_access hash:/opt/postfix/conf/gk_default_rcpt,
    <value printed by the first command>
```

`check_sender_access` sends senders that have a rule to their class. Postfix tries the full
address before the domain, so a mailbox rule beats its domain's. Everyone else reaches the
`gk_default_rcpt` check, which holds the default action. A recipient that is not listed
passes through to mailcow's own restrictions unchanged.

If the `-P` commands printed a value, the submission service overrides the setting in
`master.cf`, and the lines above do not apply to it. Add the same two checks in front of that
override, in `data/conf/postfix/master.cf`.

Restart postfix and check the settings:

```sh
docker compose restart postfix-mailcow
docker compose exec postfix-mailcow postconf -h smtpd_recipient_restrictions
docker compose exec postfix-mailcow postconf smtpd_restriction_classes gk_discard gk_error
```

> [!IMPORTANT]
> This line replaces mailcow's own `smtpd_recipient_restrictions`. After a mailcow update,
> repeat the `postconf` commands above. If mailcow's default changed, update your line to
> match.

Unauthenticated relay attempts are refused earlier, by mailcow's `smtpd_relay_restrictions`,
so these checks never accept mail that postfix would not relay.

### 3. Write the policy

```sh
mkdir -p data/conf/extra/mailcow-gatekeeper
cp policy.example.yml data/conf/extra/mailcow-gatekeeper/policy.yml
```

Edit it to list the senders to watch (see [Policy file](#policy-file)).

### 4. Add the container

Copy [`docker-compose.override.yml`](docker-compose.override.yml) into your mailcow directory.
If you already have an override file, merge the `mailcow-gatekeeper` service into it, and
pin `image:` to the release you want (see [Releases](#releases-and-versions)).

`DBNAME`, `DBUSER`, `DBPASS`, `TZ` and `COMPOSE_PROJECT_NAME` come from `mailcow.conf`
automatically.

```sh
docker compose up -d mailcow-gatekeeper
docker compose logs -f mailcow-gatekeeper
```

To try it out first without changing anything, add `DRY_RUN=true`. It then logs what it
would add and writes nothing.

## Policy file

Who is watched, how long recipients stay listed, and what happens to mail sent to them are
set in a YAML file. Its location is `POLICY_FILE`, by default
`data/conf/extra/mailcow-gatekeeper/policy.yml`. A full example with comments is in
[`policy.example.yml`](policy.example.yml):

```yaml
defaults:
  expiration_days: 30        # 0 = forever
  action: discard            # for senders without a rule under `actions`

invalid_recipients:
  never_list: [partner.example, someone@elsewhere.example]

watch:
  - sender: example.com      # a whole domain (and its subdomains)
    expiration_days: 365
    except: [noreply@example.com]
  - sender: ceo@example.org  # a single mailbox; uses defaults.expiration_days

actions:
  - sender: example.com
    action: error
  - sender: boss@example.com
    action: discard
  - sender: unrelated.example  # need not be watched
    action: error

action_templates:
  discard: "Discarded: recipient does not exist (cached)"
  error: "Recipient does not exist (cached)"
```

| Key | Description |
|---|---|
| `defaults.expiration_days` | Days a recipient stays listed when the watched sender that listed it has no `expiration_days`. `0` keeps entries forever. Default `30`. |
| `defaults.action` | `discard` or `error`, for every sender without a rule under `actions`. Default `discard`. |
| `invalid_recipients.never_list` | Domains (subdomains included) and/or addresses that are never listed. Listed entries that match are removed. |
| `watch` | Required, at least one entry. Senders whose bounces list recipients. |
| `watch[].sender` | A domain (also covers its subdomains) or a mailbox. Bounces count for mail whose envelope sender or SASL login matches. |
| `watch[].expiration_days` | Optional. Days recipients listed by this sender stay listed. |
| `watch[].except` | Optional, domains only. Mailboxes of the domain whose bounces never list anyone. |
| `actions[].sender` | A domain or a mailbox, watched or not. |
| `actions[].action` | `discard`: the message is accepted and silently dropped. `error`: it is refused during the SMTP conversation with `550 5.1.1`, so the sender sees the error at once. Your server never contacts the remote one either way. |
| `action_templates.discard`, `.error` | Optional text logged with a discard or sent with the error. |

**Precedence.** When several rules match a sender, the most specific wins: a mailbox, then
its domain, then parent domains, then the defaults. A mailbox listed under `except` is not
watched, but a separate `watch` entry for that mailbox still applies.

**Expiration.** A recipient's expiry date is set by the watched sender that listed it. If
another watched sender with a longer `expiration_days` later hits the same address, the
longer one applies, counted from when the address was first listed.

**Changes** are picked up within `SYNC_INTERVAL_SECONDS`, without a restart. If the edited
file is invalid, the error is logged and the previous policy stays in effect. At startup, an
invalid or missing file stops the container with exit code 2.

## Environment variables

Everything that is not policy is set through the environment. The provided
[`docker-compose.override.yml`](docker-compose.override.yml) lists every variable with its
default value.

| Variable | Default | Description |
|---|---|---|
| `POLICY_FILE` | `/app/state/policy.yml` | The [policy file](#policy-file). |
| `SYNC_INTERVAL_SECONDS` | `60` | How often new entries are written to postfix, expired ones removed, the policy file checked for changes, and state saved. |
| `STARTUP_DELAY_SECONDS` | `60` | At startup, how long to wait before the first interaction with mailcow (Docker API, access maps, postfix). `0` disables the wait. |
| `LOOKBACK_SECONDS` | `3600` | At startup, how much log history before the last processed position is re-read. Messages still in flight are then recognized. |
| `DRY_RUN` | `false` | Only log what would be added; write nothing. |
| `DBNAME`, `DBUSER`, `DBPASS` | from `mailcow.conf` | Used to read mailcow's domains. The password is passed to the MariaDB client through its environment, never its command line. |
| `COMPOSE_PROJECT_NAME` | from `mailcow.conf` | Used to find the postfix and MariaDB containers by their compose labels. |
| `TZ` | from `mailcow.conf` | Time zone for log timestamps and expiry dates. |
| `POSTFIX_CONTAINER`, `MYSQL_CONTAINER` | *(auto)* | Container names, if auto-detection does not fit your setup. |
| `MAP_DIR` | `/etc/postfix` | Directory of the access maps inside this container. |
| `POSTFIX_MAP_DIR` | `/opt/postfix/conf` | The same directory, as the postfix container sees it. |
| `STATE_FILE` | `/app/state/state.json` | Where listed recipients and the log position are kept. |
| `DOCKER_SOCKET` | `/var/run/docker.sock` | Docker socket path inside this container. |
| `HEARTBEAT_FILE` | `/tmp/mailcow-gatekeeper.heartbeat` | File the health check reads. |
| `LOG_LEVEL` | `INFO` | `DEBUG` also logs ignored bounces to local recipients. |

## Operations

**See what is listed.** Each entry records when it was added, when it expires, which sender
listed it and the remote server's reply:

```sh
jq .recipients data/conf/extra/mailcow-gatekeeper/state.json
```

**Check what a sender gets** for a listed recipient:

```sh
docker compose exec postfix-mailcow postmap -q someone@example.com hash:/opt/postfix/conf/gk_senders
```

`gk_discard` or `gk_error` is that sender's rule. No output means the default action applies.

**Remove an address** (for example, it exists now): add it to
`invalid_recipients.never_list` in the policy file. Editing the maps by hand does not work:
the container rewrites them from its state file and policy.

**Restarts and mailcow updates** are handled. The container saves its position in the log
and resumes from there, so bounces logged while it was down are still picked up. When
postfix restarts, it reconnects on its own. If it starts before mailcow (as after a host
reboot, when Docker ignores `depends_on`), it logs `Waiting for mailcow` until MariaDB and
postfix are running, then starts normally. A domain query that keeps failing, for example
because of wrong `DBUSER`/`DBPASS`, is retried the same way and logged as an error.

**Health check.** The image has a built-in Docker health check, shown by
`docker compose ps`. The container is healthy while it follows postfix's log and its last
access map update succeeded. The check runs every 5 minutes, and every 30 seconds during
the first 5 minutes after start. It fails when the service has not confirmed it is working
for 3 × `SYNC_INTERVAL_SECONDS` (at least 2 minutes), for example because postfix is down
or `postmap` keeps failing. After two failed checks the container is marked `unhealthy`. To
see why, run:

```sh
docker compose exec mailcow-gatekeeper python -m mailcow_gatekeeper healthcheck
```

Docker does not restart unhealthy containers by itself. Use your monitoring, or a tool such
as autoheal, if you want that.

**State file.** The list of recipients and the log position are kept in
`data/conf/extra/mailcow-gatekeeper/state.json`, inside your mailcow
directory. If the state file cannot be read, the container stops with an error instead of
starting with an empty list, because an empty list would clear the access maps.

## Security

The container has access to the Docker socket, which is equivalent to root on the host. It
uses the socket to read postfix's log and to run `postmap`, `postfix reload` and one
read-only domain query inside mailcow's containers. It needs no network
(`network_mode: none`). Its only dependency outside the Python standard library is PyYAML,
used with `safe_load`.

## Releases and versions

Versions follow [semantic versioning](https://semver.org) and always have three numbers
(`X.Y.Z`). Images are published to
`ghcr.io/agencianet-digital/mailcow-gatekeeper` for `linux/amd64` and `linux/arm64`:

| Image tag | Points to |
|---|---|
| `X.Y.Z` | that release |
| `latest` | the newest release |

Pin a version (`:2.0.0`) in production.

Releases are automatic. When a pull request is merged into `main` and it changes what goes
into the image (`mailcow_gatekeeper/`, `Dockerfile` or `requirements.txt`), GitHub Actions
runs the tests, publishes the image under the next version, then creates a GitHub release
with that version (`X.Y.Z`, no `v`). The release tags the merge commit, and its notes list
the pull requests merged since the previous release. Changes to anything else (README, examples, tests, LICENSE, dotfiles,
`.github/`) don't make a release.

The next version is the newest tag with the patch number increased (`2.0.0` → `2.0.1`). Add
the label `release:minor` (`2.1.0`) or `release:major` (`3.0.0`) to the pull request before
merging it for a bigger step.

To release by hand, for example after a change that didn't trigger a release, open
**Actions → CI → Run workflow** on `main` and choose which part to increase. A commit that
already has a release tag is not released again.

## Development

```sh
pip install pytest ruff
pytest
ruff check .
```

Changes go through pull requests: tests run and the image is built (not pushed) for every
pull request.

## License

[MIT](LICENSE)
