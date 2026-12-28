# Relay on the agent server

The relay listens only on loopback, holds one token per role (never an API key), and forwards to the keyring over the tailnet:

```sh
keyring relay --listen 127.0.0.1:7700 --upstream http://192.0.2.10:7701 --tokens /etc/keyring/tokens
```

`/etc/keyring/tokens` must be a real directory (not a symlink), owned by the relay's user, mode 700, inside a parent that only that user can write (for example root-owned `/etc/keyring`). Each `<role>.token` file must be a regular file owned by that user, mode 600. A call picks its role in the path:

```sh
curl http://127.0.0.1:7700/my-agent/openrouter/api/v1/models
# SDKs: set the base URL to http://127.0.0.1:7700/<role>/openrouter/api/v1 and any placeholder key
curl http://127.0.0.1:7700/_relay/health       # is the keyring reachable?
```

The relay replaces any caller-supplied role token with the role's own. It refuses plain http except to a tailnet or loopback address. When the relay itself answers 502 for a proxied call (including a failed WebSocket handshake), it sets `X-Keyring-Relay-Sent` to tell the caller whether the call could have reached the keyring: `no` (`keyring unreachable ... the call was not sent, so it is safe to retry; calls never fall back to local keys`) only when no attempt ever began writing the request, and `maybe` (`the connection to the keyring ... broke; the call may have been sent, so check before you retry anything that costs money or changes data`) whenever an attempt wrote to the keyring or the keyring's answer broke off or could not be used. A 502 sent by the keyring or an upstream provider passes through unchanged without `X-Keyring-Relay-Sent`, and any incoming `X-Keyring-Relay-Sent` header from the keyring side is stripped; `/_relay/health` answers are unchanged. When the keyring refuses a new TCP connection (for example during a restart), the relay waits and dials again with short pauses for up to 25 seconds before answering 502, stopping at once if the caller disconnects. Only calls without a body (such as `GET`, bodyless `POST`/`DELETE`, and WebSocket upgrades) wait; calls with a body fail at once and say not sent (`X-Keyring-Relay-Sent: no`) so that a caller's own retry can never run twice, and `/_relay/health` does not wait. Calls already running when the keyring stops are not retried: they get up to 20 seconds (writes and other non-GET/HEAD calls) or 5 seconds (plain `GET`/`HEAD` reads, streams, WebSockets and tunnels) to finish, and are then cut. A call cut before its answer began gets the 502 with `X-Keyring-Relay-Sent: maybe`; an answer already under way just breaks off. A call that was still waiting for an OAuth token gets the keyring's own 502 `keyring stopping`, without that header: it never reached the service. Install steps are in `deploy/keyring-relay.service`.

**Reloading tokens without a restart.** Send `SIGHUP` (`systemctl reload keyring-relay`) after adding, changing or removing `<role>.token` files in `--tokens`. The relay re-reads the directory with the same checks as at start; if anything fails (unreadable directory, bad token file, zero tokens), it keeps the previous tokens and logs the refusal without printing any token. On success it logs the role count and the roles added, removed and changed, and subsequent requests use the new map while in-flight requests and open streams or WebSockets stay up. A removed role's new requests are refused, though open streams of a removed role may keep running until they close. Relays older than this release do not support `SIGHUP` reload and need a restart (`systemctl restart keyring-relay`).

A reply that breaks off at the keyring is passed on to the caller as a broken connection, never a clean end, so a cut streamed answer cannot pass for a complete one. This needs a reply whose end is marked (chunks or `Content-Length`, as the keyring sends to HTTP/1.1); a reply that ends when its connection closes cannot be told from a cut one. An HTTP/1.0 caller gets the whole answer at once with its `Content-Length`, or 502 before anything is sent if it breaks off or passes 32 MiB. `HEAD` is answered as is.

## Locking a local account to its own role

On Linux, repeat `--uid-role ACCOUNT=ROLE` to restrict a local Unix account (by user name or numeric UID; UID 0 is refused) to one role on the same port and URLs:

```sh
keyring relay --listen 127.0.0.1:7700 --upstream http://192.0.2.10:7701 --tokens /etc/keyring/tokens \
  --uid-role seat-alpha=alpha --uid-role 1002=beta
```

When at least one `--uid-role` is set, the relay looks up the owner of each accepted client TCP socket once via `NETLINK_SOCK_DIAG` and keeps that identity for the life of the connection (including keep-alive reuse and WebSocket upgrades). A listed account may call only its mapped role; any other role gets `403` without revealing whether that role exists. If the kernel lookup fails, or the socket is not in `ESTABLISHED`, `FIN_WAIT1` or `FIN_WAIT2` with a non-zero inode, every proxied call on that connection fails closed with `403`. `/_relay/health` stays open to all. At startup the relay refuses to start unless `/proc/self/uid_map` is the full identity map (`0 0 4294967295`, initial user namespace), no locked account has a subordinate UID range in `/etc/subuid`, and a loopback `NETLINK_SOCK_DIAG` self-test identifies its own UID.

Limits:
- The relay identifies the account that opened the TCP connection, so any other local proxy or tunnel run by another account and reachable by the locked account bypasses the restriction.
- Other relays on the same host (on another port) need the same `--uid-role` setting or a firewall rule blocking the locked account.
- Accounts not listed in `--uid-role` are not limited.
- The relay must run in the initial user namespace (under systemd, do not set `PrivateUsers=yes`).
- Locked accounts must not have `sudo`, `docker`, subordinate UID ranges, or read access to the token directory. The startup check reads `/etc/subuid`; it refuses to start if a locked account owns a range there, or if a range belongs to an owner that is not a local account. Ranges supplied only by NSS are not seen. A locked account given by number must exist too.

Rollout note: update the systemd unit so `RestrictAddressFamilies` includes `AF_NETLINK` before enabling `--uid-role`, and create the locked Unix accounts first (unknown accounts are refused at startup).

## Signature notices

The keyring sends the owner a notice for every mainnet Bitcoin signature through the channel set in its rules (`notify`, see [Bitcoin](bitcoin.md#signature-notices)). For the **gram** channel the keyring's machine cannot run `herdr`, so a relay on a host that can takes the notices with an optional second listener:

```sh
keyring relay --listen 127.0.0.1:7700 --upstream http://100.111.92.43:7701 --tokens /etc/keyring/tokens \
  --notify-listen 100.106.218.88:7702 --notify-allow 100.111.92.43 \
  --notify-token-file /etc/keyring/notify.token --gram-command /root/.local/bin/herdr
```

- `--notify-listen IP:PORT`: one specific address (no wildcard), normally the relay host's tailnet IP. It serves `POST /notify` only; everything else is 404, other methods 405. It never forwards to the keyring.
- `--notify-allow IP` (repeat): the only source IPs answered (the keyring's tailnet IP); any other gets 403.
- `--notify-token-file FILE`: the notice token, the same value stored on the keyring under `notify.token_key`. Same checks as role token files: a regular file, not a symlink, owned by the relay's user, mode 600. A wrong or missing `Authorization: Bearer` token gets 401 (compared in constant time).
- `--gram-command PATH`: `herdr` looked up in `PATH` (the default) or an absolute path; checked at start.

A notice is a JSON body of at most 4 KiB, `{"text": "..."}` and nothing else (413 over the size, 400 otherwise). Line breaks and tabs become spaces, other control and non-printing characters are dropped; the text must then be 1 to 1000 characters and not start with `-`. The relay then runs `<gram-command> gram send --from keyring <text>` as an argument list, never through a shell, for at most 20 seconds: 204 when it succeeds, 502 when it fails or times out. At most 60 notices run in any minute; more get 429. The keyring writes any refusal to its audit log and never waits on it to sign.

Under systemd, `herdr gram send` talks to the herdr server over its unix socket in the home directory, so the unit's sandbox needs `ProtectHome=read-only` (instead of `yes`), `AF_UNIX` added to `RestrictAddressFamilies`, and `Environment=HOME=/root` (the home of the user running herdr). Without them every notice gets 502.

### Seat approvals

The dashboard uses the same authenticated listener to notify the **seat**, not the owner, when access is approved. To receive these notices, add `--notify-spool /var/lib/keyring-relay` to the relay. The directory must already exist, be owned by the relay user, be private (0700), and have a parent owned by that user and not writable by others. Under systemd use `StateDirectory=keyring-relay` and `StateDirectoryMode=0700`.

On `POST /notify` with `seat`, `approval` and an optional `request_id` instead of `text`, the relay publishes one private (0600) JSON file by atomic rename and returns 204. A separate local sender watches `*.json` (ignore hidden temporary files), delivers `message` to the Gitmoot inbox for `role` so OMP or agy wakes up, and removes the file only after acceptance. Deduplicate request cards by `request_id`; direct grants have no request ID. The relay needs no write access to Gitmoot. Example:

```json
{"role":"editor","request_id":"0123456789abcdef","decision":"approved","time":"2026-12-28T10:00:00Z","message":"Keyring approved request 0123456789abcdef: images."}
```

Seat names start with a lowercase letter or digit and contain only lowercase letters, digits and hyphens. The relay refuses invalid approval notices, returns 501 without a configured outbox and limits approvals separately to 60 per minute. It never forwards them to Gram. Delivery is asynchronous: a failed handoff is logged by the keyring, not retried by the dashboard, and does not undo the grant.

## Relay in a Docker container

A Docker caller needs a separate relay sharing its loopback network namespace;
`127.0.0.1` in a container is not host loopback. Keep role-token files only in
the relay, and do not deploy or grant another role without owner approval.

Build the token-only relay image from the reviewed keyring checkout:

```sh
docker build -f deploy/relay.Dockerfile --build-arg VERSION=REVIEWED_RELEASE \
  -t keyring-relay:REVIEWED_RELEASE .
```

Replace `REVIEWED_RELEASE` with the release being installed; the build uses
this checkout's source, not a downloaded binary. The image includes a static
keyring and CA bundle, runs as UID/GID `65532:65532`, and its entrypoint is
`/usr/local/bin/keyring relay`. Supply the flags
`--listen 127.0.0.1:7700 --upstream https://KEYRING_HOST:7701 --tokens /run/keyring/tokens`
(use the existing approved upstream URL and scheme, not a guessed address).
Mount only the caller's role-token directory read-only, owned by UID 65532,
directory mode 0700 and token mode 0600. It contains no Apple private key.
The image pre-creates `/run/keyring` owned by UID 65532: the relay checks
ownership of both the token directory and its parent before starting.
Join the caller's network namespace instead of publishing relay ports.
Building this image does not deploy it or authorize a role.
