# Bitfinex

Auth `bitfinex-hmac` signs calls to Bitfinex's authenticated REST v2 API
(`/v2/auth/...`). The keyring holds the API key and secret. Agents never see either
one and send their calls unsigned.

```json
"bitfinex": {"base": "https://api.bitfinex.com", "key": "BITFINEX_KEY", "auth": "bitfinex-hmac",
             "test_method": "POST", "test_path": "/v2/auth/r/info/user"}
```

- `base` must be exactly `https://api.bitfinex.com`, with no path, port or trailing `/`.
  The service refuses `header`, `param`, `scheme`, a TLS pin, fixed or extra headers,
  `key_pool`, and the settings of other kinds (`oauth2`, `apns`, …).
- The stored value is `APIKEY:SECRET`: the API key, a colon, then the API secret, as one
  value. The value is split at the first `:`. Both parts must be non-empty printable
  ASCII without spaces. Store it with **Add key** or **Replace** on the dashboard (or
  `keyring set --store keys.json BITFINEX_KEY`, value read from stdin).
  A malformed value gets 502 `stored key BITFINEX_KEY is not APIKEY:SECRET …`. The value is
  never shown, nothing is sent, and the call is not counted.
- To connect the key, open its dashboard page, choose **Connect to a service**, and paste
  `{"service":"bitfinex","base":"https://api.bitfinex.com","auth":"bitfinex-hmac","test_path":"/v2/auth/r/info/user"}`.
  The service page then shows the test request `POST /v2/auth/r/info/user`. **Test**
  sends that request with the signed body `{}` and `Content-Type: application/json`.
  `test_method` may be left out. If it is set, it must be `POST`.

## Each call

The keyring reads the whole request body, at most 1 MiB. A larger body gets 413 and
nothing is sent. The keyring then removes every `bfx-*` header the caller sent (in
any casing), `Authorization`, `Idempotency-Key` and `X-Idempotency-Key`, and sets
these headers:

- `bfx-apikey`: the API key.
- `bfx-nonce`: the nonce (see below).
- `bfx-signature`: lowercase hex HMAC-SHA384 with the secret as key, over
  `/api` + path + nonce + body. The path is the escaped path the keyring sends, without
  the query string.

The body goes upstream byte for byte, exactly as signed, with a matching
`Content-Length`. Replies come back unchanged, except that the API key and the secret
are masked if Bitfinex ever echoes them. The secret never leaves the keyring. The key,
secret, signature and body are never logged.

The keyring never retries a signed call whose outcome is unknown: once a call may have
reached Bitfinex, its answer or its failure is the caller's, and a new call takes a
new nonce. The HTTP transport may send the same signed request again only when it
never reached Bitfinex or Bitfinex reported it unprocessed (over HTTP/2, a refused
stream or a `GOAWAY` that leaves it out). A call that may have been processed, such
as one whose connection dropped mid-call, is never sent again: it is a `POST` without
an idempotency header, whose body cannot be read a second time. So Bitfinex processes
a signed call, and its nonce, at most once.

Only `POST` is signed: a signed call without a body could be sent again by anyone who
saw it. Any other method (`GET`, `HEAD`, …) gets 405 `Bitfinex calls are POST only (a
signed call without a body could be replayed); nothing was sent` with `Allow: POST`,
before its body is read or it counts against the role's requests. No nonce is taken,
nothing is sent, the keyring closes the connection after the answer, and the refusal
is in the audit log.

Grant a role `POST` on the paths it needs, for example `/v2/auth/r` to read only, or
`/v2/auth/r` plus `/v2/auth/w/order` to also trade. The role then calls
`POST http://127.0.0.1:7700/<role>/bitfinex/v2/auth/r/info/user` through the relay
with a JSON body such as `{}`.

## Nonce

The nonce is the current time in microseconds since the epoch. If the clock has not
moved past the last nonce for the API key, or has gone back, the nonce is one more
than the last.

Calls with the same API key go out one at a time, in nonce order. A call takes the
key's slot before it gets its nonce and keeps it until Bitfinex's answer headers have
come back (or the send failed), so Bitfinex always sees a key's nonces in increasing
order, even when many agents call at once. This holds for every service that holds
the same `APIKEY:SECRET` and for the key test. Calls with different API keys do not
wait for each other. A call whose outcome is unknown is never retried (see above). A call that ends while it waits for the
slot (the agent hung up or timed out) takes no nonce and sends nothing; the proxy
answers 503 `the call ended while waiting for the key's previous Bitfinex call;
nothing was sent`, and so does the key test.

Bitfinex refuses any nonce that is not larger than the last one it saw for that API
key. So the keyring saves the last nonce of each key in `<store>.bitfinex-nonces.json`
next to the key store (for example `keys.json.bitfinex-nonces.json`), mode 0600,
written atomically before each call is sent. The file maps the hex SHA-256 of the API
key to its last nonce; it holds neither the key nor the secret. After a restart, or
when the clock is set back, the next nonce is larger than any the keyring used before:
the larger of the time and the saved nonce plus one.

Bitfinex takes nonces up to 2^53-1 (9007199254740991, JavaScript's
`MAX_SAFE_INTEGER`). A call whose nonce would be above that (a saved nonce at the
limit, or a clock far in the future) gets 503 `the next Bitfinex nonce would be above
Bitfinex's limit (2^53-1); nothing was sent`, and so does the key test.

- If the file cannot be written, the call gets 503 `the Bitfinex nonce could not be
  saved; nothing was sent`, and the key's nonce stays where it was.
- The file is at most 1 MiB (about 12,000 API keys). A nonce that would make it larger
  is not used: the call gets 503 `the Bitfinex nonces file is full (1 MiB) and the
  nonce could not be saved; nothing was sent`, and so does the key test.
- If the file cannot be trusted when the keyring starts (not a regular file, group or
  world access, a directory others can write, larger than 1 MiB, not valid JSON, a
  member named twice in one object (in any casing, so an entry cannot hide behind a
  later one with a lower nonce), an unknown version, no `nonces` map (missing or
  `null`), or an entry that is not a SHA-256 and a nonce from 1 to 2^53-1), the start
  log says `bitfinex nonces unavailable: …`. The keyring leaves the file as it is, and
  every Bitfinex call gets 503 `the Bitfinex nonces file cannot be trusted (see the
  keyring's start log); nothing was sent` until the file is fixed (or removed) and the
  keyring restarted. Other services keep working.

Give the keyring a key of its own. A script or bot that uses the same key with larger
nonces (for example a counter, or the time in nanoseconds) makes every keyring call
fail with `nonce: small`. The only fix then is a new API key on Bitfinex for the
keyring.

## The key is not shared

A `bitfinex-hmac` service's `APIKEY:SECRET` is only ever signed with, never sent. Only
bitfinex-hmac services may use it; several bitfinex-hmac services may share one key.
Any other service that would send it is refused, whether it names the key as its
`key`, in `extra_headers`, as an OAuth refresh token or `client_secret_key`, through a
`key_pool` over the key's base name, or holds the same value stored under another
name:

- `keyring check` and the dashboard refuse the change (the dashboard says `Service …
  would use …, which holds the APIKEY:SECRET of a Bitfinex service`). A settings file
  that names the key elsewhere is invalid.
- When the keyring starts or reloads with such a value already stored, it warns, and
  the other service's calls get 503 `bitfinex key refused`. Nothing is sent.
- **Test** on a key page is judged on the store it reads, not only on the one the
  keyring loaded: a key replaced on disk (`keyring set`) before a reload, with the same
  value stored for another service, is refused the same way, and nothing is sent. So
  is the value the keyring still signs with: with only the Bitfinex key replaced on
  disk, another key still holding its old value is refused too. The dashboard reads
  the settings and the store together, under the lock every dashboard change and
  reload takes, before the test goes out: a Bitfinex key renamed meanwhile is seen
  under its new name in both, and still refused.
- The consent server never sends it to an OAuth provider: a disconnect deletes the
  key without revoking it, and a sign-in whose client secret is the value is refused
  before the code exchange.
- The signature notice token (`notify.token_key`) is checked by its value too: a
  notice sends its token as a bearer token. `keyring check` and the dashboard refuse
  a token holding such a value (the dashboard says `The signature notice token … would
  hold the APIKEY:SECRET of a Bitfinex service`); `keyring serve` warns when one is
  already stored. Then every notice, the dashboard's test notice included, is refused
  before the relay is called, and mainnet signing gets 503 `bitcoin unavailable: …`,
  as it does without a notice channel. The test notice reads the settings and the
  store together, and refuses the value the keyring still signs with, as **Test** does.

The value is never shown in any of these messages.


## Withdrawals are refused

The keyring never signs a call to `/v2/auth/w/withdraw`, whatever the role's grant
says. Such a call gets 403 `Bitfinex withdrawals (/v2/auth/w/withdraw) are never
signed by the keyring` before its body is read and before it counts against the
role's requests, so a role with no requests left still gets the 403. Nothing is sent,
no nonce is taken, and the refusal is in the audit log. The keyring answers without
reading the rest of the body and closes the connection, so a caller that is slow to
send (or never finishes) its body gets the 403 at once. A `test_path` to it gets the
same refusal from **Test**. There is one check, together with the `POST` check above,
run on the final URL that would be signed and sent, for proxied calls and the key test
alike. Before matching, the keyring undoes `%`-escapes (repeatedly), folds case,
resolves `//`, `.` and `..`, and drops trailing dots and `;` parameters. Any path that
still contains `/v2/auth/w/withdraw` after that, anywhere, is refused. A path written
with escaped `/`, `.` or `\`, or with `..`, `.` or `;` segments, is already refused
with 400, as for every service.

This is a backstop, not a permission system: create the Bitfinex API key without the
withdrawal permission as well.

## Host mode only

bitfinex-hmac services run only under `keyring serve`. An instance (`keyring instance`)
refuses a change that adds one. One process orders a key's calls and saves its nonces;
several instances or supervisors holding the same key would race each other. See
[instance-mode.md](instance-mode.md).
