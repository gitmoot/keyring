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
any casing) and `Authorization`, and sets these headers:

- `bfx-apikey`: the API key.
- `bfx-nonce`: the nonce (see below).
- `bfx-signature`: lowercase hex HMAC-SHA384 with the secret as key, over
  `/api` + path + nonce + body. The path is the escaped path the keyring sends, without
  the query string.

The body goes upstream byte for byte, exactly as signed, with a matching
`Content-Length`. Replies come back unchanged, except that the API key and the secret
are masked if Bitfinex ever echoes them. The secret never leaves the keyring. The key,
secret, signature and body are never logged.

Grant a role `POST` on the paths it needs, for example `/v2/auth/r` to read only, or
`/v2/auth/r` plus `/v2/auth/w/order` to also trade. The role then calls
`POST http://127.0.0.1:7700/<role>/bitfinex/v2/auth/r/info/user` through the relay
with a JSON body such as `{}`.

## Nonce

The nonce is the current time in microseconds since the epoch. If the clock has not
moved past the last nonce, or has gone back, the nonce is one more than the last.
Every bitfinex-hmac call in the keyring process takes its nonce from one counter, so
the nonce is strictly increasing even under concurrent calls. Because the nonce comes
from the clock, it keeps increasing across restarts.

Bitfinex refuses any nonce that is not larger than the last one it saw for that API
key. Give the keyring a key of its own. A script or bot that uses the same key with
larger nonces (for example a counter, or the time in nanoseconds) makes every keyring
call fail with `nonce: small`.

## Withdrawals are refused

The keyring never signs a call to `/v2/auth/w/withdraw`, whatever the role's grant
says. Such a call gets 403 `Bitfinex withdrawals (/v2/auth/w/withdraw) are never
signed by the keyring`. Nothing is sent, and the refusal is in the audit log. The check
runs on the path that would be signed and sent. Before matching, the keyring undoes
`%`-escapes (repeatedly), folds case, resolves `//`, `.` and `..`, and drops trailing
dots and `;` parameters. Any path that still contains `/v2/auth/w/withdraw` after that,
anywhere, is refused. A path written with escaped `/`, `.` or `\`, or with `..`, `.`
or `;` segments, is already refused with 400, as for every service.

This is a backstop, not a permission system: create the Bitfinex API key without the
withdrawal permission as well.

## Host mode only

bitfinex-hmac services run only under `keyring serve`. An instance (`keyring instance`)
refuses a change that adds one. Several instances or supervisors holding the same key
would each keep their own nonce counter and race each other. See
[instance-mode.md](instance-mode.md).
