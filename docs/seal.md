# Seal services

A sign-only service with `"auth": "aes-gcm-seal"` seals short texts, such as
person names, with AES-256-GCM keys that keyring generated itself and never
lets out. An agent stores the ciphertext. Later it can ask keyring whether a
ciphertext holds a given name (**match**), move it to the current key
(**rewrap**), or ask for it to be shown to the owner (**reveal**).

A plaintext never goes back to an agent. Match answers only `true` or
`false`, and reveal shows the plaintext only on the owner's dashboard. No
plaintext or candidate is written to the audit log, the seal state files, an
error message or a log line.

## 1. Create the service

Seal keys are generated, never typed, pasted or imported. On the dashboard,
open **Add key** and use **Create a seal service**. Give:

- the service name;
- optionally the key name (by default the service name in capitals, so
  `names` gets `NAMES`);
- optionally a project.

Keyring generates the first value, `NAMES.1`, and adds the service:

```json
"names": { "key": "NAMES", "auth": "aes-gcm-seal" }
```

You can also paste that service's settings as JSON (`service`, `auth` and
optionally `key` and `project`). Keyring still generates the key.

A seal key looks like `keyring-seal-v1:` followed by 64 hex digits. Keyring
refuses such a value wherever a value can be typed or pasted:

- **Add key** and **Add value** on the dashboard;
- uploads and consent links;
- `keyring set`.

You cannot connect an existing key as a seal service, and an existing service
cannot be switched to `aes-gcm-seal`.

A seal service:

- has no base URL and forwards nothing;
- takes no other settings (no key pool, scheme, extra or fixed headers);
- names a key, not one of its values.

Its key is used by no other service. If another service's key holds a seal
key, `keyring check` refuses the settings, the start and `SIGHUP` log a
warning, and the proxy refuses that service's calls without sending anything.

## 2. Grant ops

A grant on a seal service allows only the ops it lists. In the dashboard's
grant editor, tick the ops under **Seal ops**. A seal grant cannot be saved
without at least one op. In `access.json` the grant looks like this:

```json
"names": {
  "methods": ["POST"], "paths": ["/"],
  "seal_ops": ["encrypt", "match", "reveal", "rewrap"],
  "seal_max_matches_per_day": 500,
  "seal_max_reveals_per_day": 2
}
```

| Field | Meaning |
|---|---|
| `seal_ops` | The ops the role may call: `encrypt`, `match`, `reveal`, `rewrap`. Required. |
| `seal_max_matches_per_day` | Required with `match`: matches per role and service per UTC day, 1 or more. |
| `seal_max_reveals_per_day` | Required with `reveal`: reveals per role and service per UTC day, 1 to 5. |

Rules for seal grants:

- A cap is allowed only with its op.
- Seal fields are refused on grants to other services and on project grants.
- A project grant never reaches a seal service.
- Approving an access request never grants a seal service. The dashboard
  approves the other services and tells you to set the seal ops in the grant
  editor.
- `daily_requests` and `expires` still apply.

## 3. Calls

Every op is `POST /_keyring/seal/<service>/<op>` with the role token. The
body is one JSON object of at most 16 KiB, with no unknown fields. `ct` and
`nonce` are standard base64.

| Op | Body | Answer |
|---|---|---|
| `encrypt` | `{"plaintext", "aad"}` | `{"ct", "nonce", "key_id"}` |
| `match` | `{"ct", "nonce", "key_id", "aad", "candidate", "purpose"}` | `{"match": true}` or `{"match": false}` |
| `reveal` | `{"ct", "nonce", "key_id", "aad", "purpose", "ticket"}` | `{"revealed_to_owner": true}` |
| `rewrap` | `{"ct", "nonce", "key_id", "aad"}` | `{"ct", "nonce", "key_id"}` (under the current key) |

Field rules:

- `plaintext` and `candidate` are 1–1024 bytes of UTF-8.
- `aad` (1–256 bytes), `ticket` (1–128) and `key_id` (1–128) are printable
  ASCII without spaces. They are written to the audit log as they are, so
  never put a name in them. Use a record id instead.
- `purpose` is `dedupe` or `public_act_match` for match, and
  `rights_request` for reveal.

The ciphertext is bound to the service name and the `aad`. Opening it with
another `aad`, or under another service, fails.

**Match** compares the two texts after normalising both:

1. Unicode canonical decomposition (NFD), with combining marks removed
   (`Zoë` matches `Zoe`).
2. Full case folding (`STRASSE` matches `straße`).
3. White space runs collapsed to one space, and leading and trailing space
   trimmed.

### Errors

Errors are JSON `{"error": "..."}`, except a refusal before the seal op is
known (a token or path problem), which stays plain text. No error repeats
any input.

| Status | When |
|---|---|
| 400 | The body is not valid for the op. |
| 403 | The op is not in the grant's `seal_ops`. |
| 422 `{"error":"unknown key_id"}` | `key_id` is not a value the service has now (for example, it was removed). |
| 422 `{"error":"cannot open"}` | The ciphertext does not open with that key, `aad` and service. |
| 429 | `daily_requests`, `seal_max_matches_per_day` or `seal_max_reveals_per_day` reached. |
| 503 | The service has no seal key, a value under its key is not a seal key keyring generated, or the daily counts or reveals cannot be saved. |

A capped call counts when it is accepted, before decryption. A call answered
with 422 or 503 still counts.

The audit line of a seal call holds the op, purpose, ticket, aad, key_id and
result (for example `result=true`, `result=revealed` or `result=cannot-open`),
and nothing else from the body.

## 4. Rotation and rewrap

Each value of the service's key is one seal key; its name (`NAMES.1`,
`NAMES.2`, …) is the `key_id` that ciphertexts carry. The first value in the
key's order is current: encrypt and rewrap use it, and match and reveal open
with whichever value the `key_id` names.

To rotate, open the service's page and use **Rotate** (it asks for your
password). Keyring generates the next value, which becomes current, and
keeps the older ones. Rewrap each stored ciphertext, then remove the old
value on the key's page. Removing a seal value needs a ticked confirmation,
because every ciphertext still under it stops opening (`unknown key_id`).

Seal keys and their values cannot be renamed or moved, because that would
change their `key_id`. Numbers are never reused, so an old ciphertext's
`key_id` never names a newer key.

## 5. Reveals

A reveal call stores the request (role, ticket, aad, key_id and the
ciphertext, never the plaintext). It is shown on the service's dashboard page
under **Reveals**. The page opens each one with the service's current keys,
shows the plaintext with a Copy button, and records `seal_reveals_shown` in
the audit log. When you have dealt with the request, press **Done** (it asks
for your password) to remove it. Reveals not marked done are dropped after 30
days.

## State files

Next to the key store (or the instance state), keyring keeps two files:

- `<store>.seal-counts.json` holds the day's capped counts.
- `<store>.seal-reveals.json` holds the waiting reveals.

Neither holds a plaintext. If either file is unreadable, keyring leaves it as
it is and refuses capped ops (or reveals) with 503 until you fix it.
