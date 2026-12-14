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

Seal services run in host mode only (`keyring serve`, with its dashboard). An
instance (see [instance-mode.md](instance-mode.md)) refuses settings with an
`aes-gcm-seal` service, and refuses any key value holding a seal key, also in
a state it is unlocked with.

## 1. Create the service

Seal keys are generated, never typed, pasted or imported. On the dashboard,
open **Add key** and use **Create a seal service**. Give:

- the service name;
- optionally the key name (by default the service name in capitals, so
  `names` gets `NAMES`); at most 78 characters, so every `key_id` under it
  fits in 128;
- optionally a project.

Keyring generates the first value, `NAMES.1`, and adds the service:

```json
"names": { "key": "NAMES", "auth": "aes-gcm-seal" }
```

You can also paste that service's settings as JSON (`service`, `auth` and
optionally `key` and `project`). Keyring still generates the key.

A seal key is `keyring-seal-v1:` followed by the standard base64 (with
padding) of 32 random bytes. Keyring refuses such a value wherever a value
can be typed or pasted, and a file that holds the prefix anywhere:

- **Add key**, **Add value** and **Replace** on the dashboard;
- uploads and consent links (a refused consent value leaves the link usable);
- `keyring set` (and `set --file`).

A seal service's key holds only numbered values (`NAMES.1`, `NAMES.2`, …),
each a seal key keyring generated. `keyring set` and `keyring delete` refuse
any name under a key that holds seal values: seal keys change only on the
dashboard. There, a key that holds a seal value is a seal key whether or not
a service names it: its page offers no Add value, Replace or Rename, and
removing any of its values needs a ticked confirmation. A plain value
stored beside its seal values (which makes every call fail) can be removed
there too.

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
  "seal_max_encrypts_per_day": 500,
  "seal_max_matches_per_day": 500,
  "seal_max_reveals_per_day": 2,
  "seal_require_ticket": true
}
```

| Field | Meaning |
|---|---|
| `seal_ops` | The ops the role may call: `encrypt`, `match`, `reveal`, `rewrap`. Required. |
| `seal_max_encrypts_per_day` | Optional with `encrypt`: encrypts per role and service per UTC day, 1 or more. Absent means no extra cap beyond `daily_requests`. |
| `seal_max_matches_per_day` | Required with `match`: matches per role and service per UTC day, 1 or more. |
| `seal_max_reveals_per_day` | Required with `reveal`: reveals per role and service per UTC day, 1 to 5. |
| `seal_require_ticket` | Optional (`true`/`false`, default `false`). Allowed only when `seal_ops` lists at least one of `encrypt`, `match` or `reveal`. When `true`, `encrypt`, `match` and `reveal` without a `ticket` are refused with 400 (`this grant requires a ticket`). `rewrap` takes no ticket. |

Rules for seal grants:

- A cap is allowed only with its op.
- `seal_require_ticket` is allowed only with `encrypt`, `match` or `reveal`.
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
| `encrypt` | `{"plaintext", "aad", "ticket"?}` | `{"ct", "nonce", "key_id"}` |
| `match` | `{"ct", "nonce", "key_id", "aad", "candidate", "purpose", "ticket"?}` | `{"match": true}` or `{"match": false}` |
| `reveal` | `{"ct", "nonce", "key_id", "aad", "purpose", "ticket"}` | `{"revealed_to_owner": true}` |
| `rewrap` | `{"ct", "nonce", "key_id", "aad"}` | `{"ct", "nonce", "key_id"}` (under the current key) |

Field rules:

- `plaintext` and `candidate` are 1–1024 bytes of UTF-8 without control
  characters (no line breaks or tabs).
- `aad` (1–256 bytes), `ticket` (1–128) and `key_id` (1–128) are printable
  ASCII without spaces. They are written to the audit log as they are, so
  never put a name in them. Use a record id instead.
- `ticket` is required on `reveal`, optional on `encrypt` and `match` unless
  the grant sets `seal_require_ticket: true`, and not accepted on `rewrap`.
  Any ticket given to `encrypt`, `match` or `reveal` is **single-use** per
  seal service across all roles and ops: once a call succeeds, reusing that
  ticket on the same service is refused with 409 (`ticket already used`),
  audited with `result=ticket-reused`, and not charged. A refused call (bad
  body, cap, 403, decrypt failure, 503) does not consume the ticket.
  Concurrent calls with the same ticket let at most one succeed.
- `purpose` is `dedupe` or `public_act_match` for match, and
  `rights_request` for reveal.

The ciphertext is bound to the service name and the `aad`. Opening it with
another `aad`, or under another service, fails.

**Match** compares the two texts after normalising both:

1. Unicode canonical decomposition (NFD), with nonspacing marks (Mn) and
   enclosing marks (Me) removed (`Zoë` matches `Zoe`); spacing marks (Mc),
   such as Indic vowel signs, are kept.
2. Full case folding (`STRASSE` matches `straße`).
3. White space runs collapsed to one space, and leading and trailing space
   trimmed.

### Errors

Errors are JSON `{"error": "..."}` once the path names a seal op (an expired
grant, a path the role may not use, a refusal of the op itself). A refusal
before that (a token or source problem) stays plain text. No error repeats
any input.

| Status | When |
|---|---|
| 400 | The body is not valid for the op, or the grant sets `seal_require_ticket: true` and `ticket` is missing (`this grant requires a ticket`). |
| 403 | The op is not in the grant's `seal_ops`; or, once the body is read, the call is no longer let through: its grant was removed or the op dropped from it, or the service was removed, replaced by one the role has no grant on, or is no longer a seal service. |
| 409 `{"error":"ticket already used"}` | The `ticket` was already consumed by an earlier successful `encrypt`, `match` or `reveal` on this service (by any role). Nothing is done and no cap is charged. |
| 422 `{"error":"unknown key_id"}` | `key_id` is not a value the service has now (for example, it was removed). |
| 422 `{"error":"cannot open"}` | The ciphertext does not open with that key, `aad` and service. |
| 429 | `daily_requests`, `seal_max_encrypts_per_day`, `seal_max_matches_per_day` or `seal_max_reveals_per_day` reached. |
| 503 | The service has no seal key; any value under its key is not a numbered seal key keyring generated (the value is damaged: every op is refused until it is removed on the key's page, even when no good value is left); the daily counts, reveals or seen tickets (`seal tickets unavailable`) cannot be read or saved; the reveal inbox is full (`reveal inbox full`, 1000 waiting); or, for reveal, no dashboard shows the reveals (`keyring serve` without the dashboard) or the service was removed while the call ran (`service removed`). |

A capped call counts when it is accepted, before decryption. A call answered
with 422 or 503 still counts against its seal cap. A call refused by a seal
cap (429) or with 503 does not spend `daily_requests`.

The audit line of a seal call holds the op, purpose, ticket, aad, key_id and
result (for example `result=true`, `result=revealed` or `result=cannot-open`),
and nothing else from the body.

## 4. Rotation and rewrap

Each value of the service's key is one seal key. Its `key_id` is the value's
name, `~`, and 16 hex characters that identify the key bytes (for example
`NAMES.1~3f0a9c21d4e5b687`). The first value in the key's order is current:
encrypt and rewrap use it, and match and reveal open with whichever value
the `key_id` names. **Move up** on the key's page changes which one is
current.

To rotate, open the service's page and use **Rotate** (it asks for your
password). Keyring generates the next value, which becomes current, and
keeps the older ones; a call uses the values in force once its body is read.
A change that can retire a value, a service or a grant (**Rotate**, **Move
up**, removing a value, deleting a key, an access change, a reload) waits for
the calls past that point to answer, and they wait for it: once it returns,
no call answers with what it retired.
Rotate is refused while any value under the key is damaged: remove those on
the key's page first. Rewrap each stored ciphertext, then remove the old
value on the key's page. Removing a seal value, or deleting a key that holds
seal values (**Delete value only** or **Remove completely**), needs a ticked
confirmation, because every ciphertext still under it stops opening
(`unknown key_id`). **Remove completely** also deletes the pending reveals of
the seal services it removes; a reveal asked for while they are being removed
is either kept before they go, and deleted with them, or refused once they are
gone (403). If the reveals file cannot be saved
then, the key is still deleted and the reveals left are listed on the
**Agents** page under **Reveals for removed services**: they are never opened
there, and **Done** (it asks for your password) removes each.

Seal keys and their values cannot be renamed or moved. Because a `key_id`
names the key bytes as well as the value, a key deleted and made again
under the same name (`NAMES.1` again) gets a new `key_id`, so an old
ciphertext never names a newer key.

## 5. Reveals

A reveal call stores the request (role, ticket, aad, key_id and the
ciphertext, never the plaintext). It is shown on the service's dashboard page
under **Reveals**. The page opens each one with the service's current keys,
shows the plaintext in a read-only box with an exact Copy button, and records
`seal_reveals_shown` in the audit log with the count and ids of the reveals
whose plaintext it showed. When you have dealt with the request, press
**Done** (it asks for your password) to remove it. Reveals not marked done
are dropped after 30 days: when the file is loaded, when the page is read,
and by an hourly cleanup while keyring runs. An expired reveal is never
shown, but it leaves the file only once the file without it is saved: if
that fails, the next cleanup tries again. Opening the page with `HEAD`
shows and records nothing.
At most 1000 reveals wait; past that a reveal is refused with 503 `reveal
inbox full` until you mark some done. If the reveals file cannot be read, the
page says `reveal inbox unavailable` and why.

Reveal needs the dashboard: without one (`keyring serve` without the
dashboard) every reveal is refused with 503, since no one would see the
plaintext.

## State files

Next to the key store, keyring keeps three files:

- `<store>.seal-counts.json` holds the day's capped counts.
- `<store>.seal-reveals.json` holds the waiting reveals.
- `<store>.seal-tickets.log` is an append-only, fsync'd log of consumed
  single-use tickets. Each line holds only the UTC day and the hex SHA-256 of
  `service + "\x00" + ticket` (never the ticket text or plaintext). Entries
  older than 400 days are pruned and the file compacted on start (a ticket
  older than 400 days could be reused after pruning).

None holds a plaintext. If any file is unreadable or is not one keyring would
write (for example a negative count, the same role, service and op counted
twice, bad permissions, or a malformed ticket line), keyring leaves it as it
is and refuses the affected calls — capped ops, reveals, or ticketed calls
(`seal tickets unavailable`) — with 503 until you fix it and restart the keyring: a file refused at start is read again only then, and while the tickets log is refused, reveals that wait are not removed either (Mark Done or expiry). Unticketed calls on
grants without `seal_require_ticket` keep working if only the tickets log is
unavailable. If a waiting reveal's consumed ticket could not be appended to
`<store>.seal-tickets.log` (after a failed reveal rollback or on startup),
keyring marks the tickets subsystem untrusted (ticketed calls return 503
`seal tickets unavailable`, while unticketed calls on non-requiring grants
keep working) and refuses to remove that reveal (Mark Done, orphan cleanup,
service removal or expiry) until its ticket digest is durably appended to the
log; trust is restored once a later ticketed call or reveal removal succeeds
in appending all pending digests. A call's `daily_requests` and its seal cap are charged together,
on one UTC day, and a call that gives its `daily_requests` back gives it back
on that day. A call that read the clock just before midnight, charged after
one of the next day, counts on that next day: the counts never go back a day.
