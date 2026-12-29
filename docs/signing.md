# Signing

## EVM wallet on the owner device

On **New key**, create a new EVM signer with the dashboard password. This
creates an unfunded account (EOA), not a Deposit Wallet, a CLOB account or a
grant. The private key stays in the host store. There is no seed phrase,
import, reveal, export or recovery through Keyring. **Losing the store loses
the key.** Do not downgrade to a version without EVM key protections while
the store holds an EVM key. Instances cannot hold these keys.

In **Access**, grant a role `GET /address` on the service for public checks.
There is no project inheritance. Through the relay, use the prefix
`/<role>/_keyring/evm/<service>` before each path below.

- `GET /address` with no body returns `{"address":"0x…"}` (checksummed EOA).
- A separate, typed owner confirmation in Access allows **one** passive
  Polymarket order attempt for 4–15 minutes. A notification channel and
  existing derivable CLOB credentials are required. No operation creates
  credentials, approves spending, transfers funds or returns a signature.
  This grant can place a **real** order: do not enable it for address checks.
- `POST /order` must confirm the complete grant. Send only these fields:
  `chain_id` (137), `signer` (EOA), `deposit` (distinct checksummed Deposit
  Wallet for POLY_1271, or literal `EOA` for direct signing), `exchange`
  (`position` for version 3, `standard` or `neg-risk` for version 2),
  `token_id` (decimal string), `side` (`BUY`), `maker_amount` and
  `taker_amount` (integer millionths). The quantity is 5,000,000; collateral
  must be a multiple of 500, at most 1,000,000. Confirm the market's current
  tick and minimum first. Price and token are fixed by the owner.
- Keyring uses Polygon only, posts a post-only GTD order expiring in 190
  seconds, saves the acknowledged ID and immediately tries to cancel it.
  `place_ms` and `cancel_ms` include authentication. `canceled` confirms
  cancellation, **not** absence of fills. For `cancel_unconfirmed` check the
  order. `receipt_unsaved` means that tracking may not survive a restart.
- `GET /order` with no body checks the grant's recorded order only.
  `DELETE /orders` with `{"order_id":"0x…"}` accepts only its acknowledged
  ID. No bulk queries or cancellations. If the result is `unresolved`, check
  the owner account directly; expiry alone does not establish the outcome.

The attempt and UTC collateral budget are charged **before** authentication,
even on failure, and never refunded by cancellation. Do not retry. The
budget is shared across grants for the same signer, with a hard ceiling of
one unit of collateral per UTC day. Keep the private `.evm-orders.json`
file beside the store across upgrades. Missing or damaged tracking state
blocks order use under a live grant. Never reset it to retry a submission.

## Ed25519 signing (not an API proxy)

For artifacts that need a signature without the key leaving this process — the
first use is adspower-desk update manifests. A sign-only service with
`"auth": "ed25519-sign"` holds the base64 of a 64-byte Ed25519 private key
(Go's `ed25519.PrivateKey`: seed || public key). It takes no base, no identity
fields and no test path, and may not share a key with any other service.

`POST /<role>/<service>` where the path is exactly `/_keyring/sign/<service>`
— the service is in the path, so one access rule controls one key. Body:
`{"message_base64": "<base64 bytes to sign, 1-8192 bytes>"}`. Reply:
`{"signature_base64": "...", "public_key_base64": "..."}`, `Cache-Control:
no-store`. Malformed bodies 400, missing access or a non-sign service 403, a
key that is not a base64 64-byte key 503. The Apple paths still take their
fixed services; this route covers only `ed25519-sign` services.

## Minisign release signing (not an API proxy)

For release files signed with [minisign](https://jedisct1.github.io/minisign/)
— for example an app's update manifests (#102). A service with
`"auth": "minisign-sign"` holds the same kind of key as `ed25519-sign` and
takes one setting:

```json
"myapp-release": {
  "key": "MYAPP_RELEASE_KEY",
  "auth": "minisign-sign",
  "minisign": {"trusted_comment_prefix": "myapp-preview "}
}
```

Make the key on the keyring machine with `keyring minisign-keygen --store
FILE MYAPP_RELEASE_KEY`. It is generated straight into the store, never shown,
and the command prints the minisign public key (`untrusted comment: …` and the
`RW…` line). It refuses a name that already exists. To rotate, generate a new
name, embed both public keys in the release, then point the service at the new
key. One service and one key per product: the key may not be shared with any
other service, so it cannot sign through the raw `ed25519-sign` route.

`/_keyring/minisign/<service>`, exact path, no query:
- `GET` returns `{"key_id", "public_key", "public_key_file"}` for embedding.
- `POST {"blake2b512_hex": "<b2sum of the file>", "trusted_comment":
  "myapp-preview <build_id> <commit>"}` returns `{"minisig", "key_id",
  "public_key"}`. Write `minisig` to `<file>.minisig`; `minisign -Vm <file>
  -p <pub>` verifies it. The file never leaves the caller.

Only prehashed (`ED`) signatures are made; verifiers should refuse legacy ones.
The trusted comment is signed, must start with the service's prefix and be
longer than it, and is at most 256 bytes of printable ASCII on one line.
Unknown body fields, other lengths and other methods are refused (400/405).
The owner approves a role in the dashboard as for any service; both `GET` and
`POST` count toward its daily limit. Every call is in the audit log with role,
time, status and, for signatures, the digest and trusted comment; never the key.
