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

## Dublin: owner-controlled Deposit Wallet sessions

Off by default. This is separate from dashboard EVM grants. Installing the
binary does not start either process, enroll credentials, or authorize a
wallet. Use only with a provisioned Polygon Deposit Wallet, a verified owner,
and permission to use the venue. **CLOB-only is not a spending or loss cap.**
The session can trade for 4,315 hours (the SDK's roughly 180 days) at the
exchange. Local order limits apply
only to this process. Do not place orders with an intent to cancel before
execution, including for latency tests.

- Before authorizing, run `keyring session-verify --polygon-socket SOCKET`
  locally and enter the independently verified checksummed public owner
  address on one line. No store, signing key or enrollment is involved.
  `verified ADDRESS` means exactly one of the SDK's UUPS and beacon candidates
  has the expected proxy code, implementation and owner at both finalized
  and current Polygon heads. `unknown` is not proof of absence. Do not proceed.
  The derivations follow [the pinned SDK](https://github.com/Polymarket/ts-sdk/blob/4e6c363532876956054865efe5648f4b5e4e2f93/packages/client/src/wallet.ts).
- By default supply `--polygon-socket SOCKET` on **each** host for verification,
  authorization and the worker. For the one-buy alternative see **Hosted
  Polygon reads** below. The private socket must serve an
  independently trusted HTTP JSON-RPC endpoint on a private Unix socket in a
  private directory, both owned by the caller. It must support canonical
  block hash reads, finalized blocks and JSON-RPC batches of up to eight
  reads. A wallet check uses three requests, or four if the local node
  trails the owner's node. The worker waits 100 ms before that single
  retry to limit delays on time-sensitive orders. If either head is still
  behind, the session stops permanently, even for ordinary node lag.
  Each state read is pinned to its canonical block hash. Missing, duplicate
  or failed results stop the check. There is no public or sequential fallback.
  For an upgraded implementation, also pin both `--implementation ADDRESS`
  and `--implementation-hash 0xHEX` (Keccak-256 of runtime bytecode) from
  an independent trustworthy release, **not** from the lookup being checked.
- On Linux, run `keyring session-worker --dir DIR --maker-uid UID --owner EOA
  --wallet WALLET --polygon-socket SOCKET` under a dedicated non-root signer account with no agent
  login, tracing, core dumps or shared writable paths. Use a signer-owned
  directory (0711) in a trusted parent. Keep the signer and maker in distinct
  accounts. The signer prints only its public identity and a new session ID.
  It generates a fresh key in memory and starts **locked**. A restart loses
  the key; revoke the old delegation and reconcile orders before replacing it.
- Forward **only** `DIR/control.sock` to an owner-private Unix socket over
  host-key-verified SSH, with the remote connection as the signer UID. The
  forwarded socket (0600) and its directory (0700) must belong to the owner
  command's account. This is a privileged channel: keep it inaccessible to
  the maker, agents and other users. Independently compare the signer and
  wallet addresses. The maker only receives the session ID and the path to
  `DIR/orders.sock`, which checks its Linux peer UID before parsing HTTP.
- On the owner's Mac, in a private terminal with access to the owner's store,
  use `keyring session-owner --action authorize --config RULES --store STORE
  --service NAME --wallet WALLET --signer SIGNER --control SOCKET --bindings DIR
  --exchange EXCHANGE --token TOKEN --side SIDE --tick TICK --limit PRICE --max-size SIZE`.
  Use an absolute, owner-only (0700) directory on durable local storage,
  not a temporary socket directory. Authorization creates a new directory
  named for the session and refuses to reuse it, even after a crash.
  If authorization fails after that directory is created, keep it even if
  empty. Check the delegation and reconcile before starting a fresh worker.
  Addresses must be checksummed. Check the actual outcome, exchange and tick
  independently. Limit is a maximum bid or minimum ask; size is per order.
  Enter the dashboard password, check the exact policy and type the requested
  confirmation. Enter the owner's Relayer API key only at the hidden prompt,
  never as a flag or environment variable. Missing nonce-zero CLOB credentials
  may be created for the owner and session; neither is sent to the maker.
- Before signing each order, the owner monitor saves
  `DIR/SESSION_ID/REQUEST_ID.json` (0600) with the public identities, terms,
  exact amounts and candidate exchange order hash. No signature, raw order or
  credentials are stored. Keep these records private through reconciliation.
  A write failure, lost confirmation or different returned ID stops placement.
  **A record is not a receipt.** It may exist even if no order was sent.
  Never resubmit or release a reservation based on a record or its absence.
  An independent authenticated status and final fill and fee evidence are
  still required. Use matching owner and worker versions.
- Keep the owner process and tunnel running. The Mac signs only the fixed
  Deposit Wallet call and checks the confirmed transaction and the owner's
  authenticated signer list. Use matching versions on both hosts. A lease
  lasts at most 15 seconds, never past expiry. Both readers must independently
  verify the wallet, runtime and canonical finalized and latest blocks at
  each renewal, before and after each submission and at acknowledgement.
  Each challenge has at most five seconds within the original lease. Blocks
  over five minutes old or over ten seconds ahead fail verification. Losing
  the monitor, a failed check or a lapse permanently stops new orders,
  **not** resting orders or the exchange delegation. Do not reconnect or
  retry a write. Revoke and reconcile first.
- To revoke, start with `session-owner --action revoke` and only `--config`,
  `--store`, `--service`, `--wallet` and `--signer`. Do not copy authorization
  flags. Optionally add `--control SOCKET` to stop local submissions first;
  if unavailable, stop the worker separately. Remote revocation still works
  without the local key. Do not assume revocation until relayer confirmation
  and removal from the owner's list. Check open orders and fills separately.

**Remove `--polygon-quicknode` for `revoke`, `inspect` and `withdraw`.** All
three refuse that flag before taking action. None needs a Polygon reader.
Omit the socket, implementation pins, bindings, market and budget options too.

If the worker, tunnel or reader fails, use the owner's private terminal and
the same owner, wallet and independently checked session address. Use
`session-owner --action inspect` with `--config`, `--store`, `--service`,
`--wallet` and `--signer` only. This uses the owner's existing nonce-zero
CLOB credentials without creating any. It shows authenticated open session
orders and their matched quantities, **not** closed orders, final fills
or fees. For one resting order use `--action withdraw` instead. Check the
display, then type `withdraw` and the full exact listed ID. Never select by
price or time. The owner command rechecks the order, targets that ID once,
then reads again even if the answer was lost. It exits with unresolved
status after an attempt: even disappearance is not proof of settlement.
Do not repeat it or release exposure. Reconcile all fills and fees against
verified exchange and finalized chain evidence when available.

### Hosted Polygon reads

For a supervised single buy only, replace `--polygon-socket SOCKET` with
`--polygon-quicknode --implementation ADDRESS --implementation-hash HASH`
on `session-verify`, `session-worker` and `session-owner --action authorize`.
Never supply both sources. Verify the implementation address and Keccak-256
runtime hash independently, even for the original implementation. Verification
alone needs no budget; authorization and the worker require a one-buy policy.

This is an explicit choice, not a fallback. Get permission for the disclosure
**before verification**: the fixed QuickNode endpoint can see wallet candidates,
owner lookups, transaction hashes, source IPs and timing. The owner and worker
use separate persistent HTTPS connections to the **same trusted source**.
TLS checks its identity, not chain truth. A consistent false fee can be accepted;
a changed fee stops reconciliation. There is no lag retry or reconnection.
Both reader loss after acceptance and a disconnect during the pre-withdrawal
check can consume the local attempt **without sending a venue cancellation**.
Keep full exposure reserved. Never replay the order or cancellation. Use
independent owner controls to revoke and check the exact order, remainder,
fills, fees, balances and finality. Revocation alone proves no settlement.

Synthetic argument checks only (Bash). These invented inputs and empty pipes
stop at `owner terminal required`, before store access or network activity.
They do not authorize, inspect, withdraw or revoke anything.

```bash
owner=(--config unused --store unused --service wallet
  --wallet 0x0000000000000000000000000000000000000001
  --signer 0x0000000000000000000000000000000000000002)
printf '' | keyring session-owner --action authorize "${owner[@]}" \
  --control unused --bindings unused --exchange position --token 23 \
  --side BUY --tick 0.001 --limit 0.495 --max-size 10 \
  --one-buy-cents 500 --fixed-costs-cents 2 --max-fee-cents 3 \
  --polygon-quicknode --implementation 0x0000000000000000000000000000000000000001 \
  --implementation-hash 0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
printf '' | keyring session-owner --action revoke "${owner[@]}"
printf '' | keyring session-owner --action inspect "${owner[@]}"
printf '' | keyring session-owner --action withdraw "${owner[@]}"
```

### One supervised buy

For one order only, add **all three** flags to `session-owner --action authorize`:
`--one-buy-cents TOTAL --fixed-costs-cents FIXED --max-fee-cents FEES`.
Use `--side BUY`; `--limit` and `--max-size` now mean the **exact** price
and size. Supply whole cents, including explicit zeros. Independently verify
the upper bound on setup and all other fixed expenses and the maximum fee
across **all** partial fills. Do not count rebates. If any cost is unknown,
do not authorize. The price times size rounded up to cents plus both costs
must fit `TOTAL` (1–500 cents). For a buy this also bounds capital below $20.
These are local limits, not an exchange guarantee. Use the same terms and
costs for the maker's reservation.

Each Polygon reader must keep one HTTP/1.1 connection open for
the entire session, including idle periods. The owner reuses the connection
from authorization; the worker reuses its first lease connection through
recovery. Neither will reconnect. If a reader disconnects, stop; cancellation
and verification may no longer be possible. Keep the full amount reserved.

Use `POST /v1/order-once` with the order fields below. The signer also caps
the placement request at three seconds; keep the maker's original cutoff.
Do not fall back to `/v1/order`. This grant rejects ordinary orders and
`/v1/ack`. Even a rejected venue submission consumes the one attempt.

After durably saving the accepted receipt, immediately send its exact
`session_id`, `request_id`, `order_id` to `POST /v1/fence-cancel`. This
permanently stops placement, rechecks the wallet and the live order and
attempts one targeted withdrawal. It returns the same snapshot or uncertainty
as `/v1/cancel`. Never repeat the attempt through either endpoint, even if
the response was lost. Always read fresh `/v1/recovery` evidence; a lost
placement response requires the fenced receipt procedure below, not a guessed ID.
Cancellation is best effort. A late fill is possible. If uncertain, count the
full possible loss, stop, revoke and reconcile; never restart or retry.

### General maker protocol

Maker protocol: Unix HTTP `POST /v1/order`, `Content-Type: application/json`,
no query. Exact fields: `session_id` and fresh `request_id` (32 lowercase hex
digits each), `exchange` (`position`, `standard`, `neg-risk`), `token_id`
(decimal string), `side` (`BUY`, `SELL`), `post_only: true`, and `price`,
`size`, `tick` as shortest plain decimal strings. Price must be between zero
and one, aligned to `0.1`, `0.01`, `0.001` or `0.0001`. Size is positive with
at most two fractional digits. Orders are post-only GTC, never auto-canceled.

`200` returns `status: accepted`, `order_id` (nonzero 32-byte lowercase
hex with `0x`), and `elapsed_us`. Save the receipt durably, then acknowledge
exactly `session_id`, `request_id`, `order_id` at `POST /v1/ack` (204 empty).
No next placement until acknowledgement. `403` means `refused` locally or
definitively rejected by the exchange; no order was placed by this attempt.
`502` means `uncertain`, including a replayed request ID or a reader fence
(even on later placement attempts after the readers return). Both
contain only `status` and `elapsed_us`. Stop on uncertainty, lost response,
failed storage or failed acknowledgement. Never replay. An ambiguous exchange
result locks the worker. After 65,536 attempts a fresh session is required.

Recovery on the same maker socket (JSON POSTs, no query):
- `/v1/recovery` with `session_id` permanently fences placement for that
  session. A 200 snapshot contains `sessionId`, `walletVerified`,
  `placementsFenced`, `complete` and `orders`. Each order has `orderId`,
  original passive `terms`, `status` (`open`, `filled`, `cancelled`),
  `matchedMicros` and `fills` (`id`, `sharesMicros`, `quoteMicros`,
  `feeMicros`, `final`). Amounts are exact integer millionths. Only IDs
  accepted by this worker appear. Final fills require authenticated trade
  evidence and finalized exchange events; incomplete pages, uncertain
  placement, ownership or fees block a complete snapshot.
- After fencing, `/v1/receipt` with `session_id` and the original `request_id`
  returns only the exact accepted `session_id`, `request_id`, `order_id` (200).
  This works after loss of the local response or acknowledgement, not loss
  of the exchange response. Never infer identity from price, size or time.
- `/v1/cancel` with that exact triple may withdraw **one** independently
  rechecked open order, once, even when another placement is unresolved.
  A 200 is a refreshed snapshot, **not** proof the order was cancelled.
  Re-read `/v1/recovery` until terminal and reconcile all final fills.
  Never repeat a withdrawal on uncertainty. Even a rejected withdrawal uses
  the worker's single attempt. If the order remains open, the worker is
  unavailable, or chain verification fails, the owner must independently
  check the exact order at the venue and use its targeted order controls.
  Do not cancel the whole wallet. A fenced 502 returns
  `{"status":"uncertain","placementsFenced":true}`. A 403 is not a fence.
  Keep unresolved exposure reserved, including after disconnection, expiry
  or worker restart: the worker's receipt history is memory-only. Save the
  original intent and receipts durably on the client. Never restart trading
  as part of recovery.

Offline contract tests: `go test ./internal/evm -run 'TestDublin|TestRestrictedRecovery|TestDepositIdentity|TestRestingReaderLoss|TestOwnerExactWithdrawal'`.
It uses temporary Unix sockets, synthetic accounts and no external network.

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
