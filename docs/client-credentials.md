# OAuth client credentials

An `oauth2-client-credentials` service holds a client ID and a stored client secret, exchanges them with `grant_type=client_credentials` at the provider's token endpoint for a short-lived bearer token, caches the token in memory only, and sends `Authorization: Bearer <token>` on proxied calls to the service's base host. Callers never see the client secret, the minted token, or the token endpoint's answer.

## 1. Ask for it (agent)

An agent proposes the service with its API base URL, token URL, client ID, optional scope, and optional body encoding (`form`, the default, or `json`):

```sh
keyring request \
  --upstream http://192.0.2.10:7701 \
  --role my-agent \
  --new-service cloud-api \
  --base https://api.example.com \
  --auth oauth2-client-credentials \
  --token-url https://api.example.com/v1/oauth2/token \
  --client-id example-client-id \
  --token-scope "compute:read" \
  --token-body form \
  --methods GET --path /v1/instance-availability --path /v1/locations --daily 200 \
  --note "read-only instance availability and locations"
```

- `--methods` and `--path` (repeat it) ask for that access only, `--daily` adds a cap per UTC day. The card shows them and approving grants exactly them. Without them the request asks for full access.
- Leave `--client-id` out when the provider shows the ID together with a one-time secret: the owner then enters both on the request card.

Pass `--new /etc/keyring/tokens` only if `my-agent` is a new role the keyring does not know yet.

## 2. Approve it (owner)

Open **Agents → Waiting for you** in the dashboard. The request card shows the base URL, token URL, client ID, optional scope, and body encoding in plain English, and warns if the token URL is on another host than the base URL:

1. If the card asks for the client ID, create the client at the provider now and enter ID and secret together. The secret then goes from the provider's page to the keyring and nowhere else. Agents can see the client ID, so keep the two apart.
2. Otherwise enter the client secret directly on the approval card — or leave it empty to add it later on the **Keys** page or let the agent store it once with `keyring store-key`.
3. Approve. The agent gets the access the card shows: the limits it asked for, or full access. Change it on the agent's page as usual.

If the key was left empty for the agent, `keyring services --role my-agent` flags the missing key and prints the `keyring store-key` command. The agent pipes the secret on stdin without printing it or putting it in arguments or shell history:

```sh
printf '%s\n' "$CLIENT_SECRET" | keyring store-key --role my-agent --service cloud-api
```

Once stored, the agent can never read, replace, or delete it.

## Manual setup

To configure without a proposal, store the client secret as a key in the keyring, then add the service in `access.json` or via **Keys → your key → Connect to a service → Or paste settings from an agent**:

```json
"cloud-api": {
  "base": "https://api.example.com",
  "key": "CLOUD_API_CLIENT_SECRET",
  "auth": "oauth2-client-credentials",
  "client_credentials": {
    "token_url": "https://api.example.com/v1/oauth2/token",
    "client_id": "example-client-id",
    "scope": "compute:read",
    "body": "form"
  },
  "test_path": "/v1/locations"
}
```

- `base`: required HTTPS API base URL (same rules as `bearer`).
- `key`: store key holding the client secret.
- `token_url`: required HTTPS token endpoint URL (host required; no userinfo, query, or fragment).
- `client_id`: required printable ASCII without spaces, at most 512 bytes.
- `scope`: optional printable ASCII, at most 1024 bytes.
- `body`: optional `"form"` (default, `application/x-www-form-urlencoded`) or `"json"` (`application/json`).

Normal grants apply (`methods`, `paths`, `daily_requests`). The dashboard **Test** button mints a token and sends the service's `test_path` through the normal path.

## 3. Call through the relay

Call the API through the relay as usual, without passing any credentials:

```sh
curl -sS http://127.0.0.1:7700/my-agent/cloud-api/v1/locations
```

The keyring mints a bearer token on demand, reuses it from memory across concurrent calls (one fetch at a time), and renews it 1 minute before expiry (or at half-life when the lifetime is under 2 minutes; 10 minutes if `expires_in` is absent). If the upstream returns `401`, the keyring drops that cached token and does not automatically replay the call.

## Security rules

- **Token endpoint closed.** Any proxied request (or dashboard test) whose outbound URL resolves to `token_url` is refused with `403` for every role and method, regardless of grant, before any token is minted or any upstream call is made.
- **No key sharing across kinds or settings.** A client secret's store key (or its stored value under another key name) may only be shared by another `oauth2-client-credentials` service with identical `client_credentials` settings.
- **Safe errors and memory-only tokens.** Minted tokens are never written to disk, any `refresh_token` in the token response is ignored, and error responses never include the client secret, the bearer token, or the provider's free-text error body. A `400`, `401`, or `403` from the token endpoint returns `503` (`client ID or secret refused by the provider`); other token-endpoint failures return `502`, and daily counts are refunded.
