# Consent links (off by default)

A consent link lets the owner of an account connect it themselves: "tap here to connect Gmail", or paste a proxy or API key into a one-time page instead of a chat. Nothing changes unless `rules.json` has a `consent` block:

```json
"consent": {
  "listen": "127.0.0.1:7710",
  "public_url": "https://connect.example.com/p/alice",
  "api_listen": "127.0.0.1:7711",
  "api_allow_sources": ["127.0.0.1"],
  "api_token_sha256": "<from keyring new-token>"
}
```

- `listen` serves the link pages and the OAuth callback, and nothing else: not the proxy, the dashboard or the API. Put it behind an HTTPS reverse proxy at `public_url`, forwarding the path unchanged (the pages live under the path of `public_url`). `public_url` must be `https` (plain `http` only on loopback, for tests).
- `api_listen` serves the API, only to `api_allow_sources` and only with `Authorization: Bearer <API token>`. The API token is not a role token (the same token for both is refused). Each of the three listeners has its own address.
- A change to `consent` needs a restart; `SIGHUP` refuses it.

## Using the dashboard's HTTPS name

If the dashboard is already served over HTTPS (`admin_https`), you can serve consent pages under a path on the same name without a separate reverse proxy:

1. Set `"public_url": "https://<admin_https host>/connect"` in the `consent` block of `rules.json` (any single lowercase segment that does not collide with a dashboard route, no trailing slash).
2. Register `https://<admin_https host>/connect/callback` as the redirect URI in Google Cloud or Microsoft Entra.
3. Restart the keyring (`consent.listen` keeps running as well).

Requests under that path on the dashboard's HTTPS name skip the `admin_https.devices` list: anyone who can reach port 443 with that hostname and a valid one-time link can use it. On macOS, Caddy binds port 443 on all addresses (not only the tailnet interface), so `/connect` is reachable from any network that can reach port 443 on that host with that name (every page still requires a valid one-time link).

API:
- `POST /links` `{"service": "gmail", "ttl_seconds": 900, "label": "Alice"}` returns `{"url", "expires_at"}` (201). `ttl_seconds` is 60 to 3600 (default 900); the label (at most 100 characters) is shown on the page. An optional `return_url` (https, at most 512 characters, on one of the consent block's `return_origins`, e.g. `"return_origins": ["https://app.example.com"]`) makes the done page say "Taking you back…" and go there after 3 seconds, with a button to go at once; without it the page says the person can close it. Scopes, paths and keys cannot be set here: they come from the access file. Only `bearer`, `header` and `query` services, and `oauth2` services with an `auth_url`, can get a link; signing keys stay with the owner.
- `DELETE /keys/<service>` deletes the service's stored key. For an `oauth2` service with a `revoke_url`, the provider is asked to revoke the refresh token first (RFC 7009); the key is deleted even if that fails, and the reply says `"revoked": false`.

The link:
- Opening it changes nothing (chat apps fetch links for previews). The page's button (or form) uses it up. A link is used once, expires, names one service, and lives in memory only: a restart ends every open link.
- Posts must come from the page itself (`Origin` checked).
- Fixed key: the page has one password field; the value is stored under the service's key.
- OAuth: the button sends the person to `auth_url` with the code flow and PKCE (S256), the config's `scopes` and `auth_params`, a single-use `state`, and `redirect_uri` = `public_url` + `/callback` (register that with the provider). The browser that pressed the button gets an HttpOnly cookie; the callback is accepted only once, within 10 minutes, with that `state` and that cookie, and only if the service's `oauth2` settings did not change meanwhile. The keyring then trades the code for tokens and stores the refresh token. A reply without a refresh token is refused (Google needs `"auth_params": {"access_type": "offline", "prompt": "consent"}`).
- Consent pages send only their origin as referrer (`strict-origin`), never the capability-link path. This also preserves the browser's `Origin` header on form POSTs; missing, `null` and cross-origin submissions remain refused.

```json
"oauth2": {
  "token_url": "https://oauth2.googleapis.com/token", "client_id": "<id>.apps.googleusercontent.com", "client_secret_key": "GOOGLE_CLIENT_SECRET",
  "auth_url": "https://accounts.google.com/o/oauth2/v2/auth",
  "scopes": ["https://mail.google.com/"],
  "auth_params": {"access_type": "offline", "prompt": "consent"},
  "revoke_url": "https://oauth2.googleapis.com/revoke"
}
```

The audit log records links created, sign-ins started, connections, failures and deletions, never a value, code, token, link or state. A link connects whoever opens it to this keyring: a forwarded link connects the wrong account. Keep links short-lived and send them only to the person they are for.

## From the dashboard: Connect a Google account

When `consent` is enabled in `rules.json`, the dashboard's **Google** page (`/google`) lets the owner add a Google OAuth service and make a one-time sign-in link in a few taps, without editing `access.json` or calling the consent API by hand.

**First-time setup:**
1. In Google Cloud, create an OAuth client of type *Web application*.
2. Add the exact redirect URI shown on `/google`: `<consent public_url>/callback`.
3. On the OAuth consent screen, set the audience to *External* and publish it to *In production*.
4. Enable the Gmail, Calendar and Drive APIs as needed.
5. Paste the client ID and client secret into `/google`. The secret is stored under `GOOGLE_CONNECT_CLIENT_SECRET` and the client settings are saved as `google_client` in `access.json`. You can replace the client later under **Change Google client**: saving the same client again replaces its secret; another client gets its own key (`GOOGLE_CONNECT_CLIENT_SECRET_2`, ...), so services made earlier keep their client and secret.

**Templates:** pick the person's name (shown on the sign-in page), a new service name (the refresh token is stored under `<SERVICE>_REFRESH_TOKEN`), and one of the fixed templates:
- **Gmail: send only** (`https://www.googleapis.com/auth/gmail.send`, no test request; the first send is the test)
- **Gmail: read only** (`https://www.googleapis.com/auth/gmail.readonly`, test `/gmail/v1/users/me/profile`)
- **Gmail: read and send** (`gmail.readonly` and `gmail.send` in one sign-in, test `/gmail/v1/users/me/profile`). Use Limit access on the Agents page to give an agent only some paths, e.g. methods `["POST"]` and paths `["/gmail/v1/users/me/messages/send"]`.
- **Calendar** (`https://www.googleapis.com/auth/calendar`, test `/calendar/v3/users/me/calendarList`)
- **Drive: files it creates or opens** (`https://www.googleapis.com/auth/drive.file`, test `/drive/v3/about?fields=user`)
- **YouTube Analytics: read only** (`yt-analytics.readonly` and `youtube.readonly`, base `https://youtubeanalytics.googleapis.com`, test `/v2/reports?ids=channel==MINE&…&metrics=views`). The Analytics API answers only on that host. Sign in with the Google account that owns the channel.
- **YouTube: channel and videos, read only** (`youtube.readonly`, base `https://www.googleapis.com`, test `/youtube/v3/channels?part=id&mine=true`), for video titles and lists next to the Analytics reports. It is a separate service with its own sign-in, because its API is on another host.
- Both YouTube APIs must be enabled in the Google Cloud project of the client (APIs & Services → Library: "YouTube Analytics API" and "YouTube Data API v3").

Submitting adds the service and returns a one-time link valid for one hour (served with `Cache-Control: no-store`). Send it only to that person; after they connect, grant an agent access on the **Agents** page. Listed Google services also have a **New link** button for reconnecting.

**Limits to know:**
- **Testing mode expiry:** if the Google OAuth consent screen is left in *Testing*, Google expires refresh tokens after 7 days. Publish it to *In production* so tokens keep working.
- **Unverified app screen:** Gmail and Calendar scopes on an app Google has not verified show Google's "unverified app" warning; the person can continue via *Advanced*.
- **Google Workspace:** a Workspace administrator can block unverified or third-party OAuth apps for accounts in their domain; those accounts need the app allowlisted by their admin.

## From the dashboard: Connect a Microsoft 365 account

The dashboard's **Microsoft 365** page (`/microsoft`) lets the owner add per-account Microsoft Graph services and connect them either with Microsoft's public client (link sign-in with PKCE or device code sign-in, no app registration) or with their own multi-tenant Microsoft Entra app (one-time sign-in links and device code sign-in).

**Option 1 — Public client (no Entra app registration):**
1. On `/microsoft`, click **Use Microsoft's public client (Graph Command Line Tools)**. This saves `microsoft_client` with Microsoft's first-party public client ID (`14d82eec-204b-4c2f-b7e8-296a70dab67e`) and no client secret.
2. Add a service (tenant, service name, template).
3. In the accounts table, click **Sign in with a link** (recommended — Entra security defaults block device code sign-in with `AADSTS530035`):
   - Open the sign-in link in a new tab on any device, sign in, and accept.
   - The browser ends on a "can't connect" page at `http://localhost/?code=…&state=…`.
   - Copy that full address and paste it into the dashboard's **Paste the address from the page that would not load** field, enter the dashboard password, and submit.
   - The sign-in attempt and code are single-use and expire in 10 minutes. The pasted address holds a one-time authorization code, so paste it only into the keyring dashboard.
4. For tenants that allow device code sign-in, you can also click **Sign in with a code**, open the verification link on any device, enter the code, sign in, and accept, then refresh `/microsoft` to see the status change to **Connected**.
5. **Risks to know:** the tenant may block user consent or device code sign-in (via Conditional Access, security defaults, or consent settings); Microsoft may restrict first-party client use at any time.

**Option 2 — Your own Entra app (when `consent` is enabled in `rules.json`):**
1. In the Microsoft Entra admin center, open *App registrations* > *New registration*.
2. Set the supported account type to *Accounts in any organizational directory (multitenant)*, platform *Web*, and redirect URI to the exact `<consent public_url>/callback` shown on `/microsoft`.
3. If the portal refuses an `http://127.0.0.1` redirect URI for Web (for local tests), add it in the app's *Manifest* under `redirectUris` (or `web.redirectUris`).
4. Under *API permissions*, add *Microsoft Graph* > *Delegated permissions* for the template you will use (`Files.Read.All`, `Sites.Read.All`, `Files.ReadWrite.All`, `Sites.ReadWrite.All`, `Mail.Read`, `Mail.Send`, `User.Read`, `offline_access`).
5. Under *Certificates & secrets* > *New client secret*, copy the secret's *Value* (not its Secret ID).
6. Paste the Application (client) ID (a GUID) and secret value into `/microsoft`. The secret is stored under `MICROSOFT_CONNECT_CLIENT_SECRET` and the client settings are saved as `microsoft_client` in `access.json`. Changing to a different client later allocates `MICROSOFT_CONNECT_CLIENT_SECRET_2`, ... so services made earlier keep their client, secret, and listing.

**Tenant field and templates:** pick the **Tenant** (an organisation's DNS domain such as `arcana.ventures`, a tenant GUID, `organizations`, or `common`), a new service name (refresh token stored under `<SERVICE>_REFRESH_TOKEN`), and one of the fixed templates:
- **Files and sites, read only** (`Files.Read.All`, `Sites.Read.All`, `User.Read`, `offline_access`, test `/v1.0/me`)
- **Files and sites, read and write** (`Files.ReadWrite.All`, `Sites.ReadWrite.All`, `User.Read`, `offline_access`, test `/v1.0/me`). Grant agents `GET` only if they should only read.
- **Mail, read only** (`Mail.Read`, `User.Read`, `offline_access`, test `/v1.0/me`)
- **Mail, read and send** (`Mail.Read`, `Mail.Send`, `User.Read`, `offline_access`, test `/v1.0/me`)
- **Files, sites and mail (read and send)** (`Files.ReadWrite.All`, `Sites.ReadWrite.All`, `Mail.Read`, `Mail.Send`, `User.Read`, `offline_access`, test `/v1.0/me`)

Note that `Mail.Send` lets an agent send any mail as the user: grant it only to agents that should send, and use **Limit access** on the grant (for example, methods `POST` and paths `/v1.0/me/sendMail`, plus `GET` on `/v1.0/me/messages` and `/v1.0/me/mailFolders` for reading).

**Changing permissions:** on `/google` and `/microsoft`, each listed service has a **Change permissions** form that replaces its `oauth2.scopes` and sets `test_path` to match the chosen template (clearing it if the template has none) without deleting the stored key or losing agent grants. Only templates for the service's API base are offered (create a new service for another API). The existing refresh token keeps working with its old scopes until you sign in again to use the new permissions. On Microsoft, if the tenant blocks user consent, an admin may need to approve again using the admin-consent URL shown after the change.

Submitting adds the service with `https://login.microsoftonline.com/<tenant>/oauth2/v2.0/authorize` (own app only), `https://login.microsoftonline.com/<tenant>/oauth2/v2.0/devicecode`, `https://login.microsoftonline.com/<tenant>/oauth2/v2.0/token`, and `prompt=select_account`. With a public client, the page offers **Sign in with a link** (auth code + PKCE) and **Sign in with a code**; with an own app, it offers both **New link** (valid for one hour, `Cache-Control: no-store`) and **Sign in with a code**.

**Admin consent, guests and limits to know:**
- **Admin consent:** if an organisation requires admin approval for outside apps, its admin opens `https://login.microsoftonline.com/<tenant>/adminconsent?client_id=<client id>` (shown on `/microsoft` with the real client ID and tenant once a service exists). After approving, the admin can close the page that follows (Entra redirects to `/callback` with `admin_consent=True` and no code, which shows an error page).
- **Guest accounts:** Microsoft Graph tokens must come from the resource tenant, not the guest's home tenant. Enter the resource tenant's domain in the **Tenant** field.
- **Conditional Access:** the initial token exchange and every subsequent refresh come from the keyring machine's network, so Conditional Access policies that restrict IP addresses or require compliant devices must allow it.
- **Refresh token rotation:** when Microsoft returns a new `refresh_token` on refresh, keyring stores it under the service's key automatically. If a connection goes unused past Microsoft's inactivity window (~90 days) or is revoked, reconnect the account with **Sign in with a code** or **New link** on `/microsoft`.
- **Sign-in notices and daily checks:** when a `notify` channel is configured in `rules.json`, keyring sends one owner notice as soon as a provider rejects a sign-in (`invalid_grant`, `invalid_client`, `unauthorized_client`), and warns 48 hours and 12 hours before a known sign-in expiry (`refresh_token_expires_in`, such as Google's 7-day Testing limit). Connected OAuth2 sign-ins are checked about once a day in the background so unused accounts do not fail silently. Notices name only the affected services and the dashboard link, never tokens, codes, email addresses or provider text. State is kept in `<store>.oauth-notices.json` (mode 600) so restarts do not repeat notices.
