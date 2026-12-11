# Family Connect

A containerized private family web chat with email invitations, realtime rooms, PostgreSQL history, and administrator IP/audit logs. Users can belong to multiple families and switch between them; chatrooms and family-administrator permissions are restricted to the currently selected family.

## Run locally

1. Copy `.env.example` to `.env`.
2. Set `POSTGRES_PASSWORD`, `SESSION_SECRET`, `INITIAL_ADMIN_EMAIL`, and `INITIAL_ADMIN_PASSWORD`. The initial administrator is created only when that email does not already exist. The application refuses to start when required secrets are missing.
3. Run:

   ```sh
   BUILD_COMMIT=$(git rev-parse --short=12 HEAD) docker compose up --build
   ```

4. Open `http://localhost:3000`.
5. Open `http://localhost:8025` to view local invitation and room-notification emails.

For PowerShell, run `$env:BUILD_COMMIT = git rev-parse --short=12 HEAD` before `docker compose up --build`. The footer shows the package version and commit supplied at build time. Builds without `BUILD_COMMIT` show “Commit unavailable”; the commit identifies the checkout, not uncommitted changes.

If Docker requires `sudo`, use `sudo env BUILD_COMMIT="$(git rev-parse --short=12 HEAD)" docker compose up -d --build` so the build receives the hash.

## Public HTTP and HTTPS

The `caddy` service listens publicly on ports 80 and 443. For the configured `DOMAIN`, Caddy:

- obtains and renews a Let's Encrypt certificate automatically;
- redirects HTTP requests to HTTPS;
- proxies HTTPS and WebSocket traffic to the app;
- forwards the proxy-observed client IP.

Before starting Caddy, point the domain's DNS A record (and AAAA record, if used) to this server, and permit inbound TCP 80 and TCP 443 through the firewall/router. The domain must be publicly reachable on those ports for the ACME challenge. Set `DOMAIN`, `ACME_EMAIL`, `APP_URL=https://your-domain`, `COOKIE_SECURE=auto`, `TRUST_PROXY=true`, and `CLIENT_IP_HEADER=x-forwarded-for` in `.env`.

The app port is bound to `127.0.0.1:3000`, so production visitors cannot bypass Caddy and spoof forwarded IP headers. Local administrative access remains available at `http://localhost:3000`.

The initial account is a platform administrator. It can create families, invite users, add or remove family memberships, set family-admin roles separately for each membership, and delete any chatroom. A family administrator can manage users and rooms only within its currently selected family. A user must retain at least one family membership. Family-code sessions remain restricted to the family used to sign in.

On first startup after upgrading, existing users' family assignments and roles are copied into memberships; existing accounts, rooms, and messages are retained. Before upgrading, back up both the PostgreSQL data and uploads volume, and test the backup and upgrade on a separate deployment. Do not remove the existing volumes.

The integration test requires `TEST_DATABASE_URL` pointing to an empty, disposable PostgreSQL database. Run `npm test` with that variable set; without it, the database test is skipped.

Families can also set a code of at least 12 characters. A member may use that code from the sign-in page, select an active family identity, and receive a two-hour temporary session restricted to the family's `Sala` room. Family-code sessions cannot use administration features or access/create other rooms. `Sala` is automatically created, pinned first, protected from deletion, and accepts plain text without hyperlinks; other rooms are ordered by their latest message activity.

Non-`Sala` rooms support safe clickable links, simple `**bold**`/`*italic*` formatting, and uploaded images. Images are limited to 8 MB and normalized to resized WebP files. Users can also upload profile pictures. All media is private to authenticated members of the same family. Message bubbles show sender IP addresses linked to an external IP geolocation lookup.

Chat history loads 30 messages per page with an older-history button. Search within the selected room to find matching text throughout its history; results are paginated and case-insensitive. New family chat messages are compiled every five minutes and emailed to active family members with direct room links. `DIGEST_INTERVAL_MS` can override the interval, but production should retain `300000`.

## Mail server

The included Mailpit service makes development email self-contained. For production, replace the SMTP settings in `.env` with your SMTP server's `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURE`, `SMTP_USER`, `SMTP_PASS`, and `MAIL_FROM` values. Set `APP_URL` to the public application URL so invitation links are reachable.

If SMTP authentication succeeds but delivery returns `452 4.3.1 Insufficient system storage`, the failure is on the configured remote mail server. Free disk space or mailbox/quota capacity there, verify that its mail queue filesystem is writable, and then retry. The application rolls back the invitation so it does not create a user without sending the activation email.

## Data and security

- Chat messages, accounts, rooms, sessions, invitations, login attempts, and audit events are stored in the `postgres_data` Docker volume.
- New accounts are inactive until the recipient uses the emailed, expiring invitation link.
- Forgotten passwords use single-use reset links that expire after one hour. Completing a reset invalidates all existing sessions for that account.
- The administrator can see recent audit entries, including client IP addresses and timestamps, for logins, invitations, rooms, and every saved chat message.
- Enable `TRUST_PROXY=true` only when the app is behind one trusted reverse proxy. Set `CLIENT_IP_HEADER` to the client-address header supplied by that proxy (`x-forwarded-for`, `x-real-ip`, or `cf-connecting-ip`). Without a trusted proxy, a Docker port mapping exposes only the Docker bridge/private source address (for example `172.19.0.1`); a server cannot recover the browser's public NAT address from that connection alone.
- For Nginx, configure the proxy to replace `X-Forwarded-For` with the client address and permit access to port 3000 only through the proxy. For Cloudflare, set `CLIENT_IP_HEADER=cf-connecting-ip` and ensure direct-origin access is blocked.
- Production deployments should terminate HTTPS, set `COOKIE_SECURE=true`, use a strong `SESSION_SECRET`, configure real SMTP credentials, and change the initial administrator password before first startup.
- `.env` is ignored by Git. Do not commit or share it; use `.env.example` as the safe template.
