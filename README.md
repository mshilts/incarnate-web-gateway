# incarnate-web-gateway

`incarnate-web-gateway` is the planned browser-native edge gateway for Incarnate.
It is a small Go service that will sit between `https://play.inc-realm.com` and
the private Java AI socket on the game VM.

Status: production-readiness implementation slice. It compiles, has focused
security-oriented unit tests, implements WebAuthn login/registration ceremony
state, signs Java gateway-control commands, issues server-side session cookies,
and proxies authenticated browser WebSockets to the private Java AI socket.
The browser client and its assets are hosted separately.

## Why This Exists

The current desktop and agent path is:

```text
Browser or agent -> local @inc-realm/bridge -> SSH tunnel -> Java AI socket
```

That is the right model for operators, local development, and AI agents because
OpenSSH owns host trust, transport security, and key management. It is the wrong
model for ordinary phone browsers because a phone browser cannot install and run
the local bridge.

The browser-native path is:

```text
Browser -> Cloudflare edge -> Cloudflare Tunnel -> incarnate-web-gateway -> Java AI socket
```

The gateway terminates the public web surface. Java stays private.

## Security Model

The gateway is deliberately narrow:

- strict configured origins only, no wildcard origins
- explicit WebAuthn RP ID and RP name
- short-lived opaque browser sessions stored server-side
- `HttpOnly`, `Secure`, same-site cookies when sessions are issued
- HMAC-signed gateway assertions for Java control commands
- request body and future WebSocket frame limits
- rate limits on public auth routes
- no gameplay logic
- no account-file parsing or writes
- no payment handling
- no admin UI
- no plugin execution
- no database in the first version

Java remains authoritative for account existence, credential activation,
character allowlists, roster state, and every gameplay command.

## Passkeys

Passkeys are the intended browser credential. There are two registration paths:

1. New normal browser players create an account and first passkey through the
   public signup ceremony.
2. Existing non-god accounts can add another passkey with a short-lived pairing
   token minted from a trusted bridge session.
3. The gateway verifies the WebAuthn ceremony.
4. The gateway asks Java, over a local HMAC-protected command, to create/store
   the account or credential.
5. Login or signup creates a short-lived opaque browser session.
6. `/play/ws` opens only after origin and session checks pass.

The configured God account uses the same single passkey prompt as other accounts. Java
independently verifies the signed assertion and may return a short-lived opaque
privileged-session grant. The gateway retains that grant only in server-side
session state. It never returns it to the browser. God sessions are limited to
one hour total and fifteen minutes idle. God account passkey enrollment and
recovery require SSH. The browser reports pending approval and receives no
session until the owner approves the credential over SSH and signs in.

Registration claims opaque pairing tokens through Java with a signed
`gateway_pairing_claim` command before starting the WebAuthn ceremony. The old
`pairingToken=account:<accountName>` shortcut is disabled by default and exists
only for explicitly configured local development.

## Relationship To `@inc-realm/bridge`

`@inc-realm/bridge` remains the SSH-first path for desktop users, operators,
local development, and AI agents.

This gateway is the phone/browser path. It does not replace the bridge. It
exists because browser-native play needs HTTPS, WebAuthn, cookies, and WSS at a
public origin without making the preserved Java runtime a public web terminator.

## Repository Shape

```text
cmd/incarnate-web-gateway/main.go
internal/config/
internal/httpapi/
internal/passkeys/
internal/session/
internal/javawire/
internal/ratelimit/
internal/audit/
systemd/incarnate-web-gateway.service
docs/configuration.md
docs/security.md
docs/deployment-cloudflare-tunnel.md
docs/latency.md
```

## Build And Test

```sh
make check
make bench
make run
```

The default bind address is `127.0.0.1:8789`.

## Configuration

The gateway is configured by environment variables:

```text
INCARNATE_GATEWAY_BIND=127.0.0.1:8789
INCARNATE_GATEWAY_PUBLIC_ORIGIN=https://play.inc-realm.com
INCARNATE_GATEWAY_ALLOWED_ORIGINS=https://play.inc-realm.com
INCARNATE_GATEWAY_RP_ID=inc-realm.com
INCARNATE_GATEWAY_RP_NAME=Incarnate
INCARNATE_GATEWAY_JAVA_HOST=127.0.0.1
INCARNATE_GATEWAY_JAVA_PORT=8083
INCARNATE_GATEWAY_ID=prod-play-gateway-1
INCARNATE_GATEWAY_HMAC_SECRET=change-me-at-least-32-bytes-long
INCARNATE_GATEWAY_HMAC_SECRET_FILE=/etc/incarnate/web-gateway.hmac
INCARNATE_GATEWAY_SESSION_SECRET_FILE=/etc/incarnate/web-gateway.session
INCARNATE_GATEWAY_ALLOW_LOCAL_ACCOUNT_PAIRING=false
INCARNATE_GATEWAY_COOKIE_SECURE=true
INCARNATE_GATEWAY_JAVA_TIMEOUT=10s
INCARNATE_GATEWAY_LOG_LEVEL=info
INCARNATE_GATEWAY_MAX_HEADER_BYTES=16384
INCARNATE_GATEWAY_CLIENT_IP_HEADER=CF-Connecting-IP
INCARNATE_GATEWAY_TRUSTED_PROXY_CIDRS=127.0.0.1/32,::1/128
```

Production must use explicit HTTPS origins. Wildcards are rejected. The service
fails closed on malformed typed configuration and requires loopback bind and
Java backend addresses.

See [docs/configuration.md](docs/configuration.md) for the full list.

## Current Routes

- `GET /healthz`
- `POST /auth/passkey/login/options`
- `POST /auth/passkey/login/verify`
- `POST /auth/passkey/register/options`
- `POST /auth/passkey/register/verify`
- `POST /auth/passkey/signup/options`
- `POST /auth/passkey/signup/verify`
- `GET /play/ws`

The passkey routes require exact configured origins, strict JSON request bodies,
and Java credential lookup/register commands. `login/verify` sets an opaque
`HttpOnly` session cookie. `/play/ws` requires the session cookie, starts a
signed `gateway_session_begin` Java session, and proxies bounded JSON frames
only after Java accepts the session. The gateway does not serve browser files.

## Release

`v0.1.0` is the first clean skeleton tag when tests pass.

The machine endpoints `/agent/ws` and `/account/ws` are disabled by default.
Set `INCARNATE_GATEWAY_AGENT_ENABLED=true` or
`INCARNATE_GATEWAY_ACCOUNT_ENABLED=true` only with a compatible Java server.
They reject Origin, Cookie, query strings and request bodies. Each completes the upgrade, then opens a signed, class-bound Java connection
and requires an affirmative acknowledgement before sending hello; Java remains responsible for authentication and authorization.
Agent sessions negotiate capabilities and authenticate before play. Account
sessions allow only the scoped key, pairing and recovery operations; recovery status and veto require signed authentication. Each account socket permits one operation; adding a key permits its begin and complete messages. Recovery initiation, verification and finalization are not exposed.

Initial per-process limits are 32 agent connections and 8 account connections,
with at most 8 agent and 2 account connections per client IP,
20 agent upgrades, 5 account upgrades, and 3 signup attempts per client IP per minute, 30 seconds
for authentication, a 45-second absolute account-session lifetime, a 30-minute
authenticated agent idle timeout (pings do not extend it), 100 frames per second per connection, and the
configured frame size, capped at 65,536 bytes for client frames and 64 JSON nesting levels. Writes have a 10-second deadline and ping every 25
seconds. These conservative provisional limits require measurement before any
rollout; proxy address trust must be configured correctly. No release is implied.

Machine upgrades complete before Java is dialed. A Java admission failure therefore closes the upgraded socket without sending hello. Machine route events record route, duration and redacted reason only; limit buckets are capped at 16,384 per limiter.

Account access also gates POST `/api/recovery/request`, POST `/api/recovery/verify`
and passkey registration with an email ticket. Anonymous account sockets accept
a single recovery request, verification or key enrollment ceremony. Signed
owner operations can grant character access and cancel recovery. A pairing
invite grants limited play. A recovery ticket replaces owner credentials after
Java enforces the hold. Keep request bodies, codes and tickets out of logs.
