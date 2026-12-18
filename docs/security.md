# Security

This repository is a security boundary. The gateway should stay small enough to
audit.

## Trust Boundaries

```text
Browser
  -> Cloudflare edge
  -> Cloudflare Tunnel
  -> incarnate-web-gateway on 127.0.0.1
  -> Java AI socket on 127.0.0.1
```

Cloudflare controls public exposure and TLS at the edge. It is not the game
identity provider.

The gateway owns browser-facing authentication and perimeter checks. Java owns
account state and gameplay authorization.

## Gateway Responsibilities

- check exact `Origin`
- enforce public request body limits
- enforce future WebSocket frame limits
- issue and validate short-lived opaque browser sessions
- rate limit public auth routes by direct peer IP or a trusted proxy client-IP header
- generate registration challenges and obtain login challenges from Java
- verify WebAuthn responses against the configured RP ID and origin
- sign Java gateway-control commands with HMAC
- log audit events without leaking secrets to clients
- fail closed on malformed security-relevant configuration
- trust Cloudflare client IP headers only from the local tunnel process

## Non-Responsibilities

- gameplay logic
- account-file parsing
- account-file writes
- character authorization rules
- payment handling
- operator UI
- generic OAuth/OIDC provider behavior
- direct Cloudflare API access

## Attack Surface To Keep Small

- public auth endpoints
- `/play/ws` upgrade
- Java backend socket lifecycle
- HMAC command signing
- session cookie handling
- origin and RP ID configuration
- trusted proxy and client-IP header configuration

Every new feature should be tested against those surfaces before it lands.

## Negative Tests Required Before Production

- wildcard origin rejected
- wrong origin rejected for every auth route and `/play/ws`
- invalid int and duration environment values reject startup
- spoofed client-IP headers from untrusted peers ignored
- trailing JSON values rejected on auth request bodies
- expired session rejected
- idle session rejected
- missing HMAC signature rejected by Java
- tampered HMAC payload rejected by Java
- stale Java command rejected by Java
- replayed Java nonce rejected by Java
- expired WebAuthn challenge rejected
- replayed WebAuthn challenge rejected

- oversized HTTP body rejected
- oversized HTTP headers rejected by the Go server
- oversized WebSocket frame rejected
- unauthenticated `/play/ws` rejected

The gateway test suite includes coverage for config parsing, origin allowlisting,
strict JSON request parsing, session lifecycle, cookie issuance, HMAC signing,
fake Java TCP interactions, WebSocket proxy setup, bounded frame handling, and
basic rate limiting. Security regression coverage lives in package-local
`security_test.go` files so it runs as part of `go test ./...` instead of a
separate script.

## Owner passkeys

Java supplies the challenge used by both named and discoverable login options.
After local WebAuthn verification, the gateway forwards the original assertion
components and challenge to Java. For the configured owner, Java independently
verifies the signature against the SSH-approved credential. Any privileged grant
returned by Java remains in the gateway's server side session record and is
forwarded only when that session begins. A grant-bearing session is capped at
one hour total and fifteen minutes idle.

Pairing claims may carry an SSH-gated enrollment grant. The gateway passes that
grant to Java only when storing the new passkey and restricts that ceremony to
ES256. Java's `pendingApproval` result is returned to the browser without
issuing a session. Recovery and approval require SSH.
