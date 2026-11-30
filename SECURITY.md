# Security policy

`@assistant-ui/better-auth-dbsc` decides whether a request may act as a session, so a bug here can be an authentication bypass. Please report one privately.

## Reporting a vulnerability

Use [GitHub's private vulnerability reporting](https://github.com/assistant-ui/better-auth-dbsc/security/advisories/new) (the repository's **Security** tab, then **Report a vulnerability**). Don't open a public issue or pull request for it.

A useful report names the version, the Better Auth version and plugins in use, and the request or sequence of requests that gets through. A failing test against `test/plugin.test.ts` is the fastest way to show it.

Fixes ship in the next release with a GitHub security advisory that credits the reporter, unless you'd rather not be named.

## Supported versions

Only the latest release gets fixes. Upgrade before reporting if you can.

| Version | Supported |
|---|---|
| 0.2.0 and later | Yes |
| 0.1.1 and earlier | No. 0.2.0 fixes a bound session read by another hook before `dbsc()`'s check took effect, which let a copied cookie act as the owner. 0.1.0 and earlier also miss 0.1.1's fixes for stored device-key validation on refresh and revoked sessions served from the cookie cache. |

## What counts

In scope: any way a bound session acts without its device proving it (through any cookie, header, or plugin that carries a session token), proof or challenge verification, the bound and fresh-proof cookies, and the `/core` helpers.

Out of scope, as described in [docs/threat-model.md](docs/threat-model.md): malware running on the user's machine, browsers without DBSC, cookies read by `getCookieCache()` or `getSessionCookie()` in your own middleware, and access to your database.
