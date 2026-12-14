# @assistant-ui/better-auth-dbsc

**Device Bound Session Credentials for Better Auth: a stolen session cookie stops working on any other machine.**

When a browser with DBSC support signs in, it creates a key in the TPM. Today that means Chrome 146+ on Windows. Every few minutes the browser proves it still holds the key. The server accepts the session only alongside a short-lived cookie that only that key can renew. Cookies copied to another machine stop working within five minutes.

Browsers without DBSC ignore the registration header and keep using the normal Better Auth session. Nothing changes for them.

```sh
pnpm add @assistant-ui/better-auth-dbsc
```

```ts
import { betterAuth } from "better-auth";
import { dbsc } from "@assistant-ui/better-auth-dbsc";

export const auth = betterAuth({
  database,
  emailAndPassword: { enabled: true },
  plugins: [dbsc()], // first, so no other plugin's hook sees a session before it
});
```

Then add the `dbscSession` table (see [Schema](#schema)). If your own `hooks.before` reads the session, see [Hook order](#hook-order).

## What it does not do

- It does not protect sessions in browsers without DBSC. They work exactly as before, unless you refuse them on chosen paths with [`freshProof`](#freshproof-sensitive-actions).
- It does not stop malware running on the user's machine right now, because that malware can ask the TPM to sign. It stops cookies from being stolen and used somewhere else later.
- It does not work for bearer-token clients. A bearer client can't renew the bound cookie, so a bound session is refused over `Authorization: Bearer` unless the same request also carries that session's live bound cookie. Unbound sessions keep working over bearer. See [Other ways a session arrives](#other-ways-a-session-arrives).
- It has not been tested against real Chrome. See [Limits](#limits).

The threats it covers, and the ones it doesn't, are mapped in [docs/threat-model.md](docs/threat-model.md).
Report a vulnerability privately, as described in [SECURITY.md](SECURITY.md).

## How it works

```
sign-in ──▶ 200 + Secure-Session-Registration: (ES256 RS256);path="/api/auth/dbsc/register";challenge="c1"
                                  │
browser makes a TPM key, signs c1 ▼
POST /api/auth/dbsc/register   Secure-Session-Response: <JWT, jti=c1, jwk=public key>
        ◀── 200 session config + Set-Cookie: better-auth.dbsc_token (5 min)
            Secure-Session-Challenge: "c2";id="better-auth"

… 5 minutes later, before the next request …
POST /api/auth/dbsc/refresh    Sec-Secure-Session-Id: "better-auth"
        ◀── 403 + Secure-Session-Challenge: "c3"   (browser signs c3 and retries)
POST /api/auth/dbsc/refresh    Secure-Session-Response: <JWT, jti=c3>
        ◀── 200 + fresh dbsc_token + next challenge
        ◀── 200 {"continue": false} when the session is gone, unbound, or DBSC is off
```

Only a session the request created is offered registration: sign-up, and sign-in by any method, a second factor included. A request that sets a session it didn't create gets no offer. That covers `multiSession()`'s `/multi-session/set-active` and `oneTimeToken()`'s `/one-time-token/verify`, which a copied cookie can reach, so offering them would let a thief bind the owner's session to the thief's key. The response must also set the new session as the session cookie, because DBSC binds a cookie. `deviceAuthorization()`'s `/device/token` hands its session out as an `access_token` instead, for a device code a copied cookie can approve, so it gets no offer either. Neither does a sign-in that `oauthPopup()` completes: it also hands the session token to the page that opened the popup, which sends it as `Authorization: Bearer` from a cross-site iframe, where the bound cookie can't go. See [Limits](#limits).

Some endpoints replace the session they're called with: `twoFactor()`'s enable, disable, and TOTP enrollment through `/two-factor/verify-totp`. With `allowPasswordless`, a user without a password needs nothing but the session cookie for those. So a session that replaces an unbound one stays unbound. It's offered registration only when the request carries a live bound cookie for the session it replaces.

Challenges are stateless: an HMAC under your Better Auth secret, bound to the session token and to one purpose (`register` or `refresh`). Issuing one writes nothing. A refresh proof is spent with one atomic write after its signature verifies, so a replay loses and garbage spends nothing.

Every request then goes through one check:

| Session | Bound cookie | Result |
|---|---|---|
| Not bound | any | Allowed. This is every browser without DBSC. |
| Bound | live, and minted for this session | Allowed. |
| Bound | missing, expired, or for another session | The session cookie is dropped from the request, so every endpoint sees a signed-out user and `getSession` returns `null`. With `bearer()` installed and `Authorization: Bearer`: `401 DBSC_CREDENTIAL_REQUIRED`. |

Dropping the cookie, rather than revoking the session, means someone holding a copied cookie can't sign the owner out. Sign-in and sign-up still work for that request, so a user whose key is gone signs in again and gets a new session.

The check runs on every Better Auth endpoint and on `auth.api.*` calls from your own routes, such as `auth.api.getSession({ headers })`. With `enforcement.enabled: false` it still runs and reports `credential_missing`, but drops and refuses nothing. See [`enforcement.enabled`](#options).

With `bearer()` installed, `auth.api.getSession` throws `401 DBSC_CREDENTIAL_REQUIRED` for a bound session's token sent as `Authorization: Bearer` without its bound cookie, instead of returning `null`. Catch it in your routes and answer 401, as the example's `/me` does.

### Other ways a session arrives

The check reads every session token in the request, not only the session cookie, because plugins can hand an endpoint a different one:

- **`bearer()`** turns `Authorization: Bearer <token>` into the session cookie in its own hook. That hook may run after this one and rebuilds the cookie header from the original request, so dropping a cookie can't be relied on. The rule is: a request with `Authorization: Bearer` that carries any bound session, through the cookie, the bearer token, a `multiSession()` cookie or `admin_session`, gets `401 DBSC_CREDENTIAL_REQUIRED` unless the bound cookie proves every bound session in it and the session cookie and the bearer token name that one session (or no session). So the bound browser can still send its own session as a bearer token, a bearer token that isn't a session token (an OAuth access token) is left alone, and plain sessions over bearer work as before. A stolen token is refused however it is sent: as a bearer token, next to the copied cookie, or next to the thief's own session cookie. Without `bearer()`, nothing in Better Auth reads a session from `Authorization`, so the check ignores the header.
- **`multiSession()`** keeps a `<session cookie>_multi-<token>` cookie per signed-in account. A copied one is dropped like the session cookie, so it can't list, switch to, or revoke the owner's session. In a DBSC browser only one session at a time has a live bound cookie, so switching back to another bound account there means signing in to it again, and sign-out revokes only the sessions the request proves. The others expire as usual. Switching to a plain account doesn't offer DBSC either: sign in to it again to bind it. Every account registers under the same `session_identifier`, so the browser keeps only the latest one, and each request reports every other bound account as `credential_missing` with `via: "multi-session"`. See [Limits](#limits).
- **`admin()`** keeps the admin's own session token in an `admin_session` cookie while they impersonate someone, and `/admin/stop-impersonating` swaps it back in. A copied one naming a bound session without its live bound cookie is dropped too, so it can't hand the admin's session or profile to whoever holds a copy of the impersonation session. The impersonation session is never offered DBSC, because registering it under the same `session_identifier` would replace the admin's own DBSC session. While the admin impersonates, the browser keeps refreshing the admin's session through `admin_session`, still with the admin's key, so stopping restores it bound. See [Limits](#limits).
- **A session already read in the request.** Better Auth keeps the first session read in a request on `ctx.context.session` and answers every later read from it, `sessionMiddleware` included. A hook that runs before the check can fill it from a copied cookie. The check treats that session like the others: if the bound cookie doesn't prove it, or the server no longer has it, it's cleared and the endpoint reads the checked request again. Cookies are dropped from the request at once, so hooks that run after the check never see them. See [Hook order](#hook-order).
- **A session another plugin builds from its own credential.** `apiKey({ enableSessionForAPIKeys: true })` from `@better-auth/api-key` reads an API key header and puts a session for the key's user on `ctx.context.session`, with no session row behind it. Nothing binds it, so `freshProof` treats it as plain: `unbound: "deny"` refuses it, and `"fresh-session"` passes it, because `apiKey()` dates it to the request. Better Auth's own fresh-session check passes it for the same reason. The check sees it only when `apiKey()`'s hook runs first, so list `apiKey()` before `dbsc()`: see [Hook order](#hook-order). `getDbscStatus` and `requireFreshProof` read the session cookie and the bearer token only, so a request that carries only an API key gets `no-session` from them.
- **A cookie name sent twice.** Better Auth's readers disagree on which copy of a repeated name counts: most read the first, and `bearer()` rebuilds the cookie header keeping the last. So the check reads every copy of the session cookie, each `multiSession()` cookie and `admin_session`, and verifies each copy's signature on its own. A copy naming a bound session the request doesn't prove is dropped, the other copies stay, and the endpoint reads the first copy left. With `Authorization: Bearer`, such a copy gets the request `401 DBSC_CREDENTIAL_REQUIRED` instead. Browsers send a name twice when two cookies differ by Path or Domain, such as a stale copy left after an app changes `crossSubDomainCookies` or the cookie path. A stale copy naming a still-live bound session doesn't sign the user out, but it's reported as `credential_missing` on every request, and over bearer every request is refused, until that session ends or the copy is cleared. Registration and refresh read every copy too, so the session bound since keeps refreshing: see [Limits](#limits).

With enforcement enabled, a server-side session lookup that finds no live session takes precedence over Better Auth's session cookie cache. DBSC status and fresh-proof helpers accept bearer authentication through Better Auth's installed bearer plugin and honor its signature policy.

Helpers that read cookies without calling Better Auth are outside this check. `getCookieCache()` decodes the `session.cookieCache` cookie on its own, so in middleware it answers a copied pair of cookies with the owner's session; `getSessionCookie()` only says a cookie is there. Treat both as hints for redirects, and authorize with `auth.api.getSession({ headers })`. The same goes for a third-party plugin that carries a session token somewhere this list doesn't name.

### Hook order

Better Auth runs your `hooks.before` first, then each plugin's before hooks in the order of `plugins`. The check runs in `dbsc()`'s before hook. Any hook can read the session, and a hook that runs before the check sees the session as the request carried it, copied cookie included. The check then clears that session for the endpoint, but that hook has already seen it and may have acted on it, and a hook that saves what it read can make a later request act on the copied session. So `dbsc()` refuses to start when `anonymous()` or `username()` comes before it: `anonymous()`'s hook saves the session it read for account linking, and `username()`'s hook on `/update-user` reads the session. It finds them by `id` in `plugins` as it starts, so it misses a plugin listed under another `id`, a plugin whose `init` reorders `plugins`, and `plugins` changed after startup.

- **Put `dbsc()` first in `plugins`.** Then no other plugin's hook runs before the check. `dbsc()` doesn't refuse every plugin whose hook reads the session: `sso()` from `@better-auth/sso` with `saml.enableSingleLogout` reads it in its hook on `/sign-out`, so list `sso()` after `dbsc()`.
- **Except `apiKey()`, when it turns API keys into sessions: list it before `dbsc()`.** `freshProof` applies to the sessions that exist when `dbsc()`'s hook runs, and `apiKey()` builds its session in its own hook. Listed after `dbsc()`, an API key passes `unbound: "deny"`. Listing it first is safe: its hook reads only the API key header, looks the key up, and loads its user. It never reads a cookie or the session, so it can't pick up a copied cookie. Your own `customAPIKeyGetter` and `customAPIKeyValidator` run in that hook, so keep session reads out of them. Another plugin that builds a session from its own credential goes first too, once you've checked that its hook reads no cookie and no session.

```ts
plugins: [apiKey({ enableSessionForAPIKeys: true }), dbsc(), ...otherPlugins],
```

- **If your `hooks.before` reads the session, call `enforce` first.** No plugin can run before `hooks.before`, so it runs the check itself:

```ts
import { betterAuth } from "better-auth";
import { createAuthMiddleware, getSessionFromCtx } from "better-auth/api";
import { dbsc } from "@assistant-ui/better-auth-dbsc";

const dbscPlugin = dbsc();

export const auth = betterAuth({
  plugins: [dbscPlugin],
  hooks: {
    before: createAuthMiddleware(async (ctx) => {
      await dbscPlugin.enforce(ctx);
      const session = await getSessionFromCtx(ctx); // null for a copied cookie
      // ...your own checks
    }),
  },
});
```

`enforce(ctx)` runs the check of `dbsc()`'s hook on the request in hand. It drops the same cookies and throws the same `401 DBSC_CREDENTIAL_REQUIRED` for a bearer request, so let that error propagate. It does nothing where the hook does nothing: while `enabled` is off and on `enforcement.exclude` paths. With `enforcement.enabled: false` it does nothing either, and `dbsc()`'s hook reports what it finds, once. `dbsc()`'s own hook still runs later. It finds the request already checked, so nothing is dropped or reported twice, and it applies `freshProof`.

A session read before the check also queues that session's cookies for the response: the session cookie and, with `session.cookieCache`, the cookie cache. When the check drops the session, `dbsc()` removes them from the response too. The hook that read it has still run, so put `dbsc()` first in `plugins`, and call `enforce(ctx)` first in your own `hooks.before`.

## Schema

One table, one row per bound session, deleted with its session:

| Column | Type | Purpose |
|---|---|---|
| `sessionId` | string, unique, references `session.id` | The bound session. |
| `userId` | string, indexed, references `user.id` | Its user, for listing a user's bound devices. |
| `publicKey` | string | The device's public JWK, JSON-encoded, with `alg`. |
| `thumbprint` | string | RFC 7638 thumbprint of the key. |
| `lastRefreshAt` | date | Issue time of the newest refresh challenge spent. Older ones are refused. |
| `lastFreshProofAt` | date | Issue time of the newest fresh-proof challenge spent. |
| `proofCount` | number | How many proofs this binding has spent. |
| `createdAt` | date | When the session was bound. |

Generate the migration for your database the usual way:

```sh
npx @better-auth/cli generate   # or: npx @better-auth/cli migrate
```

The SQLite output is checked in at [`migrations/sqlite/0001_dbsc_session.sql`](migrations/sqlite/0001_dbsc_session.sql) and regenerated with `pnpm generate:migrations`. Rename the model or its fields with `schema`, for example `dbsc({ schema: { dbscSession: { modelName: "dbsc_session" } } })`.

To keep bindings somewhere else, such as Redis, KV, or an existing table, pass a [`store`](#store). `dbsc()` then declares no table, and refuses `schema`: rename the table where it's declared, as [Store](#store) shows.

## Options

Every option is optional. The shape follows Better Auth's own plugins:
- **Optional features** are an object with `enabled`, like `session.cookieCache`.
- **Durations** are `maxAge` or `expiresIn`, in seconds.
- **Callbacks:** `onEvent` gets every DBSC event, like the Stripe plugin's `onEvent`, and `shouldRegister` decides which sessions are offered DBSC.
- **Protocol details** live under `advanced`.

These are the defaults:

```ts
dbsc({
  enabled: true, // or () => flags.dbsc, read on every request
  algorithms: ["ES256", "RS256"],
  boundCookieMaxAge: 300,
  challengeExpiresIn: 300,
  scope: { origin: undefined, includeSite: false, exclude: [], rules: [] },
  enforcement: { enabled: true, exclude: [] },
  freshProof: undefined, // { paths, unbound: "allow", expiresIn: 60 }
  rateLimit: { enabled: true, window: 60, max: 600 }, // per session
  onEvent: undefined, // (event) => void
  shouldRegister: undefined, // (ctx) => boolean
  now: Date.now, // the clock, for tests
  store: undefined, // the dbscSession table through Better Auth's adapter
  schema: undefined, // rename the model or its fields
  advanced: {
    sessionIdentifier: "better-auth",
    allowedRefreshInitiators: ["*"],
    headers: "both", // "standard" | "legacy" | "both"
  },
});
```

Invalid options throw at startup with every problem listed at once:

```
BetterAuthError: Invalid dbsc() options:
  - `boundCookieMaxAge` must be a positive integer.
  - `onEvent` must be a function.
```

| Option | What it controls |
|---|---|
| `enabled` | A kill switch, read on every request. Off means nothing is read, written, advertised, or refused. Bound sessions fall back to the plain cookie at once, and browsers are told to end their DBSC sessions at their next refresh. Turning it back on restores every binding. |
| `algorithms` | Signing algorithms offered, in preference order. Only `ES256` and `RS256` are accepted. |
| `boundCookieMaxAge` | Seconds a copied cookie keeps working. Shorter means more refreshes. |
| `challengeExpiresIn` | Seconds a registration or refresh challenge is accepted. |
| `scope.origin` | The origin the DBSC session covers. Defaults to the origin of Better Auth's `baseURL`. A proof is accepted when its `aud` is on this origin or on `baseURL`'s, where the browser sends it. |
| `scope.includeSite` | Cover every subdomain of the site. The browser accepts this only when `scope.origin` is the site itself. On `app.example.com`, set `scope: { origin: "https://example.com", includeSite: true }`, keep Better Auth's `baseURL` on `https://app.example.com`, the address the browser calls, and serve `{ "registering_origins": ["https://app.example.com"] }` as JSON from `https://example.com/.well-known/device-bound-sessions`. The browser fetches that file before it registers and drops the session without it. On `example.com` itself, the default `scope.origin` is already the site and no file is needed. |
| `scope.exclude` | Path prefixes the browser never holds for a refresh, such as `/assets/`. The DBSC endpoints are always excluded. |
| `scope.rules` | Raw `scope_specification` entries, sent after `exclude`, for anything `exclude` can't express. |
| `enforcement.enabled` | `true` drops the cookie of a bound session that has no live bound cookie. `false` is for rollouts: sessions are bound and every request is still checked, and `onEvent` gets `credential_missing` exactly as with enforcement, but nothing is dropped or refused and the endpoint gets the request as it arrived. Watch the events, then turn it on. The check costs the same reads either way: the session and its binding for each session token a request carries (see [Limits](#limits)). `freshProof` needs it on: `dbsc()` refuses to start rather than skip its proofs. |
| `enforcement.exclude` | Paths left alone, such as `["/health/"]`. A trailing `/` matches child paths. A `freshProof` path can't be excluded: `dbsc()` refuses to start rather than skip its proof. |
| `freshProof` | Paths that need a proof made after the request arrived. See [freshProof](#freshproof-sensitive-actions). |
| `rateLimit` | Per-session limit on `/dbsc/register` and `/dbsc/refresh`: at most `max` requests to each in `window` seconds, in each of two budgets. A request whose challenge was issued for the session counts once that checks out, before its proof's signature is checked. Any other request that reaches a live session, such as a refresh without a proof or a registration with an expired challenge, counts against a budget of its own as soon as its session is read, so it can't spend what the browser's proofs need. Only a client holding a session's cookie can use up its budgets. Past one, the request gets `429 DBSC_RATE_LIMITED` with `X-Retry-After`, nothing is spent, and no event is sent. A site that can set cookies for the auth host, such as a sibling subdomain, can still plant its own session cookie under the refresh path, which the browser sends first, and the owner's refresh after a restart or idle time is then charged to the planted session. Once the planter has used up that budget, that refresh gets `429`, and the DBSC draft keeps the session for a later refresh (not tested in Chrome); a `__Host-` session cookie can't be planted: see D2 in the [threat model](docs/threat-model.md) for how to set one and its limits. Counts live in Better Auth's rate-limit storage (`rateLimit.storage`, or `customStorage`), and the limit applies while Better Auth's limiter is on, which is in production by default. Better Auth's per-address limit doesn't apply to either path: see [Limits](#limits). |
| `onEvent` | Receives registrations, refreshes, refusals, and theft signals. See [Events](#events). |
| `shouldRegister` | Decides per sign-in whether to offer DBSC, for example only for some users. It runs only for a session the request created, not one it refreshed or switched to. Return `false` to skip. |
| `now` | The clock in milliseconds, for tests. |
| `store` | A `DbscStore`, or `(ctx) => DbscStore`, to keep bindings outside the default table. See [Store](#store). |
| `schema` | Renames the default store's `dbscSession` model or its fields. Refused next to `store`, which gets no table: rename the table where it's declared, as [Store](#store) shows. |
| `advanced.sessionIdentifier` | The browser keys DBSC sessions by site and this value. One value per app means a new sign-in replaces the old DBSC session instead of adding another. Give apps that share a site different values. |
| `advanced.allowedRefreshInitiators` | Hosts whose links and redirects may trigger a refresh, besides the session's own origin (or its site, with `scope.includeSite`). Browsers compare each entry to the requesting page's host: `*` matches any host, `*.example.com` matches subdomains of `example.com` but not `example.com` itself, and any other entry must equal the host, lowercase, with no scheme, port, or path. Write `idp.example.com`, not `https://idp.example.com`. An entry no host can match makes `dbsc()` refuse to start, with the corrected form in the error. `["*"]` lets a user coming back from an OAuth provider arrive signed in. `[]` adds no hosts. |
| `advanced.headers` | `"standard"` sends `Secure-Session-*`, from the W3C draft and shipping Chrome. `"legacy"` sends `Sec-Session-*`, from the origin trial. `"both"` sends both. Request headers are always read under both names. |

## freshProof: sensitive actions

The bound cookie lives five minutes, so a thief who copies it inside that window can use it until it expires. For endpoints whose effects outlast that window, such as adding a passkey, changing the email, or deleting the account, ask for a proof made after the request arrived:

```ts
dbsc({
  freshProof: {
    paths: {
      "/change-email": {},
      "/passkey/add-passkey": {},
      "/delete-user": { unbound: "deny" }, // only from a device-bound session
    },
    unbound: "fresh-session", // everything else: plain sessions must be recent
    expiresIn: 60,
  },
});
```

With `twoFactor()`, list `/two-factor/enable`, `/two-factor/disable`, and `/two-factor/verify-totp` too. Each can replace a bound session with one that's offered DBSC, `/two-factor/verify-totp` when it finishes a TOTP enrollment, so someone holding both cookies inside the bound-cookie window could bind the replacement to their own key and sign the owner out. A sign-in's second factor carries no session, so it still passes without a proof.

On a bound session, the first attempt is refused with `403 DBSC_FRESH_PROOF_REQUIRED` and its bound cookie removed. The refusal comes before the endpoint runs, so nothing has changed yet. [`dbscClient()`](#client) sends the call once more. The browser sees the bound cookie gone, holds the request, refreshes with its key, and then sends it, and that retry passes once. A copied cookie can't answer, however fresh it is: the refresh writes the challenge's nonce into the new bound cookie, and only a cookie that names the challenge answers it. No clocks are compared, so instances whose clocks differ can't make an old cookie look newer. A thief's retry is refused like the first attempt.

A navigation (`Sec-Fetch-Mode: navigate`), such as a link to `/oauth2/authorize` or a form post, gets `307` back to the same URL instead, because the browser would show a JSON 403 to the user. The browser holds the redirected request, refreshes with its key, and follows it. A `307` keeps a form post's method and body.

An endpoint that another endpoint runs inside the same request is checked once. The OAuth provider's consent and continue endpoints re-enter `/oauth2/authorize` through the hook pipeline, so listing both `/oauth2/consent` and `/oauth2/authorize` asks for one proof, not two.

Run one sensitive action at a time. The browser keeps one fresh-proof challenge, in one cookie, so when two different `freshProof` actions are sent together, the challenge set last replaces the other. One refresh answers only the challenge the browser kept: after the retries, one action has run and the other comes back `403 DBSC_FRESH_PROOF_REQUIRED` with nothing changed. Sent again through `dbscClient()` or `fetchWithFreshProof`, it passes. The same action sent twice at once runs once, and the second copy is refused.

`unbound` decides what sessions that aren't bound get on those paths:
- `"allow"` passes them.
- `"fresh-session"` passes them only while they're younger than Better Auth's `session.freshAge`, else `403 SESSION_NOT_FRESH`.
- `"deny"` refuses them with `403 DBSC_BINDING_REQUIRED`.

These see the sessions the session cookie and the bearer token carry. They see a session another plugin builds, such as `apiKey()`'s, only when that plugin's hook runs before `dbsc()`'s. See [Hook order](#hook-order).

For your own routes, call the same check from server code, before the route changes anything:

```ts
import { DBSC_ERROR_CODES } from "@assistant-ui/better-auth-dbsc";

const { headers, response } = await auth.api.requireFreshProof({
  headers: request.headers,
  body: { action: "export-data" },
  returnHeaders: true,
});

if (response.state === "challenge") {
  // `headers` removes the bound cookie, so the browser refreshes before the retry.
  return Response.json(DBSC_ERROR_CODES.DBSC_FRESH_PROOF_REQUIRED, { status: 403, headers });
}
// "answered": bound, and proven since the challenge.
// "unbound", "no-session", "off": apply your own policy.
```

Then call the route with `fetchWithFreshProof`, which takes the same arguments as `fetch`:

```ts
import { fetchWithFreshProof } from "@assistant-ui/better-auth-dbsc/client";

const response = await fetchWithFreshProof("/api/export", { method: "POST" });
```

It sends the request once more only when the answer is `403` with a JSON body whose `code` is `DBSC_FRESH_PROOF_REQUIRED`, and returns the second answer as it is. Every other answer comes back untouched, body unread. A `Request` is copied before the first send, so its body can go out again. A `ReadableStream` body can't be sent twice, so its refusal comes back as it is.

A server action returns a value, not a response, so neither `dbscClient()` nor `fetchWithFreshProof` sees its refusal. `nextCookies()` doesn't send the refusal's cookies either: it copies `Set-Cookie` in an after hook, and Better Auth skips after hooks when a before hook refuses the request. So catch the refusal, send its cookies yourself, and return the code:

```ts
"use server";
import { cookies, headers } from "next/headers";
import { APIError } from "better-auth/api";
import { parseSetCookieHeader } from "better-auth/cookies";

export async function changeName(name: string) {
  try {
    await auth.api.updateUser({ headers: await headers(), body: { name } });
    return { ok: true };
  } catch (error) {
    if (!(error instanceof APIError) || error.body?.code !== "DBSC_FRESH_PROOF_REQUIRED") {
      throw error;
    }
    // Removes the bound cookie and sets the fresh-proof challenge, one Set-Cookie line each.
    const jar = await cookies();
    for (const line of new Headers(error.headers).getSetCookie()) {
      for (const [cookie, attributes] of parseSetCookieHeader(line)) {
        jar.set(cookie, attributes.value, {
          maxAge: attributes["max-age"],
          expires: attributes.expires,
          path: attributes.path,
          domain: attributes.domain,
          secure: attributes.secure,
          httpOnly: attributes.httponly,
          sameSite: attributes.samesite,
          partitioned: attributes.partitioned,
        });
      }
    }
    return { code: "DBSC_FRESH_PROOF_REQUIRED" };
  }
}
```

Then call the action once more on the client when the code comes back. The browser sees the bound cookie gone, refreshes with its key, and sends the second call:

```ts
let result = await changeName(name);
if (result.code === "DBSC_FRESH_PROOF_REQUIRED") result = await changeName(name);
```

When the action does the sensitive work itself, call `requireFreshProof` instead. It returns rather than throws, so `nextCookies()` sends its cookies, and the client retries the same way:

```ts
const { state } = await auth.api.requireFreshProof({
  headers: await headers(),
  body: { action: "export-data" },
});
if (state === "challenge") return { code: "DBSC_FRESH_PROOF_REQUIRED" };
```

`requireFreshProof` doesn't cover a Better Auth endpoint the action calls: a `freshProof` path asks for its own proof, so catch its refusal as above. `sveltekitCookies()` and `tanstackStartCookies()` also copy `Set-Cookie` only in an after hook, so in SvelteKit and TanStack Start send a refusal's cookies through the framework's cookie API the same way.

`requireFreshProof` is server-only and has no HTTP route.

## Status

`GET /api/auth/dbsc/get-status`, `auth.api.getDbscStatus({ headers })`, or `authClient.dbsc.getStatus()` answers `{ state }`:

| `state` | Meaning |
|---|---|
| `"bound"` | Bound to a device key and proven by a live bound cookie. |
| `"unbound"` | A plain session. |
| `"no-session"` | Signed out, or a bound session without its cookie. Also a request that carries only another plugin's credential, such as an API key: status reads the session cookie and the bearer token. |
| `"off"` | `enabled` is false. |

## Events

```ts
dbsc({
  onEvent(event, ctx) {
    metrics.increment(`dbsc.${event.type}`);
    // Anyone can send these, as often as they like, and they name no session.
    if (event.type === "terminated") return;
    auditLog.write({
      ...event,
      // Your proxy's client-IP header: Better Auth doesn't export the one it uses.
      ipAddress: ctx?.headers?.get("x-forwarded-for") ?? null,
      userAgent: ctx?.headers?.get("user-agent") ?? null,
      path: ctx?.path ?? null,
    });
    // A lead, not a verdict: see below.
    if (event.type === "proof_rejected") securityReview.flag(event.userId);
  },
  shouldRegister: (ctx) => !ctx.context.newSession?.user.email.endsWith("@bots.example.com"),
});
```

`proof_rejected` alone doesn't prove theft. A browser sends one when its own session has ended but a stale copy of the session cookie, naming another bound session, is still in its jar (see [Limits](#limits)). Check the IP address and user agent in the audit log before signing the user out everywhere.

`terminated` carries no session or user id, and anyone can trigger it. A refresh with any `Sec-Secure-Session-Id` and no session cookie reports one every time, however many arrive (see [Limits](#limits)). Count it, but don't write each one to storage.

The second argument is the request that caused the event, so an audit log can record where a theft signal came from. It's `null` only for `released` when Better Auth deletes a session outside a request. It holds the request's cookies, so copy fields from it and never log it whole.

| `type` | When |
|---|---|
| `registered` | The request created a session binding. Concurrent retries with the same key share that binding and emit one event. |
| `released` | A binding ended because Better Auth deleted its session: sign-out, revocation, a deleted user, or an expired session. The reverse of `registered`, so an audit log can show when a device stopped holding a session. Not reported for sessions a bulk delete removes past Better Auth's hook limit: see [Store](#store). |
| `registration_refused` | With a `reason`: `invalid_challenge`, `invalid_proof`, `bound_to_other_key`, or `disabled`. |
| `refreshed` | A bound cookie was renewed. |
| `refresh_challenged` | With a `reason`: `missing_proof` (normal), `stale_challenge`, or `replayed`. |
| `proof_rejected` | A refresh answered a live challenge with a proof the bound key's check refused. `reason` is the `DbscError` code. `INVALID_SIGNATURE` means the bound key didn't sign it, the strongest theft signal. `AUDIENCE_MISMATCH` means it did, for an origin that is neither `baseURL`'s nor `scope.origin`, which points to your setup. The binding is untouched. |
| `credential_missing` | A bound session arrived without its bound cookie, `via` `cookie`, `bearer`, `multi-session` or `admin-session`. Once per session per request, with `enforcement.enabled: false` too. One now and then is normal. A burst `via` `cookie`, `bearer` or `admin-session` points to a copied cookie. `via: "multi-session"` also comes on every request from a browser with several accounts bound through `multiSession()`, so filter alerts by `via`. |
| `fresh_proof_challenged`, `fresh_proof_answered` | The `freshProof` round trip, with the `action`. |
| `unbound_refused` | A plain session was refused on a `freshProof` path, with the `policy`. For a session another plugin built, `sessionId` is the id that plugin gave it: `apiKey()` uses the key's id. |
| `terminated` | The browser was told to end its DBSC session: `disabled`, `no_session`, `not_bound`, or `other_identifier`. No ids, and anyone can trigger it: see above. |

Register and refresh called through `auth.api` with neither `baseURL` nor `scope.origin` have no origin to check a proof's `aud` against. They throw a `BetterAuthError` that says so, instead of reporting `registration_refused` or `proof_rejected`.

Events carry session ids, user ids, and reason codes, never keys, challenges, or cookies. `onEvent` runs through Better Auth's background task handler when one is configured. If it throws, the error is logged and the response doesn't change.

## Endpoints

| Path | Server | Client | Called by |
|---|---|---|---|
| `POST /dbsc/register` | `auth.api.registerDbscSession` | — | The browser, after sign-in. |
| `POST /dbsc/refresh` | `auth.api.refreshDbscSession` | — | The browser, when the bound cookie lapses. |
| `GET /dbsc/get-status` | `auth.api.getDbscStatus` | `authClient.dbsc.getStatus` | Your app. |
| none, server-only | `auth.api.requireFreshProof` | — | Your server code. |

The three HTTP endpoints carry OpenAPI metadata, so Better Auth's `openAPI()` plugin documents them.

## Error codes

`DBSC_ERROR_CODES` is built with Better Auth's `defineErrorCodes`, and each entry is a `{ code, message }`. Errors are thrown with `APIError.from`, and the codes are on `$ERROR_CODES` for both the server and the client plugin.

| Code | Status | When |
|---|---|---|
| `DBSC_CREDENTIAL_REQUIRED` | 401 | With `bearer()` installed, a request with `Authorization: Bearer` carried a bound session without its live bound cookie, or alongside another session. |
| `DBSC_FRESH_PROOF_REQUIRED` | 403 | A `freshProof` path needs a proof the browser hasn't made yet. |
| `DBSC_BINDING_REQUIRED` | 403 | A `freshProof` path with `unbound: "deny"` got a plain session. |
| `SESSION_NOT_FRESH` | 403 | Better Auth's own code, for `unbound: "fresh-session"`. |
| `DBSC_CHALLENGE_REQUIRED` | 403 | A refresh needs a proof over the new challenge. The browser retries. |
| `DBSC_RATE_LIMITED` | 429 | The session sent more than `rateLimit.max` registrations or refreshes with a valid challenge in `rateLimit.window` seconds, or more than `rateLimit.max` without one. `X-Retry-After` says how many seconds until it can again. |
| `DBSC_SESSION_ID_REQUIRED` | 400 | A refresh without `Sec-Secure-Session-Id`, so not from the browser. |
| `DBSC_DISABLED`, `DBSC_PROOF_REQUIRED`, `DBSC_INVALID_CHALLENGE`, `DBSC_INVALID_PROOF`, `DBSC_BOUND_TO_OTHER_KEY` | 400 | A registration was refused. `DBSC_INVALID_PROOF` carries the `DbscError` as its `cause`. |
| `DBSC_SESSION_REQUIRED` | 401 | A registration without a signed-in session. |

## Store

```ts
interface DbscStore {
  find(sessionId: string): Promise<DbscBinding | null>;
  bind(binding: DbscBinding): Promise<boolean>; // false if the session was already bound
  spend(sessionId: string, kind: "refresh" | "fresh-proof", issuedAtMs: number): Promise<boolean>;
  delete(sessionId: string): Promise<void>; // the session ended: drop the binding and its spend state
}
```

`delete` runs from Better Auth's session delete hook: sign-out, `revoke-session(s)`, a deleted user, or an expired session it comes across. A bulk delete doesn't run it for every session. When one call deletes a user's sessions together (`revoke-sessions`, deleting the user, an admin ban, a password reset or change that revokes sessions), Better Auth runs the delete hooks only for the rows its `findMany` returns. That read stops at `advanced.database.defaultFindManyLimit`, 100 by default, and every matching session is deleted anyway. So for a user with more sessions than that, the rest get no `delete` call and no `released` event, whichever store you use. Their bindings can't be used, because their sessions are gone, but a custom store keeps them until you prune them.

The default `dbscSession` table doesn't need the hook for this. Its `sessionId` references `session.id` with `on delete cascade`, so the database removes the row with its session. That holds only where the database enforces foreign keys. Better Auth's MongoDB and memory adapters, and SQLite with `PRAGMA foreign_keys` off, don't, so treat the default table there like a custom store.

Prune bindings whose session is gone or expired, the way you prune sessions. That covers what a bulk delete leaves behind, and sessions that expire unseen, which Better Auth leaves in place. Don't expire a binding on a fixed TTL: sessions roll forward, and a binding that lapses before its session turns it back into a plain session. If sessions live only in `secondaryStorage`, Better Auth runs no delete hooks, so pruning is all there is.

`bind` and `spend` must be atomic. Of two racing registrations, at most one binds, and of two requests carrying the same proof, at most one spends. `spend` also refuses a challenge older than the newest one spent. The default store does this with one guarded `incrementOne`. `createMemoryDbscStore()` is there for tests and single-instance development.

With `onEvent` set, `find` can run inside a Better Auth transaction. The session delete hook calls it to know whether to report `released`, and since Better Auth 1.7.8, `/change-password` and password resets that revoke sessions delete them in a transaction. The default store, and any store built on `createAdapterDbscStore`, reads through that transaction. Any other store that reads through Better Auth's adapter has to do the same: get the adapter from `getCurrentAdapter(context.adapter)`, exported by `better-auth`, on each call. Inside a transaction it returns the transaction's adapter, and outside one it returns `context.adapter`. Reading through `context.adapter` inside the transaction waits for a connection the transaction holds: forever on SQLite, and on a connection pool whenever every connection is taken. `delete` runs after the transaction commits, and a store on its own connection, such as Redis, isn't affected.

If sessions live only in `secondaryStorage`, the default store refuses to start, because its rows reference `session.id`. Set `session.storeSessionInDatabase: true` or pass a `store`.

Without `database`, the default store refuses to start too. Better Auth then keeps its tables in the memory of each process, so a session bound on one instance would count as unbound on the others, which would accept a copy of its session cookie. Set `database`, or pass a `store` with its own backend that every instance shares, such as Redis.

With a custom `store`, `dbsc()` declares no `dbscSession` table, so migrations don't create one and nothing references `session`. A table an earlier migration created stays, because Better Auth's migrate never drops one. A store that keeps using that table, such as one built on `createAdapterDbscStore`, has to declare it, because Better Auth's adapter only reads models a plugin declares. Without that, every request that carries a session fails with `Model "dbscSession" not found in schema`:

```ts
import { createAdapterDbscStore, dbsc, dbscSchema } from "@assistant-ui/better-auth-dbsc";

plugins: [
  dbsc({ store: (ctx) => createAdapterDbscStore(ctx.adapter) }),
  { id: "dbsc-session-table", schema: structuredClone(dbscSchema) },
],
```

Pass a copy, not `dbscSchema` itself: Better Auth 1.7.0 writes into the schema a plugin gives it, such as the resolved name of a renamed `session` model, and every other user of `dbscSchema` in the process would see the change.

If sessions live only in `secondaryStorage`, Better Auth creates no `session` table, so declare `sessionId` without its reference to `session.id`. With it, the table references one that doesn't exist: on SQLite, every registration fails with `no such table: main.session`, and the session stays unbound:

```ts
const table = structuredClone(dbscSchema).dbscSession;
const { references: _, ...sessionId } = table.fields.sessionId;

plugins: [
  dbsc({ store: (ctx) => createAdapterDbscStore(ctx.adapter) }),
  {
    id: "dbsc-session-table",
    schema: { dbscSession: { ...table, fields: { ...table.fields, sessionId } } },
  },
],
```

Nothing then deletes a row when its session ends, sign-out included, because Better Auth runs no session delete hooks there. Prune the rows, as described above.

To rename that table or its fields, rename them where it's declared. `dbsc()` refuses `schema` next to `store`, because it declares no table to rename. On 0.3.0 it declared the renamed table for any store, so an app that passed both keeps its table, and the bindings in it, this way:

```ts
const table = structuredClone(dbscSchema).dbscSession;

plugins: [
  dbsc({ store }),
  {
    id: "dbsc-session-table",
    schema: {
      dbscSession: {
        ...table,
        modelName: "dbsc_session",
        fields: { ...table.fields, sessionId: { ...table.fields.sessionId, fieldName: "session_id" } },
      },
    },
  },
],
```

Without `database`, such a store has the default store's problem: Better Auth keeps the declared table in the memory of each process. So `dbsc()` with a custom `store` refuses to start without `database` when any plugin declares the `dbscSession` model, renamed or not. Set `database`, or keep bindings in a store with its own backend, such as Redis, and stop declaring the table.

That check only looks for the `dbscSession` key. Without `database`, two other kinds of store also keep bindings in the memory of one process, so a copy of a session cookie bound on one instance works on another: a store that reads through Better Auth's adapter under any other model name, such as a table declared as `dbscBinding`, and `createMemoryDbscStore()`. `dbsc()` starts with either, so without `database`, use a store with its own backend.

## Client

The browser drives DBSC by itself. The client plugin adds types, the error codes, `getStatus`, and the [`freshProof`](#freshproof-sensitive-actions) retry:

```ts
import { createAuthClient } from "better-auth/react";
import { dbscClient } from "@assistant-ui/better-auth-dbsc/client";

export const authClient = createAuthClient({ plugins: [dbscClient()] });
const { data } = await authClient.dbsc.getStatus(); // { state: "bound" | ... }
```

With `dbscClient()` installed, any `authClient` call refused with `403 DBSC_FRESH_PROOF_REQUIRED`, such as `authClient.changeEmail()` on a `freshProof` path, is sent once more with the same method, headers, and body. The call returns the second answer, refusal or not. Other answers are untouched. `onResponse` hooks in `fetchOptions` run before the retry and see the first answer; `onSuccess` and `onError` see the second. For your own routes, use [`fetchWithFreshProof`](#freshproof-sensitive-actions).

## Building blocks

`@assistant-ui/better-auth-dbsc/core` exports the protocol pieces without Better Auth, for another framework or your own middleware:

```ts
import {
  formatRegistrationHeader,
  formatChallengeHeader,
  verifyRegistrationProof,
  verifyRefreshProof,
  createDbscChallenge,
  readDbscChallenge,
  createBoundToken,
  readBoundToken,
  createFreshProofToken,
  readFreshProofToken,
  readFreshProofNonce,
} from "@assistant-ui/better-auth-dbsc/core";

const { publicKey, thumbprint } = await verifyRegistrationProof(jwt, {
  challenge,
  expectedOrigin: "https://app.example.com",
});
```

Failures throw `DbscError` with a stable `code`: `MALFORMED_PROOF`, `UNSUPPORTED_ALGORITHM`, `UNSUPPORTED_TYPE`, `INVALID_PUBLIC_KEY`, `INVALID_SIGNATURE`, `CHALLENGE_MISMATCH`, `AUTHORIZATION_MISMATCH`, or `AUDIENCE_MISMATCH`.

## Try it locally

You don't need Chrome to exercise the cryptography. The tests play the browser with [`jose`](https://github.com/panva/jose). They create ES256 and RS256 key pairs, sign registration and refresh proofs, and send them to a real Better Auth instance on in-memory SQLite.

```sh
pnpm install
pnpm test        # registration, refresh, replay races, enforcement, freshProof, events, threat model
pnpm example     # http://localhost:3000: a sign-up form and a protected /me route
                 # listens on 127.0.0.1 (HOST to change); random secret per run unless BETTER_AUTH_SECRET
```

CI runs lint, format, typecheck, tests, the build and a check of the packed tarball on Node 22 and 24, plus the tests against Better Auth 1.7.0, the oldest release `peerDependencies` admits.

## Releasing

`main` only takes pull requests, so a release is a pull request plus a tag:

```sh
git switch -c release/vX.Y.Z origin/main
pnpm release                      # bumpp: asks for the version, bumps package.json, commits "chore: release vX.Y.Z"
# or, without prompts:
pnpm release --release X.Y.Z --yes
git push -u origin HEAD && gh pr create --fill
# once the pull request is squash-merged:
git fetch origin && git tag vX.Y.Z origin/main && git push origin vX.Y.Z
```

The tag runs the release workflow in the `npm-publish` environment, which waits for a required reviewer other than whoever pushed the tag, and accepts only `v*` tags. Only maintainers can create `v*` tags, and nobody can move or delete one. It checks the tag against `package.json`, runs every check again, publishes to npm with provenance through trusted publishing (no npm token), and creates the GitHub release. A version already on npm (such as a first release published by hand) skips the publish and still gets its GitHub release. A prerelease such as `0.2.0-beta.1` publishes under the `next` dist-tag.

npm's trusted publisher must name the environment: `npm trust github @assistant-ui/better-auth-dbsc --repo assistant-ui/better-auth-dbsc --file release.yml --env npm-publish --allow-publish`.

## Limits

- **Not tested against real Chrome.** The wire format follows the W3C Editor's Draft (November 2026). Because Chrome builds have differed, the proof parser also accepts the key in the payload (`jwk` or `key`) and a string `iat`. Try it on Chrome 146+ on Windows before relying on it.
- **One sensitive action at a time.** Of two different `freshProof` actions sent together, one is still refused after the client's retry, with nothing changed, and passes when sent again (see [freshProof](#freshproof-sensitive-actions)). The browser keeps one challenge cookie, and `spend` refuses a challenge older than the newest one spent, so even two kept challenges would both pass only if their retries arrived in the order they were issued. Answering both needs spend state per action, a change to `DbscStore` and the `dbscSession` table.
- **Paths outside `freshProof` stay exposed for up to `boundCookieMaxAge`.** Someone who copies both cookies can use them until the bound cookie expires.
- **`freshProof` sees another plugin's session only when that plugin runs first.** With `apiKey()` listed after `dbsc()`, an API key reaches a path with `unbound: "deny"`. List it first: see [Hook order](#hook-order).
- **Impersonation sessions aren't bound.** `admin()`'s impersonation session is never offered DBSC, so a copy of it works on another machine as the impersonated user until it ends: an hour by default, set by `impersonationSessionDuration`. The admin's own session stays bound.
- **One bound account per browser.** With `multiSession()`, only the latest account to register stays bound in a browser. Every request then reports each other bound account as `credential_missing` with `via: "multi-session"`, so don't alert on that `via` alone.
- **DBSC requests are limited per session, not per address.** Better Auth's limiter counts requests by address before it knows their session, so a flood from an address the browser shares, or in production from any client without a usable `x-forwarded-for`, would refuse the browser's refresh and registration. `/dbsc/register` and `/dbsc/refresh` skip it unless your `rateLimit.customRules` names them by their exact path, such as `"/dbsc/refresh": { window: 60, max: 100 }`. A wildcard such as `"/dbsc/*"` limits `/dbsc/get-status` but never these two, because Better Auth applies the first rule that matches and `dbsc()`'s exact ones come first. A request with a live session cookie but no challenge issued for that session counts against the session's budget for requests without one as soon as the session is read. Past that budget, the request reads only its session (and the rate-limit storage), gets `429`, and sends no event. A request without a live session isn't counted: it reads nothing without a validly signed session cookie and looks the session up once with one, and refresh reports each such request as `terminated`, however many arrive. A copied session cookie can use up both of its session's budgets, and the owner's refreshes then get `429` until the copy stops. A refresh that signs the challenge from the browser's last answer counts only against the budget for valid challenges, which the copy uses up only by asking for challenges and sending proofs over them. Chromium keeps that challenge in memory, though, so its first refresh after a restart has none, and one more than `challengeExpiresIn` seconds after the last answer, as after the tab sat idle, has an expired one. Those count against the other budget. Meanwhile the owner's bound cookie lapses and the browser reads as signed out. Nothing is revoked, and the binding still refuses the copy.
- **DBSC requests skip Better Auth's origin check.** The browser's registration and refresh requests aren't guaranteed to carry `Origin`. On those two endpoints the CSRF defense is the signed proof over a server challenge, and refresh also requires the `Sec-Secure-Session-Id` header, which a page can't send cross-site without a preflight.
- **No stateless mode.** Without `database` or `secondaryStorage`, Better Auth keeps sessions only in the cookie cache and in the memory of the process that created them. `dbsc()` looks up each request's session on the server, so every other instance, and the same one after a restart, would sign them out. It refuses to start there instead: set `database`.
- **Two database reads per request for each session token it carries.** The gate reads the session and its binding (`findSession`, then the `dbscSession` row) to know whether a bound cookie is required. This happens on every Better Auth call, `getSession` included, even with `session.cookieCache` on, and with `enforcement.enabled: false` too, where it only reports. Each `multiSession()` or `admin_session` cookie adds two more, and so does a session that an earlier hook cached from somewhere the request doesn't carry a session token, such as an API key. Without `multiSession()` installed, `_multi-` cookies cost nothing: nothing else in Better Auth reads them, so the check skips them.
- **Only a session the request created, and set as the session cookie, is offered DBSC.** A session reached through `multiSession()`'s `/multi-session/set-active` or `oneTimeToken()`'s `/one-time-token/verify` stays unbound until the user signs in again in that browser. So does a session an endpoint creates in place of the unbound one it was called with, such as `twoFactor()`'s enable or disable, or `/change-password` with `revokeOtherSessions`. Signing in again still gets an offer, though `multiSession()` then deletes the browser's older session of that user. A session handed out only as a token, such as `deviceAuthorization()`'s `access_token`, is never bound, so `unbound: "deny"` refuses it over `Authorization: Bearer` too.
- **Sign-ins through `oauthPopup()` aren't bound.** Its callback sets the session cookie in the popup and also posts the session token to the page that opened it. A page in a cross-site iframe sends that token as `Authorization: Bearer` without the popup's cookies, so a bound session would refuse every one of its calls. The server can't tell an embedded page from a top-level one, so no session `oauthPopup()` completes is offered DBSC, and a copy of it works elsewhere, as in a browser without DBSC. An app whose pages are never embedded loses the binding for popup sign-ins too, and no option brings it back, because `shouldRegister` can only skip an offer. A redirect sign-in through `signIn.social` is still offered DBSC with `oauthPopup()` installed, unless the browser holds the marker cookie of a popup sign-in it didn't finish, which lasts up to 10 minutes. Better Auth then answers the callback with its popup page instead of the redirect, and the session isn't offered. A marker planted by a site that can set cookies for the auth host, such as a sibling subdomain, does the same.
- **Sign-ins from a server action aren't bound.** The offer is the `Secure-Session-Registration` response header. A Next.js server action can't send response headers, and `nextCookies()` forwards only `Set-Cookie`, as `sveltekitCookies()` and `tanstackStartCookies()` do, so the browser never sees the offer. Sign in over HTTP to get the binding: with `authClient`, or from a route handler that returns Better Auth's `Response`, such as `auth.api.signInEmail({ body, headers, asResponse: true })`.
- **`/device/approve` hands out a new session.** With `deviceAuthorization()`, approving a device code gives whatever device polls for it a session for the approving user, and a copied cookie can approve a code the thief started. That session stays unbound, but it is a new one. If you use `unbound: "deny"`, put `/device/approve` in `freshProof` too, so a copied cookie can't approve a device for itself.
- **A stale copy of the session cookie can cost a refresh round trip, and send a false `proof_rejected` after sign-out.** After an app changes `crossSubDomainCookies` or the cookie path, a browser can keep the old cookie and send it first. Registration binds the copy its challenge was issued for, and refresh renews the copy whose bound key signed the proof, so the session bound since keeps working. Register and refresh answers carry a challenge for that session, so a browser that signs the last challenge it got refreshes in one request. Without one, it gets the first copy's challenge, then a second 403 with its own session's, then the cookie. Chrome's handling of a second 403 in a row hasn't been tested. Once the user signs out, the browser's key still answers refreshes, now for the stale copy alone, and every proof it signs reports `proof_rejected`. A stale copy naming a plain session isn't dropped, so endpoints act as that session, as Better Auth does without `dbsc()`. Expire the old cookie under its old Path or Domain when you make that change.
- **A bulk delete past 100 sessions skips `delete` and `released` for the rest.** Better Auth runs session delete hooks only for the first `advanced.database.defaultFindManyLimit` rows. The default table's cascade still removes those bindings where the database enforces foreign keys. A custom store has to prune them. See [Store](#store).
- **The `authorization` registration parameter isn't sent.** `verifyRegistrationProof` checks it when you pass one.
- **Only the SQLite migration is checked in.** Postgres and MySQL come from the Better Auth CLI and haven't been tested here.
