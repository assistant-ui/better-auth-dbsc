import type { BetterAuthPlugin, InferOptionSchema, Session } from "better-auth";
import { BASE_ERROR_CODES, BetterAuthError, getCurrentAdapter } from "better-auth";
import { APIError, createAuthEndpoint, createAuthMiddleware } from "better-auth/api";
import { parseSetCookieHeader } from "better-auth/cookies";
import { mergeSchema } from "better-auth/db";
import {
  DBSC_TERMINATE,
  formatCookieAttributes,
  type DbscScopeRule,
  type DbscSessionConfig,
} from "./core/config.ts";
import {
  formatChallengeHeader,
  formatRegistrationHeader,
  getDbscHeaderNames,
  parseSfString,
  readDbscHeader,
  type DbscHeaderNames,
} from "./core/headers.ts";
import {
  DBSC_ALGORITHMS,
  parseProofHeader,
  readUnverifiedChallenge,
  verifyRefreshProof,
  verifyRegistrationProof,
  type DbscAlgorithm,
} from "./core/proof.ts";
import {
  createBoundToken,
  createDbscChallenge,
  createFreshProofToken,
  readBoundToken,
  readDbscChallenge,
  readFreshProofNonce,
  readFreshProofToken,
} from "./core/token.ts";
import {
  createAdapterDbscStore,
  DBSC_MODEL,
  dbscSchema,
  type DbscBinding,
  type DbscStore,
  type DbscStoreAdapter,
} from "./store.ts";
import { DBSC_ERROR_CODES } from "./error-codes.ts";
import { createRateLimiter } from "./rate-limit.ts";
import packageJson from "../package.json" with { type: "json" };

export { DBSC_ERROR_CODES };

export const DBSC_REGISTER_PATH = "/dbsc/register";
export const DBSC_REFRESH_PATH = "/dbsc/refresh";
/** Cookie keys passed to Better Auth's cookie factory, so `advanced.cookies.<key>` applies. */
export const DBSC_COOKIE_KEYS = { bound: "dbsc_token", freshProof: "dbsc_fresh_proof" } as const;

/**
 * What a session that is not bound to a device gets on a `freshProof` path.
 *
 * - `"allow"`: passes; the endpoint's own checks stand. Browsers without DBSC keep working.
 * - `"fresh-session"`: passes only while the session is younger than Better Auth's
 *   `session.freshAge`, else `403 SESSION_NOT_FRESH`.
 * - `"deny"`: `403 DBSC_BINDING_REQUIRED`. Only DBSC browsers get through: use it for
 *   the few routes that must resist malware reading the browser profile.
 */
export type DbscUnboundPolicy = "allow" | "fresh-session" | "deny";

export interface DbscFreshProofRule {
  /** Overrides `freshProof.unbound` for this path. */
  unbound?: DbscUnboundPolicy;
}

export type DbscRefusalReason =
  | "invalid_challenge"
  | "invalid_proof"
  | "bound_to_other_key"
  | "disabled";

/**
 * One DBSC event, for `onEvent`. Events carry session and user ids and reason codes,
 * never keys, challenges, cookies, or tokens.
 */
export type DbscEvent =
  | { type: "registered"; sessionId: string; userId: string }
  /**
   * A binding ended because Better Auth deleted its session: sign-out, revocation, a
   * deleted user, or an expired session it came across. The reverse of `registered`.
   */
  | { type: "released"; sessionId: string; userId: string }
  | { type: "registration_refused"; sessionId: string; userId: string; reason: DbscRefusalReason }
  | { type: "refreshed"; sessionId: string; userId: string }
  | {
      type: "refresh_challenged";
      sessionId: string;
      userId: string;
      reason: "missing_proof" | "stale_challenge" | "replayed";
    }
  /**
   * A refresh for a bound session answered a live challenge with a proof the bound key's
   * check refused, with the `DbscError` code as `reason`. `INVALID_SIGNATURE`, a proof the
   * bound key did not sign, is the strongest theft signal. `AUDIENCE_MISMATCH` is the bound
   * key's proof for another origin, which points to the setup. The binding is untouched. A
   * browser whose own session ended sends one too while a stale copy of the session cookie,
   * naming another bound session, is still in its jar, so check before revoking.
   */
  | { type: "proof_rejected"; sessionId: string; userId: string; reason: string }
  /**
   * A bound session arrived without a live bound cookie and was treated as signed out.
   * Expected now and then from a real browser. A burst `via` `cookie`, `bearer`, or
   * `admin-session` points to a copied cookie. `multi-session` also comes on every request
   * from a browser with several accounts bound through `multiSession()`.
   */
  | {
      type: "credential_missing";
      sessionId: string;
      userId: string;
      via: DbscCarrier;
    }
  | { type: "fresh_proof_challenged"; sessionId: string; userId: string; action: string }
  | { type: "fresh_proof_answered"; sessionId: string; userId: string; action: string }
  | {
      type: "unbound_refused";
      sessionId: string;
      userId: string;
      action: string;
      policy: DbscUnboundPolicy;
    }
  | { type: "terminated"; reason: "disabled" | "no_session" | "not_bound" | "other_identifier" };

/** Where a request carries a session token: see `dbsc()`'s gate. */
export type DbscCarrier = "cookie" | "bearer" | "multi-session" | "admin-session";

type HookContext = Parameters<Parameters<typeof createAuthMiddleware>[0]>[0];
type AuthContext = HookContext["context"];
type Awaitable<T> = T | Promise<T>;

export interface DbscOptions {
  /**
   * Turns DBSC on or off, read on every request. Off means nothing is read, written,
   * advertised, or refused: bound sessions fall back to the plain session cookie at once,
   * and browsers are told to end their DBSC sessions at the next refresh. Turning it back
   * on restores every binding.
   * @default true
   */
  enabled?: boolean | (() => Awaitable<boolean>);
  /**
   * Signing algorithms offered to the browser, in preference order.
   * @default ["ES256", "RS256"]
   */
  algorithms?: DbscAlgorithm[];
  /**
   * Lifetime of the bound cookie, in seconds. When it lapses, the browser holds the next
   * request and renews the cookie by signing a challenge with the device key.
   * @default 300
   */
  boundCookieMaxAge?: number;
  /**
   * How long a registration or refresh challenge is accepted after it is issued, in seconds.
   * @default 300
   */
  challengeExpiresIn?: number;
  /** The DBSC session scope sent to the browser. */
  scope?: {
    /**
     * The origin the DBSC session covers. A proof's `aud` may name it or the origin of
     * `baseURL`, where the browser sends the proof. Defaults to the origin of Better Auth's
     * `baseURL`.
     */
    origin?: string;
    /**
     * Cover every subdomain of the site, not only the origin. The browser accepts this only
     * when `origin` is the site itself, so on `app.example.com` set `origin` to
     * `https://example.com`. On a subdomain the browser first checks
     * `/.well-known/device-bound-sessions` on the site.
     * @default false
     */
    includeSite?: boolean;
    /**
     * Path prefixes the browser never holds a request for, such as static assets. The
     * DBSC endpoints themselves are always excluded.
     */
    exclude?: string[];
    /** Raw `scope_specification` rules, sent after `exclude`. */
    rules?: DbscScopeRule[];
  };
  /**
   * What happens to a bound session that arrives without a live bound cookie: its session
   * cookie (and any `multiSession()` or `admin_session` cookie naming it) is dropped from
   * the request, as if absent. Every endpoint then behaves as signed out, `getSession`
   * answers `null`, and the session itself is untouched, so a copied cookie can never sign
   * the owner out. With `bearer()` installed, a request with `Authorization: Bearer` that
   * carries a bound session is refused with 401 unless the bound cookie proves it and the
   * bearer token names that same session.
   */
  enforcement?: {
    /**
     * `false` is for rollouts: sessions are bound and every request is still checked, and
     * `onEvent` gets `credential_missing` exactly as with enforcement, but nothing is dropped
     * or refused and the endpoint gets the request as it arrived. Watch the events, then turn
     * it on. The check costs the same reads as enforcement: the session and its binding for
     * each session token a request carries, on every request while the top-level `enabled`
     * is on. `freshProof` needs it on: `dbsc()` refuses to start rather than skip its proofs.
     * @default true
     */
    enabled?: boolean;
    /** Paths left alone. A trailing `/` matches child paths. */
    exclude?: string[];
  };
  /**
   * Endpoints whose effects outlast a copied cookie (adding a passkey, changing the
   * email) and so need a proof made after the request arrived. On a bound session the
   * first attempt is refused with `403 DBSC_FRESH_PROOF_REQUIRED` and the bound cookie
   * removed; the browser refreshes with its key and the retry passes once. `dbscClient()`
   * sends that retry. Use `auth.api.requireFreshProof` for your own routes.
   */
  freshProof?: {
    /**
     * Better Auth endpoint paths, such as `/change-email`, or a map of path to rule
     * when some paths need a different `unbound` policy.
     */
    paths: string[] | Record<string, DbscFreshProofRule>;
    /**
     * What sessions that are not bound get on these paths.
     * @default "allow"
     */
    unbound?: DbscUnboundPolicy;
    /**
     * How long a fresh-proof challenge waits for its retry, in seconds.
     * @default 60
     */
    expiresIn?: number;
  };
  /**
   * Rate limit for the register and refresh endpoints, per session: `max` requests to each
   * in every `window` seconds, in each of two budgets. A request whose challenge was issued
   * for the session counts once that checks out, before its proof's signature is verified.
   * Any other request that reaches a live session, such as a refresh without a proof, counts
   * against a budget of its own as soon as its session is read, so it never spends what the
   * browser's proofs need. Only a client holding the session's cookie can use up either.
   * Over one, the request gets `429 DBSC_RATE_LIMITED` with `X-Retry-After` and no event.
   * Counts are kept in Better Auth's rate-limit storage, and the limit applies while Better
   * Auth's limiter is on, which is in production by default. Better Auth's per-address limit
   * doesn't apply to these paths.
   */
  rateLimit?: {
    /** @default true */
    enabled?: boolean;
    /** In seconds. @default 60 */
    window?: number;
    /** @default 600 */
    max?: number;
  };
  /**
   * Called for registrations, refreshes, refusals, and theft signals, like the Stripe
   * plugin's `onEvent`. Runs through Better Auth's background task handler when one is
   * configured; a throw is logged and never changes the response.
   *
   * `ctx` is the request that caused the event, for the IP address, user agent, and path
   * an audit log needs. It is `null` only for `released` when Better Auth deletes the
   * session outside a request. It holds the request's cookies, so log fields from it,
   * never the whole object.
   */
  onEvent?: (event: DbscEvent, ctx: HookContext | null) => Awaitable<void>;
  /**
   * Decide whether a new session is offered DBSC. Runs only when a response issues a
   * session token the request did not carry; session refreshes never re-register.
   */
  shouldRegister?: (ctx: HookContext) => Awaitable<boolean>;
  /** The clock, in milliseconds. For tests. */
  now?: () => number;
  /**
   * Where bindings live. Defaults to a `dbscSession` table through Better Auth's adapter,
   * which needs `database`. Pass a store, or a function that builds one from Better Auth's
   * context. With a store, dbsc() declares no table. Without `database`, every instance has
   * to share it, and a store that reads a declared `dbscSession` table is refused.
   */
  store?: DbscStore | ((context: AuthContext) => DbscStore);
  /**
   * Rename the default store's `dbscSession` model or its fields. Refused next to `store`:
   * rename the table in the plugin that declares it instead.
   */
  schema?: InferOptionSchema<typeof dbscSchema>;
  /** Protocol details. The defaults suit almost every app. */
  advanced?: {
    /**
     * The browser keys DBSC sessions by site and this identifier, so one value per app
     * means a new sign-in replaces the old DBSC session instead of piling up. Give apps
     * that share a site different identifiers.
     * @default "better-auth"
     */
    sessionIdentifier?: string;
    /**
     * Hosts whose pages may make the browser refresh, besides the session's own origin
     * (or its site, with `scope.includeSite`). Browsers compare each entry to the
     * requesting page's host (W3C DBSC §8.4): `*` matches any host, `*.example.com`
     * matches subdomains of `example.com` but not `example.com` itself, and any other
     * entry must equal the host, lowercase, with no scheme, port, or path. Write
     * `idp.example.com`, not `https://idp.example.com`; an entry no host can match is a
     * startup error.
     *
     * `["*"]` lets a link or redirect from any site (an OAuth provider, another app)
     * arrive with a fresh bound cookie instead of reading as signed out. `[]` adds no
     * hosts.
     * @default ["*"]
     */
    allowedRefreshInitiators?: string[];
    /**
     * Response header names to send: `Secure-Session-*` (`"standard"`), the origin
     * trial's `Sec-Session-*` (`"legacy"`), or both. Request headers are always read
     * under both names.
     * @default "both"
     */
    headers?: DbscHeaderNames;
  };
}

export interface ResolvedDbscOptions {
  enabled: () => Awaitable<boolean>;
  algorithms: DbscAlgorithm[];
  boundCookieMaxAge: number;
  challengeExpiresIn: number;
  scope: {
    origin: string | undefined;
    includeSite: boolean;
    exclude: string[];
    rules: DbscScopeRule[];
  };
  enforcement: { enabled: boolean; exclude: string[] };
  freshProof: { paths: Map<string, DbscUnboundPolicy>; expiresIn: number };
  rateLimit: { enabled: boolean; window: number; max: number };
  onEvent: DbscOptions["onEvent"];
  shouldRegister: DbscOptions["shouldRegister"];
  now: () => number;
  store: ((context: AuthContext) => DbscStore) | undefined;
  advanced: {
    sessionIdentifier: string;
    allowedRefreshInitiators: string[];
    headers: DbscHeaderNames;
  };
}

/** Validates options and fills defaults. Every problem is reported at once. */
export function resolveDbscOptions(options: DbscOptions = {}): ResolvedDbscOptions {
  const issues: string[] = [];
  const positiveInteger = (value: number, key: string) => {
    if (!Number.isInteger(value) || value <= 0)
      issues.push(`\`${key}\` must be a positive integer.`);
  };
  const paths = (values: string[], key: string) => {
    if (values.some((path) => typeof path !== "string" || !path.startsWith("/"))) {
      issues.push(`\`${key}\` entries must be paths starting with \`/\`, such as \`/admin/\`.`);
    }
  };

  const enabled = options.enabled ?? true;
  if (typeof enabled !== "boolean" && typeof enabled !== "function") {
    issues.push("`enabled` must be a boolean or a function that returns one.");
  }
  const algorithms = options.algorithms ?? [...DBSC_ALGORITHMS];
  if (algorithms.length === 0 || algorithms.some((alg) => !DBSC_ALGORITHMS.includes(alg))) {
    issues.push('`algorithms` must be a non-empty list of "ES256" and/or "RS256".');
  }
  const boundCookieMaxAge = options.boundCookieMaxAge ?? 300;
  positiveInteger(boundCookieMaxAge, "boundCookieMaxAge");
  const challengeExpiresIn = options.challengeExpiresIn ?? 300;
  positiveInteger(challengeExpiresIn, "challengeExpiresIn");
  if (options.scope?.origin !== undefined && !isOrigin(options.scope.origin)) {
    issues.push(
      "`scope.origin` must be an origin such as `https://app.example.com`, with no path.",
    );
  }
  const scopeExclude = options.scope?.exclude ?? [];
  paths(scopeExclude, "scope.exclude");
  const enforcementExclude = options.enforcement?.exclude ?? [];
  paths(enforcementExclude, "enforcement.exclude");
  const unboundDefault = options.freshProof?.unbound ?? "allow";
  const policies = ["allow", "fresh-session", "deny"];
  const freshProofEntries: [string, DbscUnboundPolicy][] = Array.isArray(options.freshProof?.paths)
    ? options.freshProof.paths.map((path) => [path, unboundDefault])
    : Object.entries(options.freshProof?.paths ?? {}).map(([path, rule]) => [
        path,
        rule.unbound ?? unboundDefault,
      ]);
  paths(
    freshProofEntries.map(([path]) => path),
    "freshProof.paths",
  );
  if (
    freshProofEntries.some(([, policy]) => !policies.includes(policy)) ||
    !policies.includes(unboundDefault)
  ) {
    issues.push('`freshProof.unbound` must be "allow", "fresh-session", or "deny".');
  }
  // An excluded path skips the whole gate, fresh proof included, so the weaker option
  // would win without a word. Refuse to guess.
  for (const [path] of freshProofEntries) {
    const excludes = enforcementExclude.filter((entry) => typeof entry === "string");
    if (typeof path === "string" && isExcluded(path, excludes)) {
      issues.push(
        `\`freshProof.paths\` entry \`${path}\` is excluded by \`enforcement.exclude\`, which would skip its fresh proof. Remove it from one of them.`,
      );
    }
  }
  // With enforcement off the gate refuses nothing, fresh proofs included.
  if (!(options.enforcement?.enabled ?? true) && freshProofEntries.length > 0) {
    issues.push(
      "`freshProof.paths` is set while `enforcement.enabled` is `false`, which would skip every fresh proof. Turn `enforcement.enabled` on, or remove `freshProof`.",
    );
  }
  const freshProofExpiresIn = options.freshProof?.expiresIn ?? 60;
  positiveInteger(freshProofExpiresIn, "freshProof.expiresIn");
  const rateLimit = {
    enabled: options.rateLimit?.enabled ?? true,
    window: options.rateLimit?.window ?? 60,
    max: options.rateLimit?.max ?? 600,
  };
  positiveInteger(rateLimit.window, "rateLimit.window");
  positiveInteger(rateLimit.max, "rateLimit.max");
  for (const key of ["onEvent", "shouldRegister", "now"] as const) {
    if (options[key] !== undefined && typeof options[key] !== "function") {
      issues.push(`\`${key}\` must be a function.`);
    }
  }
  // dbsc() declares no table for a custom store, so its `schema` would rename nothing, and a
  // store on Better Auth's adapter would get a new, empty table instead of the renamed one.
  if (options.store !== undefined && options.schema !== undefined) {
    issues.push(
      '`schema` is set next to `store`, but dbsc() declares no table for a custom store, so the rename would be dropped and a store that reads the table through Better Auth\'s adapter would get a new, empty `dbscSession` table. Rename it in the plugin that declares the table, such as `{ id: "dbsc-session-table", schema: { dbscSession: { ...structuredClone(dbscSchema).dbscSession, modelName: "dbsc_session" } } }`, as the README\'s Store section shows, or remove `schema`.',
    );
  }
  const sessionIdentifier = options.advanced?.sessionIdentifier ?? "better-auth";
  if (!/^[\x20-\x7e]+$/.test(sessionIdentifier)) {
    issues.push("`advanced.sessionIdentifier` must be non-empty printable ASCII.");
  }
  const allowedRefreshInitiators = options.advanced?.allowedRefreshInitiators ?? ["*"];
  if (!Array.isArray(allowedRefreshInitiators)) {
    issues.push('`advanced.allowedRefreshInitiators` must be a list, such as `["*"]`.');
  } else {
    for (const entry of allowedRefreshInitiators) {
      const fix = typeof entry === "string" ? refreshInitiatorFix(entry) : undefined;
      if (fix === entry) continue;
      const shown =
        typeof entry === "string" && entry.trim() !== "" ? entry : JSON.stringify(entry);
      issues.push(
        `\`advanced.allowedRefreshInitiators\` entry \`${shown}\` never matches a host. ${
          fix === undefined
            ? "Use `*`, a host such as `idp.example.com`, or `*.` and a host, such as `*.example.com`."
            : `Use \`${fix}\`, not \`${shown}\`.`
        }`,
      );
    }
  }
  const headers = options.advanced?.headers ?? "both";
  if (!["standard", "legacy", "both"].includes(headers)) {
    issues.push('`advanced.headers` must be "standard", "legacy", or "both".');
  }
  if (issues.length > 0) {
    throw new BetterAuthError(`Invalid dbsc() options:\n  - ${issues.join("\n  - ")}`);
  }

  const store = options.store;
  return {
    enabled: typeof enabled === "function" ? enabled : () => enabled,
    algorithms,
    boundCookieMaxAge,
    challengeExpiresIn,
    scope: {
      origin: options.scope?.origin,
      includeSite: options.scope?.includeSite ?? false,
      exclude: scopeExclude,
      rules: options.scope?.rules ?? [],
    },
    enforcement: { enabled: options.enforcement?.enabled ?? true, exclude: enforcementExclude },
    freshProof: { paths: new Map(freshProofEntries), expiresIn: freshProofExpiresIn },
    rateLimit,
    onEvent: options.onEvent,
    shouldRegister: options.shouldRegister,
    now: options.now ?? Date.now,
    store: store === undefined ? undefined : typeof store === "function" ? store : () => store,
    advanced: {
      sessionIdentifier,
      allowedRefreshInitiators,
      headers,
    },
  };
}

/** What the request carries, after checking it against its binding. */
type SessionState =
  | { kind: "none" }
  | { kind: "plain"; token: string; session: Session }
  | {
      kind: "bound";
      token: string;
      session: Session;
      binding: DbscBinding;
      /** The fresh-proof challenge nonce the bound cookie answers, if any. */
      answers: string | null;
    }
  | { kind: "unproven"; session: Session };

/** A live bound session a refresh can renew, and the token its challenges are issued for. */
interface RefreshTarget {
  token: string;
  found: NonNullable<Awaited<ReturnType<AuthContext["internalAdapter"]["findSession"]>>>;
  binding: DbscBinding;
}

export type FreshProofState = "off" | "no-session" | "unbound" | "answered" | "challenge";
export type DbscStatusState = "off" | "no-session" | "unbound" | "bound";

/** `{ action: string }`, as a Standard Schema so the endpoint is typed without a schema library. */
const freshProofBody = {
  "~standard": {
    version: 1,
    vendor: "@assistant-ui/better-auth-dbsc",
    validate(value: unknown) {
      const action = (value as { action?: unknown } | null | undefined)?.action;
      return typeof action === "string" && action.length > 0
        ? { value: { action } }
        : {
            issues: [
              {
                message: "`body.action` must name the action, such as `delete-account`.",
                path: ["action"],
              },
            ],
          };
    },
    types: undefined as unknown as { input: { action: string }; output: { action: string } },
  },
} as const;

const sessionConfigResponse = {
  description: "The DBSC session config, as the browser expects it",
  content: {
    "application/json": {
      schema: {
        type: "object",
        properties: {
          session_identifier: { type: "string" },
          refresh_url: { type: "string" },
          scope: { type: "object" },
          allowed_refresh_initiators: { type: "array", items: { type: "string" } },
          credentials: { type: "array", items: { type: "object" } },
          continue: { type: "boolean" },
        },
      },
    },
  },
} as const;

/**
 * Device Bound Session Credentials for Better Auth.
 *
 * Browsers that support DBSC bind the session to a hardware-backed key and keep a
 * short-lived cookie fresh by signing server challenges. Browsers that do not ignore the
 * registration header and keep using the plain session cookie.
 */
export const dbsc = <O extends DbscOptions>(options?: O) => {
  const config = resolveDbscOptions(options);

  /** Telemetry never changes a response: a throwing handler is logged, not rethrown. */
  async function emitFrom(context: AuthContext, ctx: HookContext | null, event: DbscEvent) {
    const handler = config.onEvent;
    if (!handler) return;
    await context.runInBackgroundOrAwait(Promise.resolve().then(() => handler(event, ctx)));
  }
  const emit = (ctx: HookContext, event: DbscEvent) => emitFrom(ctx.context, ctx, event);

  /**
   * Sessions whose binding is being released, between Better Auth's `delete.before` and
   * `delete.after` hooks, which receive the same row. The default table cascades the
   * binding away with the session, so `after` can no longer tell whether there was one.
   */
  const releasing = new WeakSet<object>();

  /**
   * Tokens of the sessions created in each request, keyed by its `ctx.context`, which
   * Better Auth's session `create.after` hook and the endpoint's after hooks share. Only
   * these are offered DBSC. A request can also set a session it did not create, such as
   * `multiSession()`'s set-active or `oneTimeToken()`'s verify, and offering that one
   * would let a copied cookie bind the owner's session to the thief's key.
   */
  const createdSessions = new WeakMap<object, Set<string>>();

  /**
   * Users whose session each request's endpoint deleted while acting as it, without a live
   * bound cookie for it, keyed like `createdSessions`. Some endpoints replace the session they
   * were called with, such as `twoFactor()`'s enable and disable, which need no password
   * with `allowPasswordless`. A copied cookie can call those, so the replacement is offered
   * DBSC only when the request proved the session it replaces bound. Otherwise the thief
   * could bind it to their own key. Deletes from after hooks don't count: `multiSession()`'s
   * removes a browser's older session of the user who just signed in, which replaces nothing.
   */
  const replacedUnproven = new WeakMap<object, Set<string>>();

  /**
   * The session token each request offered DBSC, keyed like `createdSessions`. An after hook
   * that runs after this plugin's can still delete that session: `twoFactor()` does when the
   * sign-in needs a second factor. The delete hook then takes the offer back.
   */
  const offeredSessions = new WeakMap<object, string>();

  /**
   * Requests that answered a `freshProof` path. An endpoint dispatched inside the same
   * request (the OAuth provider's consent re-enters `/oauth2/authorize` this way) is not
   * challenged again: the answer was spent on the outer one, so it could never pass.
   */
  const answeredRequests = new WeakSet<Request>();

  /**
   * Requests already reported with enforcement off. Nothing is dropped there, so an endpoint
   * dispatched inside the same request would report its cookies again.
   */
  const observedRequests = new WeakSet<Request>();

  /** The store. The default one reads through `adapter`, Better Auth's base adapter unless given. */
  const storeFor = (context: AuthContext, adapter: object = context.adapter): DbscStore =>
    config.store?.(context) ?? createAdapterDbscStore(adapter as DbscStoreAdapter);

  const consumeRateLimit = createRateLimiter();

  /**
   * Counts a register or refresh request against one of its session's two budgets. A request
   * whose challenge was issued for the session counts once that checks out, before its
   * proof's signature is verified. Any other request that reaches a live session counts
   * against a budget of its own as soon as the session is read, so it can't spend what the
   * browser's proofs need. Over either, a 429 and no event: the challenge stays unspent and
   * the binding untouched.
   */
  async function limitSession(
    ctx: HookContext,
    path: string,
    session: Session,
    budget: "challenged" | "unchallenged",
  ) {
    if (!config.rateLimit.enabled || !ctx.context.rateLimit.enabled) return;
    const retryAfter = await consumeRateLimit(
      ctx.context,
      `dbsc:${session.id}|${path}${budget === "unchallenged" ? "|unchallenged" : ""}`,
      config.rateLimit,
      config.now(),
    );
    if (retryAfter === null) return;
    ctx.setHeader("X-Retry-After", String(retryAfter));
    throw APIError.from("TOO_MANY_REQUESTS", DBSC_ERROR_CODES.DBSC_RATE_LIMITED);
  }

  /** Reads the session the request carries and whether it is proven. No writes. */
  async function sessionState(ctx: HookContext): Promise<SessionState> {
    // The bearer plugin supplies a signed session cookie when it accepts the request.
    return stateFor(ctx, await readSessionToken(ctx));
  }

  /**
   * Reads one session token's session and whether the bound cookie proves it: two reads,
   * the session and its binding. No writes.
   */
  async function stateFor(ctx: HookContext, token: string | null): Promise<SessionState> {
    if (!token) return { kind: "none" };
    const found = await ctx.context.internalAdapter.findSession(token);
    if (!found || new Date(found.session.expiresAt).getTime() <= config.now())
      return { kind: "none" };
    const binding = await storeFor(ctx.context).find(found.session.id);
    if (!binding) return { kind: "plain", token, session: found.session };
    const bound = await readBoundToken({
      secret: ctx.context.secret,
      sessionToken: token,
      token: ctx.getCookie(cookies(ctx).bound.name),
      nowMs: config.now(),
    });
    if (!bound) return { kind: "unproven", session: found.session };
    return {
      kind: "bound",
      token,
      session: found.session,
      binding,
      answers: bound.answers,
    };
  }

  /**
   * Reads every session token the request carries, not only the one the endpoint will
   * read: the session cookie, `Authorization: Bearer` (the `bearer()` plugin turns it into
   * the session cookie in its own before hook, which may run after this one and rebuilds
   * the cookie header from the original request), `multiSession()`'s per-session cookies,
   * and `admin()`'s `admin_session` cookie while impersonating. Reports each bound session
   * the bound cookie does not prove as `credential_missing`, once per session.
   *
   * Reads and reports only: the request, its cookies, and `ctx.context.session` are left as
   * they are. With enforcement off, this is all the hook runs.
   */
  async function inspect(ctx: HookContext) {
    const sessionCookie = ctx.context.authCookies.sessionToken.name;
    const cookieToken = await readSessionToken(ctx);
    const bearerToken = readBearerToken(ctx);
    const carried: { via: DbscCarrier; token: string; cookie?: string }[] = [];
    if (cookieToken) carried.push({ via: "cookie", token: cookieToken, cookie: sessionCookie });
    if (bearerToken) carried.push({ via: "bearer", token: bearerToken });
    for (const name of cookieNames(ctx.headers)) {
      if (!isMultiSessionCookie(ctx, name)) continue;
      const token = await ctx.getSignedCookie(name, ctx.context.secret);
      if (typeof token === "string" && token)
        carried.push({ via: "multi-session", token, cookie: name });
    }
    const adminSession = await readAdminSession(ctx);
    if (adminSession) carried.push({ via: "admin-session", ...adminSession });

    // The reads above take the first copy of each name. `bearer()` keeps the last.
    carried.push(...(await readRepeatedCarriers(ctx)));
    const states = new Map<string, Promise<SessionState>>();
    const stateOf = (token: string | null) => {
      if (!token) return Promise.resolve<SessionState>({ kind: "none" });
      let state = states.get(token);
      if (!state) states.set(token, (state = stateFor(ctx, token)));
      return state;
    };
    const resolved = await Promise.all(
      carried.map(async (carrier) => ({ ...carrier, state: await stateOf(carrier.token) })),
    );
    const unproven = resolved.filter(({ state }) => state.kind === "unproven");
    const reported = new Set<string>();
    for (const { via, token, state } of unproven) {
      if (reported.has(token) || state.kind !== "unproven") continue;
      reported.add(token);
      await emit(ctx, { type: "credential_missing", ...ids(state.session), via });
    }
    return { cookieToken, bearerToken, resolved, unproven, stateOf };
  }

  /**
   * Acts on what `inspect` found: a bound session that the bound cookie does not prove must
   * not reach any endpoint by any carrier.
   *
   * - With a bearer token, dropping cookies cannot work, because `bearer()` may write the
   *   cookie header after this hook. So a request that carries a bound session is refused
   *   with 401 unless the bound cookie proves every bound session in it and the bearer
   *   token and the session cookie, where they name a session, name that same one.
   * - Without one, every cookie naming an unproven bound session is dropped.
   * - A session already read in this request, which Better Auth caches on
   *   `ctx.context.session` and answers later reads from, gets the same check. One that
   *   fails is cleared, so the endpoint reads the gated request again, and so are the
   *   session cookies that read queued for the response.
   *
   * Drops apply to `ctx.headers` at once, because Better Auth applies the changes a hook
   * returns only after every before hook has run, and the hooks in between read the request
   * as it arrived. Every later hook parses the cookies anew, so `dbsc()`'s own hook, run
   * after `enforce`, finds nothing left to drop or report.
   *
   * Returns the cookies to drop and the sessions an endpoint may act as. `outside` is a
   * session an earlier hook built with no stored session behind it, such as `apiKey()`'s
   * from an API key header. Nothing binds it, so `freshProof` treats it as plain.
   */
  async function gate(ctx: HookContext): Promise<{
    drop: Map<string, Set<string>>;
    disableCookieCache: boolean;
    sessions: Exclude<SessionState, { kind: "none" | "unproven" }>[];
    outside: Session | null;
  }> {
    const sessionCookie = ctx.context.authCookies.sessionToken.name;
    const { cookieToken, bearerToken, resolved, unproven, stateOf } = await inspect(ctx);
    const cookieState = await stateOf(cookieToken);
    const bearerState = await stateOf(bearerToken);

    if (bearerToken) {
      const bound = resolved.some(
        ({ state }) => state.kind === "bound" || state.kind === "unproven",
      );
      if (bound) {
        // Every bound session here is proven, so all of them are the one the bound cookie names.
        const proven = (state: SessionState) => state.kind === "none" || state.kind === "bound";
        if (unproven.length > 0 || !proven(bearerState) || !proven(cookieState)) {
          throw APIError.from("UNAUTHORIZED", DBSC_ERROR_CODES.DBSC_CREDENTIAL_REQUIRED);
        }
      }
    }

    // Only the copies naming an unproven session go, so the endpoint reads the first copy left.
    const drop = new Map<string, Set<string>>();
    for (const { cookie, token } of unproven) {
      if (cookie) drop.set(cookie, (drop.get(cookie) ?? new Set<string>()).add(token));
    }
    const endpointToken =
      drop.has(sessionCookie) && ctx.headers
        ? await readFirstSignedCookie(
            withoutCopies(ctx.headers, drop),
            sessionCookie,
            ctx.context.secret,
          )
        : cookieToken;
    const endpointState = await stateOf(endpointToken);
    const sessions = [endpointState, bearerState].filter(
      (state): state is Exclude<SessionState, { kind: "none" | "unproven" }> =>
        state.kind === "plain" || state.kind === "bound",
    );
    // A downstream session read must honor a server-side miss even if bearer() later
    // rebuilds the Cookie header from the original request.
    const disableCookieCache =
      ctx.context.options.session?.cookieCache?.enabled === true &&
      ((endpointToken !== null && endpointState.kind === "none") ||
        (bearerToken !== null && bearerState.kind === "none"));

    // A token-less cached session can't be checked, so it fails. A server-side miss on the
    // session cookie overrules the cookie cache that session may have come from.
    const cached: unknown = ctx.context.session?.session?.token;
    let outside: Session | null = null;
    if (ctx.context.session) {
      const state = typeof cached === "string" && cached ? await stateOf(cached) : null;
      if (
        !state ||
        state.kind === "unproven" ||
        (state.kind === "none" && cached === endpointToken)
      ) {
        ctx.context.session = null;
        withoutQueuedSessionCookies(ctx);
      } else if (state.kind === "none") {
        outside = ctx.context.session.session;
      } else {
        // The endpoint acts as this one, whichever token it came from.
        sessions.push(state);
      }
    }

    // The endpoint gets the query flag. Hooks after this one read the cookies, so the cookie
    // cache goes from the request too.
    const stale = new Set<string>();
    if (disableCookieCache) {
      const cacheCookie = ctx.context.authCookies.sessionData.name;
      for (const name of cookieNames(ctx.headers)) {
        if (name === cacheCookie || name.startsWith(`${cacheCookie}.`)) stale.add(name);
      }
    }
    if ((drop.size > 0 || stale.size > 0) && ctx.headers instanceof Headers) {
      const kept = withoutCookies(withoutCopies(ctx.headers, drop), stale);
      ctx.headers.set("cookie", kept.get("cookie") ?? "");
    }
    return {
      drop,
      disableCookieCache,
      sessions: sessions.filter((state, i) => sessions.indexOf(state) === i),
      outside,
    };
  }

  /**
   * A fresh proof for `action`: answered once by a bound cookie that a refresh minted
   * while the browser held this action's challenge, or a new challenge with the bound
   * cookie removed so the browser refreshes before the retry. The cookie names the
   * challenge it answers: comparing issue times would trust clocks that differ between
   * instances, and a copied cookie from a node running ahead would look newer.
   */
  async function checkFreshProof(
    ctx: HookContext,
    state: Extract<SessionState, { kind: "bound" }>,
    action: string,
  ): Promise<"answered" | "challenge"> {
    const { bound, freshProof } = cookies(ctx);
    const challenge = await readFreshProofToken({
      secret: ctx.context.secret,
      sessionToken: state.token,
      action,
      token: ctx.getCookie(freshProof.name),
      nowMs: config.now(),
      ttlSeconds: config.freshProof.expiresIn,
    });
    if (
      challenge &&
      state.answers === challenge.nonce &&
      (await storeFor(ctx.context).spend(state.session.id, "fresh-proof", challenge.issuedAtMs))
    ) {
      ctx.setCookie(freshProof.name, "", { ...freshProof.attributes, maxAge: 0 });
      await emit(ctx, { type: "fresh_proof_answered", ...ids(state.session), action });
      return "answered";
    }
    const next = await createFreshProofToken({
      secret: ctx.context.secret,
      sessionToken: state.token,
      action,
      nowMs: config.now(),
    });
    ctx.setCookie(bound.name, "", { ...bound.attributes, maxAge: 0 });
    ctx.setCookie(freshProof.name, next, freshProof.attributes);
    await emit(ctx, { type: "fresh_proof_challenged", ...ids(state.session), action });
    return "challenge";
  }

  /** Applies a `freshProof` path's policy to a session that is not bound. */
  async function unboundPolicy(
    ctx: HookContext,
    session: Session,
    action: string,
    policy: DbscUnboundPolicy,
  ) {
    if (policy === "allow") return;
    if (policy === "fresh-session") {
      const freshAge = ctx.context.sessionConfig.freshAge;
      if (freshAge === 0 || config.now() - new Date(session.createdAt).getTime() < freshAge * 1000)
        return;
    }
    await emit(ctx, { type: "unbound_refused", ...ids(session), action, policy });
    throw APIError.from(
      "FORBIDDEN",
      policy === "deny"
        ? DBSC_ERROR_CODES.DBSC_BINDING_REQUIRED
        : BASE_ERROR_CODES.SESSION_NOT_FRESH,
    );
  }

  function cookies(ctx: HookContext) {
    return {
      bound: ctx.context.createAuthCookie(DBSC_COOKIE_KEYS.bound, {
        maxAge: config.boundCookieMaxAge,
      }),
      freshProof: ctx.context.createAuthCookie(DBSC_COOKIE_KEYS.freshProof, {
        maxAge: config.freshProof.expiresIn,
      }),
    };
  }

  async function setBoundCookie(
    ctx: HookContext,
    sessionToken: string,
    { expiresAtMs, answers = null }: { expiresAtMs: number; answers?: string | null },
  ) {
    const { bound } = cookies(ctx);
    const value = await createBoundToken({
      secret: ctx.context.secret,
      sessionToken,
      expiresAtMs,
      answers,
    });
    // The value is a MAC over the session token already, so a plain cookie is enough.
    const maxAge = Math.max(0, Math.ceil((expiresAtMs - config.now()) / 1000));
    ctx.setCookie(bound.name, value, { ...bound.attributes, maxAge });
  }

  async function setRefreshChallenge(ctx: HookContext, sessionToken: string) {
    const challenge = await createDbscChallenge({
      secret: ctx.context.secret,
      purpose: "refresh",
      sessionToken,
      nowMs: config.now(),
    });
    const value = formatChallengeHeader({
      challenge,
      sessionId: config.advanced.sessionIdentifier,
    });
    for (const name of getDbscHeaderNames("challenge", config.advanced.headers))
      ctx.setHeader(name, value);
  }

  function sessionConfig(ctx: HookContext): DbscSessionConfig {
    const { bound } = cookies(ctx);
    const base = basePath(ctx);
    const exclude = [`${base}/dbsc/`, ...config.scope.exclude].map((path) => ({
      type: "exclude" as const,
      path,
    }));
    return {
      session_identifier: config.advanced.sessionIdentifier,
      refresh_url: `${base}${DBSC_REFRESH_PATH}`,
      scope: {
        origin: appOrigin(ctx),
        include_site: config.scope.includeSite,
        scope_specification: [...exclude, ...config.scope.rules],
      },
      ...(config.advanced.allowedRefreshInitiators.length > 0
        ? { allowed_refresh_initiators: config.advanced.allowedRefreshInitiators }
        : {}),
      credentials: [
        {
          type: "cookie",
          name: bound.name,
          attributes: formatCookieAttributes({
            ...bound.attributes,
            sameSite:
              typeof bound.attributes.sameSite === "string" ? bound.attributes.sameSite : undefined,
          }),
        },
      ],
    };
  }

  async function terminate(
    ctx: HookContext,
    reason: Extract<DbscEvent, { type: "terminated" }>["reason"],
  ) {
    const { bound } = cookies(ctx);
    ctx.setCookie(bound.name, "", { ...bound.attributes, maxAge: 0 });
    await emit(ctx, { type: "terminated", reason });
    return ctx.json(DBSC_TERMINATE);
  }

  /**
   * The bound sessions a refresh can be for, one for each copy of the session cookie, the
   * first copy first: that copy's session. While an admin impersonates someone, that cookie
   * holds the impersonation session, which is never offered DBSC, and the browser still
   * refreshes the admin's own, kept in `admin_session`. Either way the proof must come from
   * that session's key. Two reads for each copy, as the gate makes. `onLive` runs once, with
   * the first live session, before its binding is read.
   */
  async function refreshTargets(ctx: HookContext, onLive: (session: Session) => Promise<void>) {
    const live = async (token: string | null | undefined) => {
      const found = token ? await ctx.context.internalAdapter.findSession(token) : null;
      return found && new Date(found.session.expiresAt).getTime() > config.now() ? found : null;
    };
    const store = storeFor(ctx.context);
    const targets: RefreshTarget[] = [];
    const add = (target: RefreshTarget) => {
      if (!targets.some(({ binding }) => binding.sessionId === target.binding.sessionId))
        targets.push(target);
    };
    let anyLive = false;
    for (const token of await sessionCookieTokens(ctx)) {
      const found = await live(token);
      if (!found) continue;
      if (!anyLive) await onLive(found.session);
      anyLive = true;
      const binding = await store.find(found.session.id);
      if (binding) {
        add({ token, found, binding });
        continue;
      }
      const impersonator: unknown = found.session.impersonatedBy;
      const admin = impersonator ? await readAdminSession(ctx) : null;
      const adminFound = await live(admin?.token);
      if (!admin || !adminFound || adminFound.session.userId !== impersonator) continue;
      const adminBinding = await store.find(adminFound.session.id);
      if (adminBinding) add({ token: admin.token, found: adminFound, binding: adminBinding });
    }
    const [first, ...rest] = targets;
    if (!first) return anyLive ? ("not_bound" as const) : ("no_session" as const);
    return [first, ...rest] as const;
  }

  /**
   * The origin the DBSC session covers. With neither `scope.origin` nor a `baseURL`, there is
   * none to check a proof against or to answer with. Register and refresh read it before their
   * proof check, outside it, so that setup throws before a binding is written, an answer is
   * sent, or an event is reported. Caught there, it would count as a bad proof.
   */
  function appOrigin(ctx: HookContext): string {
    const origin = config.scope.origin ?? endpointOrigin(ctx);
    if (origin) return origin;
    throw new BetterAuthError(
      "dbsc() checks each DBSC proof's `aud` against the origin of Better Auth's `baseURL`, " +
        "but this `auth.api` call has none: without `baseURL` or `BETTER_AUTH_URL`, Better Auth " +
        "reads it from each HTTP request only. Set `baseURL`, or dbsc()'s `scope.origin`.",
    );
  }

  /**
   * Origins a proof's `aud` may name: `baseURL`'s, where the browser sends the proof, and
   * `scope.origin` when set. They differ with `scope.includeSite` on a subdomain, where
   * `scope.origin` is the site, and when `baseURL` is an address the browser never calls.
   */
  function audienceOrigins(ctx: HookContext): string[] {
    const scope = appOrigin(ctx);
    const endpoint = endpointOrigin(ctx) ?? scope;
    return scope === endpoint ? [endpoint] : [endpoint, scope];
  }

  /** Paths the gate covers, whether enforcement is on or only observing. */
  const gated = (path: string | undefined) =>
    path !== DBSC_REGISTER_PATH &&
    path !== DBSC_REFRESH_PATH &&
    !isExcluded(path, config.enforcement.exclude);

  const plugin = {
    id: "dbsc",
    version: packageJson.version,
    // Only the default store keeps bindings in `dbscSession`. A custom store gets no table,
    // so nothing references a `session` table that may not exist. Better Auth 1.7.0 writes
    // into the schema it's given, in `mergeSchema` and when it migrates, so each dbsc() gets
    // its own copy and the exported `dbscSchema` never changes.
    schema: config.store ? undefined : mergeSchema(structuredClone(dbscSchema), options?.schema),

    init(ctx) {
      // Better Auth's stateless mode keeps sessions in the cookie cache and in the memory of
      // the process that created them, so `stateFor` would find none on any other instance.
      if (!ctx.options.database && !ctx.options.secondaryStorage) {
        throw new BetterAuthError(
          "dbsc() looks up each request's session on the server, but there is no `database` or " +
            "`secondaryStorage`, so sessions live only in the cookie cache and in the memory of " +
            "the process that created them. Every other instance, and this one after a restart, " +
            "would sign them out. Set `database`.",
        );
      }
      // Without `database`, Better Auth gives each process its own memory adapter, so the default
      // store's bindings would stay on the instance that made them. This comes before the
      // `secondaryStorage` check, whose `storeSessionInDatabase` wouldn't help here.
      if (!config.store && !ctx.options.database) {
        throw new BetterAuthError(
          "dbsc() keeps bindings in a `dbscSession` table through Better Auth's adapter, but " +
            "there is no `database`, so Better Auth keeps that table in the memory of each " +
            "process. A session bound on one instance would count as unbound on every other, and " +
            "on this one after a restart, so a copy of its session cookie would work there " +
            "without the bound cookie. Set `database`, or pass a `store` with its own backend that " +
            "every instance shares, such as Redis. A store on Better Auth's adapter, such as one " +
            "built on `createAdapterDbscStore`, and `createMemoryDbscStore()` keep bindings in the " +
            "memory of each process too.",
        );
      }
      // The same holds for a custom store that reads a `dbscSession` table through Better Auth's
      // adapter, as `createAdapterDbscStore` does. That table is one a plugin declares, matched
      // by its key as the adapter looks it up, so a table renamed with `modelName` counts too.
      const declaring =
        config.store && !ctx.options.database
          ? ctx.options.plugins?.find(
              (plugin) => plugin.schema && Object.hasOwn(plugin.schema, DBSC_MODEL),
            )
          : undefined;
      if (declaring) {
        throw new BetterAuthError(
          `dbsc() has a custom \`store\`, and the \`${declaring.id}\` plugin declares the ` +
            "`dbscSession` model, but there is no `database`, so Better Auth keeps that table in " +
            "the memory of each process. A store that reads it through Better Auth's adapter, " +
            "such as one built on `createAdapterDbscStore`, would count a session bound on one " +
            "instance as unbound on every other, and on this one after a restart, so a copy of " +
            "its session cookie would work there without the bound cookie. Set `database`, or " +
            "keep bindings in a store with its own backend that every instance shares, such as " +
            "Redis, and stop declaring the table.",
        );
      }
      if (
        !config.store &&
        ctx.options.secondaryStorage &&
        !ctx.options.session?.storeSessionInDatabase
      ) {
        throw new BetterAuthError(
          "dbsc() keeps bindings in a `dbscSession` table that references `session`, but sessions " +
            "live only in `secondaryStorage`. Set `session.storeSessionInDatabase: true`, or pass " +
            "your own `store` to dbsc().",
        );
      }
      // Better Auth runs plugin hooks in the order of `plugins`. These plugins' before hooks read
      // the session and act on what they read, so they have to read the request after the check.
      const readers: Record<string, string> = {
        anonymous:
          "anonymous()'s hook reads the session before dbsc() checks the bound cookie and keeps " +
          "what it read for a later request",
        username:
          "username()'s hook on `/update-user` reads the session before dbsc() checks the bound " +
          "cookie and acts on what it read",
      };
      // The check runs in this instance's hook, so what counts is the plugins listed before this
      // instance. A copy of the object dbsc() returned can't be found, so every plugin counts.
      const plugins = ctx.options.plugins ?? [];
      const at = plugins.indexOf(plugin);
      const ahead = (at === -1 ? plugins : plugins.slice(0, at)).filter(
        (other) => Object.hasOwn(readers, other.id) && (other.hooks?.before?.length ?? 0) > 0,
      );
      if (ahead.length > 0) {
        throw new BetterAuthError(
          [...new Set(ahead.map((other) => other.id))]
            .map(
              (id) =>
                `List dbsc() before ${id}() in \`plugins\`: ${readers[id]}, so a copied ` +
                "session cookie could get past the check.",
            )
            .join(" "),
        );
      }
      // The browser sends registration and refresh itself, with the session cookie and
      // no `Origin` the spec promises, so Better Auth's origin check would refuse them.
      // On these two endpoints a signed proof over a server challenge is the CSRF
      // defense, and a page on another site cannot set the DBSC request headers.
      const skip = ctx.skipOriginCheck;
      const paths = [DBSC_REGISTER_PATH, DBSC_REFRESH_PATH];
      // Better Auth's limiter counts requests by address and path before routing, so a flood
      // from anyone in the browser's bucket (an office's address, or in production every
      // request without a usable client address) would refuse its refresh or registration.
      // These two paths skip it and count per session instead: see `limitSession`. An entry
      // for either path in the app's own `customRules` still wins.
      const rateLimit = {
        ...ctx.rateLimit,
        customRules: {
          [DBSC_REGISTER_PATH]: false,
          [DBSC_REFRESH_PATH]: false,
          ...ctx.rateLimit.customRules,
        },
      } as const;
      return {
        // A binding goes with its session when Better Auth runs these hooks. A bulk delete
        // runs them only for its first `defaultFindManyLimit` rows: the default table's
        // cascade covers the rest, and a custom store has to prune them.
        options: {
          databaseHooks: {
            session: {
              create: {
                async after(session: Session, endpoint) {
                  if (!endpoint) return;
                  const tokens = createdSessions.get(endpoint.context) ?? new Set<string>();
                  createdSessions.set(endpoint.context, tokens.add(session.token));
                },
              },
              delete: {
                async before(session: Session, endpoint) {
                  // Better Auth caches the session the request acts as when it reads it. No
                  // database read here: some endpoints delete inside a transaction. Better Auth
                  // sets `returned` once the endpoint is done, before the after hooks run.
                  const returned = (endpoint?.context as { returned?: unknown } | undefined)
                    ?.returned;
                  if (
                    returned === undefined &&
                    endpoint?.context.session?.session.token === session.token
                  ) {
                    // The first copy, as the gate's `getCookie` reads it.
                    const { name } = endpoint.context.createAuthCookie(DBSC_COOKIE_KEYS.bound);
                    const bound = cookiePairs(endpoint.headers).find((pair) => pair.name === name);
                    const proven = await readBoundToken({
                      secret: endpoint.context.secret,
                      sessionToken: session.token,
                      token: bound && decodeCookieValue(bound.value),
                      nowMs: config.now(),
                    });
                    if (!proven) {
                      const users = replacedUnproven.get(endpoint.context) ?? new Set<string>();
                      replacedUnproven.set(endpoint.context, users.add(session.userId));
                    }
                  }
                  // Only worth a read when someone listens for `released`. It reads through
                  // the transaction Better Auth may have open, as `/change-password` does:
                  // the base adapter would wait for a connection that transaction holds.
                  if (!config.onEvent) return;
                  const store = storeFor(ctx, await getCurrentAdapter(ctx.adapter));
                  if (await store.find(session.id)) releasing.add(session);
                },
                async after(session: Session, endpoint) {
                  // The browser would make a key for a session that's gone, and its late
                  // registration would report the next session as `registration_refused`.
                  if (endpoint && offeredSessions.get(endpoint.context) === session.token) {
                    // Better Auth merges each after hook's headers into these before the next runs.
                    const { responseHeaders } = endpoint.context as { responseHeaders?: Headers };
                    for (const name of getDbscHeaderNames("registration", config.advanced.headers))
                      responseHeaders?.delete(name);
                  }
                  await storeFor(ctx).delete(session.id);
                  if (!releasing.delete(session)) return;
                  await emitFrom(ctx, endpoint ?? null, {
                    type: "released",
                    ...ids(session),
                  });
                },
              },
            },
          },
        },
        context: {
          rateLimit,
          ...(skip === true
            ? {}
            : { skipOriginCheck: Array.isArray(skip) ? [...skip, ...paths] : paths }),
        },
      };
    },

    endpoints: {
      /**
       * ### Endpoint
       *
       * POST `/dbsc/register`
       *
       * ### API Methods
       *
       * **server:**
       * `auth.api.registerDbscSession`
       *
       * The browser calls this itself: it posts a proof signed by its new key over the
       * challenge from the sign-in response. Your code never needs to.
       */
      registerDbscSession: createAuthEndpoint(
        DBSC_REGISTER_PATH,
        {
          method: "POST",
          disableBody: true,
          requireHeaders: true,
          metadata: {
            openapi: {
              summary: "Register a device-bound session",
              description:
                "Called by the browser after sign-in. Takes a proof in `Secure-Session-Response`, binds the session to the device key, sets the bound cookie, and returns the DBSC session config.",
              responses: { 200: sessionConfigResponse },
            },
          },
        },
        async (ctx) => {
          if (!(await config.enabled())) {
            throw APIError.from("BAD_REQUEST", DBSC_ERROR_CODES.DBSC_DISABLED);
          }
          const proof = parseProofHeader(readDbscHeader(ctx.headers!, "response"));
          if (!proof) throw APIError.from("BAD_REQUEST", DBSC_ERROR_CODES.DBSC_PROOF_REQUIRED);
          const jti = readUnverifiedChallenge(proof);
          // A stale copy of the session cookie can come first, so the session registered is
          // the copy the challenge was issued for, or the first copy when it names none.
          const tokens = await sessionCookieTokens(ctx);
          let token = tokens[0] ?? null;
          let challenge: Awaited<ReturnType<typeof readDbscChallenge>> = null;
          for (const copy of jti ? tokens : []) {
            challenge = await readDbscChallenge({
              secret: ctx.context.secret,
              purpose: "register",
              sessionToken: copy,
              challenge: jti,
              nowMs: config.now(),
              ttlSeconds: config.challengeExpiresIn,
            });
            if (challenge) {
              token = copy;
              break;
            }
          }
          const found = token ? await ctx.context.internalAdapter.findSession(token) : null;
          if (!token || !found || new Date(found.session.expiresAt).getTime() <= config.now()) {
            throw APIError.from("UNAUTHORIZED", DBSC_ERROR_CODES.DBSC_SESSION_REQUIRED);
          }

          const refused = async (
            reason: DbscRefusalReason,
            error: (typeof DBSC_ERROR_CODES)[keyof typeof DBSC_ERROR_CODES],
            cause?: unknown,
          ) => {
            await emit(ctx, { type: "registration_refused", ...ids(found.session), reason });
            // Set directly: Better Auth releases before `APIError.from` took a cause ignore
            // the third argument, and `peerDependencies` admits them.
            const refusal = APIError.from("BAD_REQUEST", error);
            if (cause !== undefined) refusal.cause = cause;
            return refusal;
          };
          if (!jti || !challenge) {
            await limitSession(ctx, DBSC_REGISTER_PATH, found.session, "unchallenged");
            throw await refused("invalid_challenge", DBSC_ERROR_CODES.DBSC_INVALID_CHALLENGE);
          }
          await limitSession(ctx, DBSC_REGISTER_PATH, found.session, "challenged");

          const expectedOrigin = audienceOrigins(ctx);
          let verified;
          try {
            verified = await verifyRegistrationProof(proof, {
              challenge: jti,
              algorithms: config.algorithms,
              expectedOrigin,
            });
          } catch (error) {
            // The `DbscError` is the cause, so its code reaches logs without leaking to the browser.
            throw await refused("invalid_proof", DBSC_ERROR_CODES.DBSC_INVALID_PROOF, error);
          }

          // The same key again, while its challenge lives, is a registration whose answer
          // was lost: it gets the answer again and nothing is written. Any other key is refused.
          const store = storeFor(ctx.context);
          const { session } = found;
          const existing = await store.find(session.id);
          const created =
            !existing &&
            (await store.bind({
              sessionId: session.id,
              userId: session.userId,
              publicKey: verified.publicKey,
              thumbprint: verified.thumbprint,
            }));
          if (created) {
            await emit(ctx, { type: "registered", ...ids(session) });
          } else {
            const binding = existing ?? (await store.find(session.id));
            if (binding?.thumbprint !== verified.thumbprint) {
              throw await refused("bound_to_other_key", DBSC_ERROR_CODES.DBSC_BOUND_TO_OTHER_KEY);
            }
          }

          // The cookie lives from the challenge, not from now: a replayed registration
          // proof gets the same answer again, never more time. It answers no fresh proof.
          await setBoundCookie(ctx, token, {
            expiresAtMs: challenge.issuedAtMs + config.boundCookieMaxAge * 1000,
          });
          await setRefreshChallenge(ctx, token);
          return ctx.json(sessionConfig(ctx));
        },
      ),

      /**
       * ### Endpoint
       *
       * POST `/dbsc/refresh`
       *
       * ### API Methods
       *
       * **server:**
       * `auth.api.refreshDbscSession`
       *
       * The browser calls this itself when the bound cookie lapses. No proof, or a stale
       * one: 403 with a new challenge. The bound key's proof: a new cookie. A session that
       * is over or not bound ends the browser's DBSC session.
       */
      refreshDbscSession: createAuthEndpoint(
        DBSC_REFRESH_PATH,
        {
          method: "POST",
          disableBody: true,
          requireHeaders: true,
          metadata: {
            openapi: {
              summary: "Refresh a device-bound session",
              description:
                "Called by the browser when the bound cookie lapses. Answers 403 with a `Secure-Session-Challenge` until the request carries a proof signed by the bound key, then sets a new bound cookie.",
              responses: {
                200: sessionConfigResponse,
                403: { description: "Sign the challenge in `Secure-Session-Challenge` and retry." },
              },
            },
          },
        },
        async (ctx) => {
          // Only the browser's own refresh carries this header; a page cannot set it.
          const claimedId = readDbscHeader(ctx.headers!, "sessionId");
          if (claimedId === null) {
            throw APIError.from("BAD_REQUEST", DBSC_ERROR_CODES.DBSC_SESSION_ID_REQUIRED);
          }
          if (!(await config.enabled())) return terminate(ctx, "disabled");
          if (parseSfString(claimedId) !== config.advanced.sessionIdentifier)
            return terminate(ctx, "other_identifier");

          const proof = parseProofHeader(readDbscHeader(ctx.headers!, "response"));
          const jti = proof && readUnverifiedChallenge(proof);
          const challengeFor = ({ token }: { token: string }) =>
            readDbscChallenge({
              secret: ctx.context.secret,
              purpose: "refresh",
              sessionToken: token,
              challenge: jti,
              nowMs: config.now(),
              ttlSeconds: config.challengeExpiresIn,
            });
          // A request whose proof names no challenge issued for a session token it carries (the
          // admin's own while impersonating included) counts against its first live session's
          // budget for requests without one, before that session's binding is read: MAC checks
          // only. A challenge issued for a token whose session isn't refreshed here counts the
          // same, once that's known.
          const carriedTokens = jti
            ? [...(await sessionCookieTokens(ctx)), (await readAdminSession(ctx))?.token]
            : [];
          let carried = false;
          for (const token of carriedTokens)
            if (token && (await challengeFor({ token }))) carried = true;
          let first = null as Session | null;
          const targets = await refreshTargets(ctx, async (session) => {
            first = session;
            if (!carried) await limitSession(ctx, DBSC_REFRESH_PATH, session, "unchallenged");
          });
          if (typeof targets === "string") {
            if (carried && first) await limitSession(ctx, DBSC_REFRESH_PATH, first, "unchallenged");
            return terminate(ctx, targets);
          }
          /** `null` when the target's bound key signed the proof, else why not. */
          const rejection = async ({ binding }: RefreshTarget) => {
            const expectedOrigin = audienceOrigins(ctx);
            try {
              await verifyRefreshProof(proof!, {
                publicKey: binding.publicKey,
                challenge: jti!,
                expectedOrigin,
              });
              return null;
            } catch (error) {
              return error instanceof Error && "code" in error
                ? String(error.code)
                : "INVALID_PROOF";
            }
          };

          // One live bound copy of the session cookie: its session, checked as always. Several:
          // a stale copy left under another Path or Domain can come first, naming an older
          // session the browser's key can't prove. So the target is the copy the challenge was issued
          // for when its key signed the proof, else the first copy whose key did, which gets
          // a challenge of its own. A challenge never renews another copy's session, and each
          // copy costs one signature check at most.
          let [target] = targets;
          let challenge: Awaited<ReturnType<typeof readDbscChallenge>> = null;
          for (const copy of jti ? targets : []) {
            challenge = await challengeFor(copy);
            if (challenge) {
              target = copy;
              break;
            }
          }
          if (challenge)
            await limitSession(ctx, DBSC_REFRESH_PATH, target.found.session, "challenged");
          else if (carried && first)
            await limitSession(ctx, DBSC_REFRESH_PATH, first, "unchallenged");
          let rejected = challenge ? await rejection(target) : null;
          if (jti && targets.length > 1 && (!challenge || rejected !== null)) {
            for (const other of targets) {
              if (other === target || (await rejection(other)) !== null) continue;
              target = other;
              challenge = null;
              rejected = null;
              break;
            }
          }
          const { token, found } = target;
          const store = storeFor(ctx.context);

          const askAgain = async (reason: "missing_proof" | "stale_challenge" | "replayed") => {
            await emit(ctx, { type: "refresh_challenged", ...ids(found.session), reason });
            await setRefreshChallenge(ctx, token);
            throw APIError.from("FORBIDDEN", DBSC_ERROR_CODES.DBSC_CHALLENGE_REQUIRED);
          };
          if (!proof) return askAgain("missing_proof");
          if (!jti || !challenge) return askAgain("stale_challenge");
          if (rejected !== null) {
            // Not the bound key. A 403 changes nothing for the device that has it, and
            // the challenge is not spent, so garbage cannot lock the owner out.
            await emit(ctx, { type: "proof_rejected", ...ids(found.session), reason: rejected });
            await setRefreshChallenge(ctx, token);
            throw APIError.from("FORBIDDEN", DBSC_ERROR_CODES.DBSC_CHALLENGE_REQUIRED);
          }
          // Spent only after the signature verifies.
          if (!(await store.spend(found.session.id, "refresh", challenge.issuedAtMs)))
            return askAgain("replayed");

          await emit(ctx, { type: "refreshed", ...ids(found.session) });
          // The browser holds a fresh-proof challenge while it refreshes for one: this
          // cookie names it, and only a cookie that names a challenge answers it.
          await setBoundCookie(ctx, token, {
            expiresAtMs: config.now() + config.boundCookieMaxAge * 1000,
            answers: readFreshProofNonce(ctx.getCookie(cookies(ctx).freshProof.name)),
          });
          await setRefreshChallenge(ctx, token);
          return ctx.json(sessionConfig(ctx));
        },
      ),

      /**
       * ### Endpoint
       *
       * GET `/dbsc/get-status`
       *
       * ### API Methods
       *
       * **server:**
       * `auth.api.getDbscStatus`
       *
       * **client:**
       * `authClient.dbsc.getStatus`
       *
       * Whether the current session is bound to this device:
       * `{ state: "bound" | "unbound" | "no-session" | "off" }`. For a "this device is
       * protected" line in account settings.
       */
      getDbscStatus: createAuthEndpoint(
        "/dbsc/get-status",
        {
          method: "GET",
          requireHeaders: true,
          metadata: {
            openapi: {
              summary: "Get the device binding of the current session",
              description:
                "Answers whether the current session is bound to this device, proven by a live bound cookie.",
              responses: {
                200: {
                  description: "Successful response",
                  content: {
                    "application/json": {
                      schema: {
                        type: "object",
                        properties: {
                          state: {
                            type: "string",
                            enum: ["bound", "unbound", "no-session", "off"],
                          },
                        },
                        required: ["state"],
                      },
                    },
                  },
                },
              },
            },
          },
        },
        async (ctx) => {
          const answer = (state: DbscStatusState) => ctx.json({ state });
          if (!(await config.enabled())) return answer("off");
          const session = await sessionState(ctx);
          if (session.kind === "bound") return answer("bound");
          if (session.kind === "plain") return answer("unbound");
          return answer("no-session");
        },
      ),

      /**
       * ### Endpoint
       *
       * Server only. No HTTP route.
       *
       * ### API Methods
       *
       * **server:**
       * `auth.api.requireFreshProof`
       *
       * A fresh proof for one of your own routes or server actions:
       * `await auth.api.requireFreshProof({ headers, body: { action: "delete-account" } })`.
       *
       * - `answered`: a bound session proved itself after this action's challenge. Go on.
       * - `challenge`: refuse the request before it changes anything, with `403` and
       *   `DBSC_ERROR_CODES.DBSC_FRESH_PROOF_REQUIRED` as JSON, and forward the `Set-Cookie`
       *   headers (call with `returnHeaders: true`, or use the `nextCookies()` plugin).
       *   `fetchWithFreshProof` from `/client` sends the request once more.
       * - `unbound`: a plain session; apply whatever fresh-proof you use without DBSC.
       * - `no-session` and `off`: nothing was checked.
       */
      requireFreshProof: createAuthEndpoint(
        "/dbsc/require-fresh-proof",
        {
          method: "POST",
          body: freshProofBody,
          requireHeaders: true,
          metadata: { SERVER_ONLY: true },
        },
        async (ctx) => {
          const answer = (state: FreshProofState) => ctx.json({ state });
          if (!(await config.enabled())) return answer("off");
          const session = await sessionState(ctx);
          if (session.kind === "none" || session.kind === "unproven") return answer("no-session");
          if (session.kind === "plain") return answer("unbound");
          return answer(await checkFreshProof(ctx, session, `app:${ctx.body.action}`));
        },
      ),
    },

    hooks: {
      before: [
        {
          matcher: (ctx) => gated(ctx.path),
          handler: createAuthMiddleware(async (ctx) => {
            if (!(await config.enabled())) return;
            // Rollout: report what enforcement would, and hand the endpoint the request as
            // it arrived. `freshProof` can't be set here: options refuse it.
            if (!config.enforcement.enabled) {
              if (ctx.request && observedRequests.has(ctx.request)) return;
              if (ctx.request) observedRequests.add(ctx.request);
              await inspect(ctx);
              return;
            }
            const { drop, sessions, outside, disableCookieCache } = await gate(ctx);
            // As if those cookies were absent: the endpoint answers as signed out, and
            // nothing it does can touch the owner's session.
            const result =
              drop.size > 0 || disableCookieCache
                ? {
                    context: {
                      ...(drop.size > 0 && { headers: withoutCopies(ctx.headers, drop) }),
                      ...(disableCookieCache && {
                        query: { ...ctx.query, disableCookieCache: true },
                      }),
                    },
                  }
                : undefined;
            const policy = ctx.path ? config.freshProof.paths.get(ctx.path) : undefined;
            if (!policy) return result;
            for (const state of sessions) {
              if (state.kind === "plain")
                await unboundPolicy(ctx, state.session, ctx.path!, policy);
            }
            if (outside) await unboundPolicy(ctx, outside, ctx.path!, policy);
            const state = sessions.find((state) => state.kind === "bound");
            if (state?.kind === "bound") {
              if (ctx.request && answeredRequests.has(ctx.request)) return result;
              if ((await checkFreshProof(ctx, state, ctx.path!)) === "answered") {
                if (ctx.request) answeredRequests.add(ctx.request);
                return result;
              }
              if (ctx.request && ctx.headers?.get("sec-fetch-mode") === "navigate") {
                // A navigation shows whatever comes back, so a JSON 403 would strand the
                // user. Sent back to itself, the browser holds it, refreshes with its key,
                // and follows it. 307 keeps a form post's method and body.
                const url = new URL(ctx.request.url);
                ctx.responseHeaders?.set("location", `${url.pathname}${url.search}`);
                throw new APIError("TEMPORARY_REDIRECT", undefined, ctx.responseHeaders);
              }
              // `APIError.from` takes no headers, and the fresh-proof cookies must reach the browser.
              const { code, message } = DBSC_ERROR_CODES.DBSC_FRESH_PROOF_REQUIRED;
              throw new APIError("FORBIDDEN", { code, message }, ctx.responseHeaders);
            }
            return result;
          }),
        },
      ],
      after: [
        {
          matcher: () => true,
          handler: createAuthMiddleware(async (ctx) => {
            if (ctx.path === "/sign-out") {
              // Everything registered has a reverse. The binding goes with its session row.
              const { bound, freshProof } = cookies(ctx);
              ctx.setCookie(bound.name, "", { ...bound.attributes, maxAge: 0 });
              ctx.setCookie(freshProof.name, "", { ...freshProof.attributes, maxAge: 0 });
              return;
            }
            const issued = ctx.context.newSession;
            if (!issued) return;
            // `newSession` is also set when the request refreshes its own session or sets one
            // it did not create. Only a session created in this request is offered DBSC.
            if (!createdSessions.get(ctx.context)?.has(issued.session.token)) return;
            // DBSC binds a cookie, so a session handed out as a token is not offered.
            // `deviceAuthorization()`'s poll creates one that a copied cookie approved.
            if (!setsSessionCookie(ctx, issued.session.token)) return;
            // A session that replaces one the request couldn't prove bound stays unbound.
            if (replacedUnproven.get(ctx.context)?.has(issued.session.userId)) return;
            if (!(await config.enabled())) return;
            // `admin()` marks an impersonation session with the admin's user id. The browser
            // keeps one DBSC session per site and identifier, so registering it would replace
            // the admin's own, and `admin_session` could no longer be proven.
            if (issued.session.impersonatedBy) return;
            // `oauthPopup()` also hands the session to the page that opened the popup, which
            // sends it as `Authorization: Bearer` from a cross-site iframe, where the bound
            // cookie can't go. The server can't tell that page from a top-level one, and a
            // binding would lock it out, so the session stays unbound.
            if (await completesOAuthPopup(ctx)) return;
            if (config.shouldRegister && !(await config.shouldRegister(ctx))) return;

            const challenge = await createDbscChallenge({
              secret: ctx.context.secret,
              purpose: "register",
              sessionToken: issued.session.token,
              nowMs: config.now(),
            });
            const value = formatRegistrationHeader({
              algorithms: config.algorithms,
              challenge,
              path: `${basePath(ctx)}${DBSC_REGISTER_PATH}`,
            });
            for (const name of getDbscHeaderNames("registration", config.advanced.headers))
              ctx.setHeader(name, value);
            offeredSessions.set(ctx.context, issued.session.token);
          }),
        },
      ],
    },

    $ERROR_CODES: DBSC_ERROR_CODES,

    options: options as NoInfer<O>,

    /**
     * Runs the session check of `dbsc()`'s before hook on this request now. Better Auth runs
     * `hooks.before` ahead of every plugin hook, so call it first there when your hook
     * reads the session:
     *
     * ```ts
     * const dbscPlugin = dbsc();
     * betterAuth({
     *   plugins: [dbscPlugin],
     *   hooks: {
     *     before: createAuthMiddleware(async (ctx) => {
     *       await dbscPlugin.enforce(ctx);
     *       const session = await getSessionFromCtx(ctx); // null for a copied cookie
     *     }),
     *   },
     * });
     * ```
     *
     * It drops what the hook would drop and throws the hook's `401` for a bearer request,
     * and does nothing where the hook does nothing (`enabled`, `enforcement.exclude`). The hook
     * still runs afterwards, finds the request already checked, and adds `freshProof`. With
     * `enforcement.enabled: false` it does nothing, and the hook reports what it finds, once.
     */
    async enforce(ctx: HookContext): Promise<void> {
      if (!config.enforcement.enabled || !gated(ctx.path) || !(await config.enabled())) return;
      await gate(ctx);
    },
  } satisfies BetterAuthPlugin & { enforce(ctx: HookContext): Promise<void> };
  return plugin;
};

function ids(session: Session) {
  return { sessionId: session.id, userId: session.userId };
}

async function readSessionToken(ctx: HookContext): Promise<string | null> {
  const token = await ctx.getSignedCookie(
    ctx.context.authCookies.sessionToken.name,
    ctx.context.secret,
  );
  return typeof token === "string" && token ? token : null;
}

/**
 * The session token in each copy of the session cookie, the first copy first and each token
 * once. Better Auth reads only the first copy, and a browser can send a stale copy left
 * under another Path or Domain ahead of the current one. With no cookie name repeated, it
 * costs what `readSessionToken` does.
 */
async function sessionCookieTokens(ctx: HookContext): Promise<string[]> {
  const tokens = new Set<string>();
  const first = await readSessionToken(ctx);
  if (first) tokens.add(first);
  for (const { via, token } of await readRepeatedCarriers(ctx)) {
    if (via === "cookie") tokens.add(token);
  }
  return [...tokens];
}

/** Whether the response sets the session cookie to `token`, read the way `bearer()` reads it. */
function setsSessionCookie(ctx: HookContext, token: string): boolean {
  const setCookie = ctx.context.responseHeaders?.get("set-cookie");
  if (!setCookie) return false;
  const cookie = parseSetCookieHeader(setCookie).get(ctx.context.authCookies.sessionToken.name);
  if (!cookie || cookie["max-age"] === 0) return false;
  // A signed value is `<token>.<signature>`, and a base64 signature has no `.`.
  const dot = cookie.value.lastIndexOf(".");
  return dot > 0 && cookie.value.slice(0, dot) === token;
}

/**
 * While an admin impersonates someone, `admin()` keeps the admin's own session token in
 * this signed cookie as `<token>:<dont remember>`, and `/admin/stop-impersonating` swaps it
 * back in as the session cookie.
 */
async function readAdminSession(
  ctx: HookContext,
): Promise<{ cookie: string; token: string } | null> {
  const cookie = ctx.context.createAuthCookie("admin_session").name;
  const value = await ctx.getSignedCookie(cookie, ctx.context.secret);
  const token = typeof value === "string" ? value.split(":")[0] : undefined;
  return token ? { cookie, token } : null;
}

/**
 * Whether `oauthPopup()` completes this request in its popup and posts the session token to
 * the page that opened it. Read the way its own after hook reads it: an OAuth callback that
 * carries its signed marker cookie.
 */
async function completesOAuthPopup(ctx: HookContext): Promise<boolean> {
  if (!ctx.context.hasPlugin("oauth-popup")) return false;
  if (!ctx.path?.startsWith("/callback/") && !ctx.path?.startsWith("/oauth2/callback/"))
    return false;
  // Imported here, so apps without `oauthPopup()` don't load every Better Auth plugin. Apps
  // with it have already loaded this module, the only one that exports `oauthPopup()`.
  const { POPUP_MARKER_COOKIE } = await import("better-auth/plugins");
  const marker = ctx.context.createAuthCookie(POPUP_MARKER_COOKIE).name;
  return !!(await ctx.getSignedCookie(marker, ctx.context.secret));
}

/**
 * Whether the cookie `name` carries a session: `multiSession()` reads every signed cookie
 * whose name contains `_multi-`, and nothing else in Better Auth reads one. Without it, such
 * a cookie reaches no endpoint, so checking it would only cost reads.
 */
function isMultiSessionCookie(ctx: HookContext, name: string): boolean {
  return name.includes("_multi-") && ctx.context.hasPlugin("multi-session");
}

/**
 * The session token in `Authorization: Bearer`, read the way the `bearer()` plugin reads
 * it, which turns it into the session cookie in its own hook. Not verified: here it can
 * only cause a refusal, so a bad signature counts the same as a good one. Without
 * `bearer()`, nothing in Better Auth reads a session from the header, so it carries none.
 */
function readBearerToken(ctx: HookContext): string | null {
  if (!ctx.context.hasPlugin("bearer")) return null;
  const value = ctx.request?.headers.get("authorization") || ctx.headers?.get("authorization");
  if (!value || value.slice(0, 7).toLowerCase() !== "bearer ") return null;
  const token = value.slice(7).trim();
  if (!token) return null;
  // `bearer()` decodes a signed token that has `%` and takes an unsigned one as it is.
  const decoded = token.includes(".") && token.includes("%") ? tryDecode(token) : token;
  return decoded.split(".")[0] || null;
}

function tryDecode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

/** The names in the `Cookie` header. */
function cookieNames(headers: Headers | undefined): string[] {
  return (headers?.get("cookie") ?? "")
    .split(";")
    .map((pair) => pair.slice(0, Math.max(0, pair.indexOf("="))).trim())
    .filter(Boolean);
}

/** A copy of `headers` with every pair named in `names` removed from `Cookie`. */
function withoutCookies(headers: Headers | undefined, names: Set<string>): Headers {
  const copy = new Headers(headers);
  const kept = (copy.get("cookie") ?? "")
    .split(";")
    .map((pair) => pair.trim())
    .filter((pair) => pair && !names.has(pair.slice(0, Math.max(0, pair.indexOf("="))).trim()));
  copy.set("cookie", kept.join("; "));
  return copy;
}

/**
 * Removes the `Set-Cookie` lines queued so far for the session cookie, the cookie cache
 * and the account cookie, chunks included. A session read through Better Auth's
 * `getSession` queues them in the hook that reads it, and Better Auth merges each before
 * hook's headers into the response once the hook returns. So both are cleaned: the calling
 * hook's own, where `enforce` runs, and the ones merged from the hooks before it.
 */
function withoutQueuedSessionCookies(ctx: HookContext) {
  const { sessionToken, sessionData, accountData } = ctx.context.authCookies;
  const isSessionCookie = (name: string) =>
    name === sessionToken.name ||
    [sessionData.name, accountData.name].some(
      (base) =>
        name === base || (name.startsWith(`${base}.`) && /^\d+$/.test(name.slice(base.length + 1))),
    );
  for (const headers of new Set([ctx.responseHeaders, ctx.context.responseHeaders])) {
    const lines = headers?.getSetCookie() ?? [];
    const kept = lines.filter(
      (line) => !isSessionCookie(line.slice(0, Math.max(0, line.indexOf("="))).trim()),
    );
    if (!headers || kept.length === lines.length) continue;
    headers.delete("set-cookie");
    for (const line of kept) headers.append("set-cookie", line);
  }
}

/**
 * The session tokens in every copy of a carrier cookie whose name the `Cookie` header
 * repeats: the session cookie, a `multiSession()` cookie, or `admin_session`. Readers
 * disagree on which copy of a repeated name counts. better-call's `getSignedCookie`, which
 * the gate and most endpoints use, reads the first. `bearer()` rebuilds the header with
 * Better Auth's `parseCookies`, which keeps the last. So every copy is read here the way
 * `getSignedCookie` reads the first. A name sent once has no copy beyond the one the gate
 * has read already.
 */
async function readRepeatedCarriers(
  ctx: HookContext,
): Promise<{ via: DbscCarrier; token: string; cookie: string }[]> {
  const sessionCookie = ctx.context.authCookies.sessionToken.name;
  const adminCookie = ctx.context.createAuthCookie("admin_session").name;
  const pairs = cookiePairs(ctx.headers);
  const counts = new Map<string, number>();
  for (const { name } of pairs) counts.set(name, (counts.get(name) ?? 0) + 1);
  const carried: { via: DbscCarrier; token: string; cookie: string }[] = [];
  for (const { name, value } of pairs) {
    if ((counts.get(name) ?? 0) < 2) continue;
    let via: DbscCarrier;
    if (name === sessionCookie) via = "cookie";
    else if (name === adminCookie) via = "admin-session";
    else if (isMultiSessionCookie(ctx, name)) via = "multi-session";
    else continue;
    const signed = await readSignedValue(value, ctx.context.secret);
    // `admin_session` holds `<token>:<dont remember>`.
    const token = via === "admin-session" ? signed?.split(":")[0] : signed;
    if (token) carried.push({ via, token, cookie: name });
  }
  return carried;
}

/**
 * The session token in the first copy of the cookie `name`, read the way `getSignedCookie`
 * reads it: a first copy whose signature fails names nothing, whatever the copies after it.
 */
async function readFirstSignedCookie(
  headers: Headers,
  name: string,
  secret: string,
): Promise<string | null> {
  const first = cookiePairs(headers).find((pair) => pair.name === name);
  return first ? readSignedValue(first.value, secret) : null;
}

/**
 * A copy of `headers` without the cookie copies in `drop`, which maps a cookie name to the
 * session tokens whose copies go. A copy goes when its value names one of them, signed or
 * not (`admin_session` holds `<token>:<dont remember>`). The other copies of that name stay,
 * so a browser's stale copy of a cookie under another Path or Domain costs only that copy.
 */
function withoutCopies(headers: Headers | undefined, drop: Map<string, Set<string>>): Headers {
  const copy = new Headers(headers);
  const kept = (copy.get("cookie") ?? "")
    .split(";")
    .map((pair) => pair.trim())
    .filter((pair) => {
      const eq = pair.indexOf("=");
      const tokens = eq === -1 ? undefined : drop.get(pair.slice(0, eq).trim());
      if (!tokens) return pair !== "";
      const value = decodeCookieValue(pair.slice(eq + 1));
      const dot = value.lastIndexOf(".");
      const signed = dot < 1 ? value : value.slice(0, dot);
      return ![...tokens].some((token) => signed === token || signed.startsWith(`${token}:`));
    });
  copy.set("cookie", kept.join("; "));
  return copy;
}

/** The `name=value` pairs in the `Cookie` header, split the way better-call splits them. */
function cookiePairs(headers: Headers | undefined): { name: string; value: string }[] {
  return (headers?.get("cookie") ?? "").split(";").flatMap((pair) => {
    const eq = pair.indexOf("=");
    return eq === -1 ? [] : [{ name: pair.slice(0, eq).trim(), value: pair.slice(eq + 1) }];
  });
}

/** A raw cookie value decoded the way better-call decodes it: trimmed, unquoted, URI-decoded. */
function decodeCookieValue(raw: string): string {
  const value = raw.trim();
  return tryDecode(value.codePointAt(0) === 0x22 ? value.slice(1, -1) : value);
}

/**
 * One raw cookie value read the way better-call's `getSignedCookie` reads it: decoded, then
 * `<value>.<base64 HMAC-SHA-256 of value under the secret>`. Returns the value, or `null`
 * when the signature doesn't verify. The signature is decoded with `atob`, as better-call
 * does, which ignores the unused low bits of the last base64 character. Comparing signature
 * strings instead would miss a copy spelled another way.
 */
async function readSignedValue(raw: string, secret: string): Promise<string | null> {
  const value = decodeCookieValue(raw);
  const dot = value.lastIndexOf(".");
  const signature = value.slice(dot + 1);
  if (dot < 1 || signature.length !== 44 || !signature.endsWith("=")) return null;
  const signed = value.slice(0, dot);
  const encoder = new TextEncoder();
  try {
    const key = await crypto.subtle.importKey(
      "raw",
      encoder.encode(secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"],
    );
    const mac = Uint8Array.from(atob(signature), (char) => char.charCodeAt(0));
    return (await crypto.subtle.verify("HMAC", key, mac, encoder.encode(signed))) ? signed : null;
  } catch {
    return null;
  }
}

/**
 * The origin of Better Auth's `baseURL`, or `null` without one. With neither `baseURL` nor
 * `BETTER_AUTH_URL` set, Better Auth fills it in from each HTTP request only, so a direct
 * `auth.api` call, such as a sign-in from a server action, sees `""`.
 */
function endpointOrigin(ctx: HookContext): string | null {
  return ctx.context.baseURL ? new URL(ctx.context.baseURL).origin : null;
}

function basePath(ctx: HookContext): string {
  // Without a `baseURL`, the router serves `basePath`, with the leading `/` Better Auth adds.
  const path = ctx.context.baseURL
    ? new URL(ctx.context.baseURL).pathname
    : ctx.context.options.basePath || "/api/auth";
  return `${path.startsWith("/") ? "" : "/"}${path}`.replace(/\/+$/, "");
}

function isExcluded(path: string | undefined, exclude: string[]): boolean {
  if (!path) return false;
  return exclude.some((entry) => (entry.endsWith("/") ? path.startsWith(entry) : path === entry));
}

function isOrigin(value: string): boolean {
  try {
    return new URL(value).origin === value;
  } catch {
    return false;
  }
}

/**
 * The refresh initiator entry `value` was probably meant to be, or `undefined` when no
 * guess fits. Browsers compare entries to the requesting page's host as a URL serializes
 * it, and only `*` and a leading `*.` are wildcards (W3C DBSC §8.4), so an entry is
 * valid exactly when this returns it unchanged.
 */
function refreshInitiatorFix(value: string): string | undefined {
  const entry = value.trim();
  if (entry === "*") return "*";
  const wildcard = entry.startsWith("*");
  const rest = wildcard ? entry.replace(/^\*\.?/, "") : entry;
  let host: string;
  try {
    host = new URL(rest.includes("://") ? rest : `https://${rest}`).hostname;
  } catch {
    return undefined;
  }
  if (host === "") return undefined;
  // `*.` only expands for domains, so an IP address can only be listed as itself.
  return wildcard && !/^(\d+\.){3}\d+$|^\[/.test(host) ? `*.${host}` : host;
}
