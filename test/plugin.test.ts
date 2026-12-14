import { execFile } from "node:child_process";
import { createHmac } from "node:crypto";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import {
  BetterAuthError,
  betterAuth,
  type BetterAuthOptions,
  type BetterAuthPlugin,
} from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import {
  APIError,
  createAuthEndpoint,
  createAuthMiddleware,
  dispatchAuthEndpoint,
  getSessionFromCtx,
  sessionMiddleware,
} from "better-auth/api";
import { parseSetCookieHeader } from "better-auth/cookies";
import { getMigrations } from "better-auth/db/migration";
import {
  admin,
  anonymous,
  bearer,
  deviceAuthorization,
  emailOTP,
  genericOAuth,
  jwt,
  magicLink,
  multiSession,
  OAUTH_POPUP_DATA_ELEMENT_ID,
  oauthPopup,
  oneTimeToken,
  openAPI,
  POPUP_MARKER_COOKIE,
  twoFactor,
  username,
} from "better-auth/plugins";
import { describe, expect, it, vi } from "vitest";
import packageJson from "../package.json" with { type: "json" };
import { dbscClient } from "../src/client.ts";
import {
  createAdapterDbscStore,
  createMemoryDbscStore,
  dbsc,
  DBSC_ERROR_CODES,
  dbscSchema,
  resolveDbscOptions,
  type DbscBinding,
  type DbscCarrier,
  type DbscEvent,
  type DbscOptions,
  type DbscStore,
  type DbscStoreAdapter,
} from "../src/index.ts";
import {
  BASE,
  BOUND_COOKIE,
  Browser,
  challengeFrom,
  createTestAuth,
  Device,
  ORIGIN,
  type DbscPlugin,
  refreshLikeChrome,
  signUpAndBind,
  FRESH_PROOF_COOKIE,
} from "./helpers.ts";

const CHALLENGE = /^\d+\.[\w-]{22}\.[\w-]{43}$/;

describe("registration", () => {
  it("does not let a replayed registration outlive the first bound cookie", async () => {
    const { auth, clock } = await createTestAuth();
    const browser = new Browser(auth);
    const device = await Device.create();
    const signUp = await browser.signUp();
    const proof = await device.registrationProof(
      challengeFrom(signUp.headers.get("secure-session-registration")),
    );
    expect((await browser.register(proof)).status).toBe(200);

    // A lost answer can still be fetched again, but the cookie it gets dates from the
    // challenge: replays never stretch access past boundCookieMaxAge (300 s).
    clock.advance(290);
    expect((await browser.register(proof)).status).toBe(200);
    clock.advance(20);
    expect(await browser.getSession()).toBeNull();
  });

  it("offers DBSC on sign-up under both header names", async () => {
    const { auth } = await createTestAuth();
    const response = await new Browser(auth).signUp();

    expect(response.status).toBe(200);
    const standard = response.headers.get("secure-session-registration");
    expect(standard).toMatch(
      /^\(ES256 RS256\);path="\/api\/auth\/dbsc\/register";challenge="[^"]+"$/,
    );
    expect(challengeFrom(standard)).toMatch(CHALLENGE);
    expect(response.headers.get("sec-session-registration")).toBe(standard);
  });

  it("binds the session and returns the session config", async () => {
    const { auth } = await createTestAuth();
    const { browser, register } = await signUpAndBind(auth);

    expect(register.status).toBe(200);
    expect(await register.json()).toEqual({
      session_identifier: "better-auth",
      refresh_url: "/api/auth/dbsc/refresh",
      scope: {
        origin: ORIGIN,
        include_site: false,
        scope_specification: [{ type: "exclude", path: "/api/auth/dbsc/" }],
      },
      allowed_refresh_initiators: ["*"],
      credentials: [
        { type: "cookie", name: BOUND_COOKIE, attributes: "Path=/; HttpOnly; SameSite=Lax" },
      ],
    });
    expect(browser.cookies.has(BOUND_COOKIE)).toBe(true);
    expect(await browser.status()).toBe("bound");
    // The next challenge comes up front, so the first refresh needs no 403 round trip.
    const next = register.headers.get("secure-session-challenge");
    expect(next).toMatch(/^"[^"]+";id="better-auth"$/);
    expect(challengeFrom(next)).toMatch(CHALLENGE);
  });

  it("sets the bound cookie with exactly the attributes it advertises", async () => {
    const { auth } = await createTestAuth({}, { baseURL: "https://app.example.com" });
    const signUp = await auth.handler(
      new Request("https://app.example.com/api/auth/sign-up/email", {
        method: "POST",
        headers: { "content-type": "application/json", origin: "https://app.example.com" },
        body: JSON.stringify({
          email: "secure@example.com",
          password: "correct-horse-battery",
          name: "S",
        }),
      }),
    );
    const cookies = signUp.headers
      .getSetCookie()
      .map((line) => line.split(";")[0])
      .join("; ");
    const device = await Device.create();
    const challenge = challengeFrom(signUp.headers.get("secure-session-registration"));
    const register = await auth.handler(
      new Request("https://app.example.com/api/auth/dbsc/register", {
        method: "POST",
        headers: {
          cookie: cookies,
          "secure-session-response": await device.registrationProof(challenge, {
            aud: "https://app.example.com/api/auth/dbsc/register",
          }),
        },
      }),
    );
    const body = await register.json();
    expect(register.status, JSON.stringify(body)).toBe(200);
    const credential = body.credentials[0];
    expect(credential).toEqual({
      type: "cookie",
      name: "__Secure-better-auth.dbsc_token",
      attributes: "Path=/; HttpOnly; Secure; SameSite=Lax",
    });

    const setCookie = register.headers
      .getSetCookie()
      .find((line) => line.startsWith(`${credential.name}=`));
    const attributes = (setCookie ?? "")
      .split(";")
      .slice(1)
      .map((part) => part.trim().toLowerCase())
      .filter((part) => !/^(max-age|expires)=/.test(part));
    expect(new Set(attributes)).toEqual(new Set(credential.attributes.toLowerCase().split("; ")));
    expect(setCookie).toMatch(/Max-Age=300/);
  });

  it("accepts RS256 device keys", async () => {
    const { auth } = await createTestAuth();
    const { browser, register } = await signUpAndBind(auth, {
      device: await Device.create("RS256"),
    });
    expect(register.status).toBe(200);
    expect(await browser.status()).toBe("bound");
  });

  it("refuses a challenge this server did not issue for this session", async () => {
    const { auth } = await createTestAuth();
    const device = await Device.create();
    const a = new Browser(auth);
    const b = new Browser(auth);
    const aSignUp = await a.signUp();
    await b.signUp();

    const forged = await a.register(
      await device.registrationProof(`${Date.now()}.forged.not-a-mac`),
    );
    expect(forged.status).toBe(400);
    // Session A's challenge does not register session B.
    const crossed = await b.register(
      await device.registrationProof(
        challengeFrom(aSignUp.headers.get("secure-session-registration")),
      ),
    );
    expect(crossed.status).toBe(400);
    expect(await b.status()).toBe("unbound");
  });

  it("does not take a refresh challenge for a registration", async () => {
    const { auth } = await createTestAuth();
    const browser = new Browser(auth);
    await browser.signUp();
    // An unbound session gets no refresh challenge from the refresh endpoint, so mint one
    // the way the server would for a bound session and try to register with it.
    const { createDbscChallenge } = await import("../src/index.ts");
    const token = decodeURIComponent(browser.cookies.get("better-auth.session_token")!).split(
      ".",
    )[0]!;
    const refreshChallenge = await createDbscChallenge({
      secret: "test-secret-that-is-long-enough-for-better-auth-0123456789",
      purpose: "refresh",
      sessionToken: token,
      nowMs: Date.now(),
    });
    const device = await Device.create();
    expect((await browser.register(await device.registrationProof(refreshChallenge))).status).toBe(
      400,
    );
  });

  it("emits one registration event when two requests bind the same key concurrently", async () => {
    const events: string[] = [];
    let bindAttempts = 0;
    let release!: () => void;
    const bothReady = new Promise<void>((resolve) => {
      release = resolve;
    });
    const { auth, database } = await createTestAuth(
      {
        onEvent: (event) => void events.push(event.type),
        store: (ctx) => {
          const store = createAdapterDbscStore(ctx.adapter as unknown as DbscStoreAdapter);
          return {
            ...store,
            async bind(binding) {
              if (++bindAttempts === 2) release();
              await bothReady;
              return store.bind(binding);
            },
          };
        },
      },
      // A custom store gets no table from dbsc(), so this one declares the table it uses.
      { plugins: [{ id: "dbsc-session-table", schema: structuredClone(dbscSchema) }] },
    );
    const browser = new Browser(auth);
    const registration = await browser.signUp();
    const device = await Device.create();
    const proof = await device.registrationProof(
      challengeFrom(registration.headers.get("secure-session-registration")),
    );
    const responses = await Promise.all([browser.register(proof), browser.register(proof)]);
    expect(responses.map((response) => response.status)).toEqual([200, 200]);
    expect(database.prepare("SELECT COUNT(*) AS count FROM dbscSession").get()?.count).toBe(1);
    expect(events.filter((type) => type === "registered")).toHaveLength(1);
  });

  it("answers a repeated registration from the same key, and refuses another key", async () => {
    const { auth } = await createTestAuth();
    const { browser, device, registration } = await signUpAndBind(auth);

    // A lost answer: the browser sends the same registration again.
    const again = await browser.register(await device.registrationProof(registration));
    expect(again.status).toBe(200);

    const thief = await Device.create();
    const takeover = await browser.register(await thief.registrationProof(registration));
    expect(takeover.status).toBe(400);
    expect((await takeover.json()).code).toBe("DBSC_BOUND_TO_OTHER_KEY");
  });

  it("refuses an expired registration challenge", async () => {
    const { auth, clock } = await createTestAuth({ challengeExpiresIn: 60 });
    const browser = new Browser(auth);
    const signUp = await browser.signUp();
    clock.advance(61);
    const device = await Device.create();
    const response = await browser.register(
      await device.registrationProof(
        challengeFrom(signUp.headers.get("secure-session-registration")),
      ),
    );
    expect(response.status).toBe(400);
  });

  it("refuses an algorithm the server did not offer", async () => {
    const { auth } = await createTestAuth({ algorithms: ["ES256"] });
    const browser = new Browser(auth);
    const signUp = await browser.signUp();
    expect(signUp.headers.get("secure-session-registration")).toMatch(/^\(ES256\);/);
    const device = await Device.create("RS256");
    const response = await browser.register(
      await device.registrationProof(
        challengeFrom(signUp.headers.get("secure-session-registration")),
      ),
    );
    expect(response.status).toBe(400);
  });

  it("refuses a proof addressed to another origin", async () => {
    const { auth } = await createTestAuth();
    const browser = new Browser(auth);
    const device = await Device.create();
    const signUp = await browser.signUp();
    const response = await browser.register(
      await device.registrationProof(
        challengeFrom(signUp.headers.get("secure-session-registration")),
        {
          aud: "https://evil.example/api/auth/dbsc/register",
        },
      ),
    );
    expect(response.status).toBe(400);
    expect((await response.json()).code).toBe("DBSC_INVALID_PROOF");
  });

  it("keeps the proof's error as the cause on every supported Better Auth", async () => {
    const { auth } = await createTestAuth();
    const browser = new Browser(auth);
    const device = await Device.create();
    const signUp = await browser.signUp();
    const proof = await device.registrationProof(
      challengeFrom(signUp.headers.get("secure-session-registration")),
      { aud: "https://evil.example/api/auth/dbsc/register" },
    );
    const refusal = await auth.api
      .registerDbscSession({
        headers: new Headers({ cookie: browser.cookieHeader, "secure-session-response": proof }),
      })
      .catch((error: unknown) => error);
    expect(refusal).toMatchObject({ body: { code: "DBSC_INVALID_PROOF" } });
    expect((refusal as Error).cause).toMatchObject({ code: "AUDIENCE_MISMATCH" });
  });

  it("needs a signed-in session", async () => {
    const { auth } = await createTestAuth();
    const device = await Device.create();
    const response = await new Browser(auth).register(await device.registrationProof("anything"));
    expect(response.status).toBe(401);
  });

  it("does not re-register when Better Auth rolls the session expiry", async () => {
    // updateAge 0 makes every get-session refresh the session and set `newSession`.
    const { auth } = await createTestAuth({}, { session: { updateAge: 0 } });
    const browser = new Browser(auth);
    const signUp = await browser.signUp();
    const rolled = await browser.fetch("/get-session");
    expect(rolled.headers.get("secure-session-registration")).toBeNull();
    // The sign-in's challenge still registers.
    const device = await Device.create();
    const register = await browser.register(
      await device.registrationProof(
        challengeFrom(signUp.headers.get("secure-session-registration")),
      ),
    );
    expect(register.status).toBe(200);
  });

  it("lets shouldRegister skip a session, and honors the header names", async () => {
    const seen: (string | undefined)[] = [];
    const off = await createTestAuth({
      shouldRegister: (ctx) => {
        seen.push(ctx.context.newSession?.user.email);
        return false;
      },
    });
    const email = "skip@example.com";
    expect(
      (await new Browser(off.auth).signUp(email)).headers.get("secure-session-registration"),
    ).toBeNull();
    expect(seen).toEqual([email]);

    const standard = await createTestAuth({ advanced: { headers: "standard" } });
    const response = await new Browser(standard.auth).signUp();
    expect(response.headers.get("secure-session-registration")).not.toBeNull();
    expect(response.headers.get("sec-session-registration")).toBeNull();
  });
});

describe("refresh", () => {
  it("needs the session id header only the browser sends", async () => {
    const { auth } = await createTestAuth();
    const { browser } = await signUpAndBind(auth);
    const response = await browser.fetch("/dbsc/refresh", { method: "POST" });
    expect(response.status).toBe(400);
  });

  it("answers a proof-less refresh with 403 and a fresh challenge", async () => {
    const { auth } = await createTestAuth();
    const { browser } = await signUpAndBind(auth);
    const response = await browser.refresh();
    expect(response.status).toBe(403);
    expect(response.headers.get("secure-session-challenge")).toMatch(/^"[^"]+";id="better-auth"$/);
    expect(response.headers.get("sec-session-challenge")).toBe(
      response.headers.get("secure-session-challenge"),
    );
  });

  it("issues a new bound cookie for a valid proof, and only once", async () => {
    const { auth } = await createTestAuth();
    const { browser, device, register } = await signUpAndBind(auth);
    const proof = await device.refreshProof(
      challengeFrom(register.headers.get("secure-session-challenge")),
    );
    browser.cookies.delete(BOUND_COOKIE);

    const refresh = await browser.refresh(proof);
    expect(refresh.status).toBe(200);
    expect((await refresh.json()).session_identifier).toBe("better-auth");
    expect(await browser.status()).toBe("bound");

    browser.cookies.delete(BOUND_COOKIE);
    const replay = await browser.refresh(proof);
    expect(replay.status).toBe(403);
    expect(browser.cookies.has(BOUND_COOKIE)).toBe(false);
  });

  it("spends a proof once even when requests race", async () => {
    const { auth } = await createTestAuth();
    const { browser, device, register } = await signUpAndBind(auth);
    const proof = await device.refreshProof(
      challengeFrom(register.headers.get("secure-session-challenge")),
    );
    const results = await Promise.all([
      browser.refresh(proof),
      browser.refresh(proof),
      browser.refresh(proof),
    ]);
    expect(results.map((response) => response.status).sort()).toEqual([200, 403, 403]);
  });

  it("refuses an older challenge once a newer one is spent", async () => {
    const { auth, clock } = await createTestAuth();
    const { browser, device, register } = await signUpAndBind(auth);
    const older = challengeFrom(register.headers.get("secure-session-challenge"));
    clock.advance(1);
    expect((await refreshLikeChrome(browser, device)).status).toBe(200);
    expect((await browser.refresh(await device.refreshProof(older))).status).toBe(403);
  });

  it("refuses a proof from any key but the bound one, without spending the challenge", async () => {
    const { auth } = await createTestAuth();
    const { browser, device, register } = await signUpAndBind(auth);
    const thief = await Device.create();
    const challenge = challengeFrom(register.headers.get("secure-session-challenge"));

    expect((await browser.refresh(await thief.refreshProof(challenge))).status).toBe(403);
    expect((await browser.refresh(await device.refreshProof(challenge))).status).toBe(200);
  });

  it("refuses an expired challenge with a new one", async () => {
    const { auth, clock } = await createTestAuth({ challengeExpiresIn: 60 });
    const { browser, device, register } = await signUpAndBind(auth);
    const challenge = challengeFrom(register.headers.get("secure-session-challenge"));
    clock.advance(61);
    const response = await browser.refresh(await device.refreshProof(challenge));
    expect(response.status).toBe(403);
    expect(challengeFrom(response.headers.get("secure-session-challenge"))).not.toBe(challenge);
  });

  it("ends the browser's DBSC session when there is nothing to refresh", async () => {
    const { auth } = await createTestAuth();
    const { browser } = await signUpAndBind(auth);
    expect(await (await browser.refresh(undefined, '"another-app"')).json()).toEqual({
      continue: false,
    });
    expect(await (await new Browser(auth).refresh()).json()).toEqual({ continue: false });

    const plain = new Browser(auth);
    await plain.signUp();
    expect(await (await plain.refresh()).json()).toEqual({ continue: false });
  });
});

describe("proof audience and scope.origin", () => {
  const APP = "https://app.example.com";
  const SITE = "https://example.com";
  const aud = (origin: string, endpoint: "register" | "refresh") =>
    `${origin}/api/auth/dbsc/${endpoint}`;
  const SECURE_BOUND_COOKIE = `__Secure-${BOUND_COOKIE}`;

  /** A browser on `app.example.com`, signed up, before it registers. */
  async function signUpOnApp(scope?: DbscOptions["scope"], extra: Partial<BetterAuthOptions> = {}) {
    const events: DbscEvent[] = [];
    const { auth } = await createTestAuth(
      { scope, onEvent: (event) => void events.push(event) },
      { baseURL: APP, ...extra },
    );
    const browser = new Browser(auth, `${APP}/api/auth`);
    const signUp = await browser.signUp();
    expect(signUp.status).toBe(200);
    return {
      browser,
      events,
      device: await Device.create(),
      registration: challengeFrom(signUp.headers.get("secure-session-registration")),
    };
  }

  it("registers and refreshes on a subdomain with scope.includeSite and scope.origin on the site", async () => {
    const { browser, events, device, registration } = await signUpOnApp({
      origin: SITE,
      includeSite: true,
    });
    const register = await browser.register(
      await device.registrationProof(registration, { aud: aud(APP, "register") }),
    );
    const config = await register.json();
    expect(register.status, JSON.stringify(config)).toBe(200);
    // The browser takes include_site only when the scope origin's host is the site (DBSC §8.9
    // step 11.1), and resolves refresh_url against the registration endpoint (step 8).
    expect(config.scope).toMatchObject({ origin: SITE, include_site: true });
    expect(new URL(config.refresh_url, aud(APP, "register")).href).toBe(aud(APP, "refresh"));
    expect(await browser.status()).toBe("bound");

    browser.cookies.delete(SECURE_BOUND_COOKIE);
    const challenged = await browser.refresh();
    expect(challenged.status).toBe(403);
    const refresh = await browser.refresh(
      await device.refreshProof(challengeFrom(challenged.headers.get("secure-session-challenge")), {
        aud: aud(APP, "refresh"),
      }),
    );
    expect(refresh.status).toBe(200);
    expect((await refresh.json()).scope).toMatchObject({ origin: SITE, include_site: true });
    expect(await browser.status()).toBe("bound");
    expect(events.map(({ type }) => type)).toEqual([
      "registered",
      "refresh_challenged",
      "refreshed",
    ]);
  });

  it("checks proofs against baseURL's origin alone by default", async () => {
    const { browser, events, device, registration } = await signUpOnApp();
    const toSite = await browser.register(
      await device.registrationProof(registration, { aud: aud(SITE, "register") }),
    );
    expect(toSite.status).toBe(400);
    const register = await browser.register(
      await device.registrationProof(registration, { aud: aud(APP, "register") }),
    );
    expect(register.status).toBe(200);
    expect((await register.json()).scope).toMatchObject({ origin: APP, include_site: false });

    const challenge = challengeFrom(register.headers.get("secure-session-challenge"));
    browser.cookies.delete(SECURE_BOUND_COOKIE);
    const rejected = await browser.refresh(
      await device.refreshProof(challenge, { aud: aud(SITE, "refresh") }),
    );
    expect(rejected.status).toBe(403);
    const refresh = await browser.refresh(
      await device.refreshProof(challengeFrom(rejected.headers.get("secure-session-challenge")), {
        aud: aud(APP, "refresh"),
      }),
    );
    expect(refresh.status).toBe(200);
    expect(events).toContainEqual(
      expect.objectContaining({ type: "registration_refused", reason: "invalid_proof" }),
    );
    expect(events).toContainEqual(
      expect.objectContaining({ type: "proof_rejected", reason: "AUDIENCE_MISMATCH" }),
    );
  });

  it("keeps accepting proofs on scope.origin when baseURL is an address the browser never calls", async () => {
    // A proxy serves https://app.example.com from an app configured as http://localhost:3000.
    const { browser, device, registration } = await signUpOnApp(
      { origin: APP },
      { baseURL: ORIGIN, trustedOrigins: [APP] },
    );
    const register = await browser.register(
      await device.registrationProof(registration, { aud: aud(APP, "register") }),
    );
    expect(register.status).toBe(200);
    expect((await register.json()).scope).toMatchObject({ origin: APP });
    const challenge = challengeFrom(register.headers.get("secure-session-challenge"));
    browser.cookies.delete(BOUND_COOKIE);
    const refresh = await browser.refresh(
      await device.refreshProof(challenge, { aud: aud(APP, "refresh") }),
    );
    expect(refresh.status).toBe(200);
  });

  it("refuses a proof addressed to any other origin when scope.origin is set", async () => {
    const { browser, events, device, registration } = await signUpOnApp({
      origin: SITE,
      includeSite: true,
    });
    for (const origin of ["https://evil.example", "https://www.example.com"]) {
      const refused = await browser.register(
        await device.registrationProof(registration, { aud: aud(origin, "register") }),
      );
      expect(refused.status).toBe(400);
      expect((await refused.json()).code).toBe("DBSC_INVALID_PROOF");
    }
    const register = await browser.register(
      await device.registrationProof(registration, { aud: aud(APP, "register") }),
    );
    expect(register.status).toBe(200);

    const challenge = challengeFrom(register.headers.get("secure-session-challenge"));
    browser.cookies.delete(SECURE_BOUND_COOKIE);
    for (const origin of ["https://evil.example", "https://www.example.com"]) {
      const rejected = await browser.refresh(
        await device.refreshProof(challenge, { aud: aud(origin, "refresh") }),
      );
      expect(rejected.status).toBe(403);
    }
    expect(browser.cookies.has(SECURE_BOUND_COOKIE)).toBe(false);
    expect(
      events.flatMap((event) =>
        event.type === "registration_refused" || event.type === "proof_rejected"
          ? [[event.type, event.reason]]
          : [],
      ),
    ).toEqual([
      ["registration_refused", "invalid_proof"],
      ["registration_refused", "invalid_proof"],
      ["proof_rejected", "AUDIENCE_MISMATCH"],
      ["proof_rejected", "AUDIENCE_MISMATCH"],
    ]);
  });
});

// With no `baseURL` or `BETTER_AUTH_URL`, Better Auth fills one in from each HTTP request, so
// a direct `auth.api` call, such as a sign-in from a server action, sees `baseURL: ""`.
describe("without baseURL", () => {
  for (const basePath of [undefined, "/auth"]) {
    const path = basePath ?? "/api/auth";

    it(`offers DBSC at ${path} to auth.api sign-up and sign-in, as over HTTP`, async () => {
      const { auth } = await createTestAuth({}, { baseURL: undefined, basePath });
      const offer = new RegExp(`^\\(ES256 RS256\\);path="${path}/dbsc/register";challenge="`);
      const email = `user-${crypto.randomUUID()}@example.com`;
      const signUp = await auth.api.signUpEmail({
        body: { email, password: "correct-horse-battery", name: "Test User" },
        returnHeaders: true,
      });
      expect(signUp.headers.get("secure-session-registration")).toMatch(offer);
      const signIn = await auth.api.signInEmail({
        body: { email, password: "correct-horse-battery" },
        returnHeaders: true,
      });
      expect(signIn.headers.get("secure-session-registration")).toMatch(offer);

      // The browser registers over HTTP with the cookie the server action passed on.
      const browser = new Browser(auth, `${ORIGIN}${path}`);
      for (const line of signIn.headers.getSetCookie()) {
        const pair = line.split(";")[0]!;
        browser.cookies.set(pair.slice(0, pair.indexOf("=")), pair.slice(pair.indexOf("=") + 1));
      }
      const device = await Device.create();
      const register = await browser.register(
        await device.registrationProof(
          challengeFrom(signIn.headers.get("secure-session-registration")),
          { aud: `${ORIGIN}${path}/dbsc/register` },
        ),
      );
      expect(register.status).toBe(200);
      expect(await register.json()).toMatchObject({
        refresh_url: `${path}/dbsc/refresh`,
        scope: {
          origin: ORIGIN,
          scope_specification: [{ type: "exclude", path: `${path}/dbsc/` }],
        },
      });
      expect(await browser.status()).toBe("bound");
      expect(
        (await new Browser(auth, `${ORIGIN}${path}`).signUp()).headers.get(
          "secure-session-registration",
        ),
      ).toMatch(offer);
    });
  }

  // A setup that can't name the audience isn't a bad proof, and reporting `proof_rejected`
  // would read as theft.
  it("throws on a proof through auth.api, which has no origin to check it against, and reports nothing", async () => {
    const events: DbscEvent[] = [];
    const { auth } = await createTestAuth(
      { onEvent: (event) => void events.push(event) },
      { baseURL: undefined },
    );
    const browser = new Browser(auth);
    const device = await Device.create();
    const signUp = await browser.signUp();
    const challenge = challengeFrom(signUp.headers.get("secure-session-registration"));
    const register = async (claims: Record<string, unknown>) =>
      auth.api.registerDbscSession({
        headers: new Headers({
          cookie: browser.cookieHeader,
          "secure-session-response": await device.registrationProof(challenge, claims),
        }),
      });
    await expect(register({})).rejects.toThrowErrorMatchingInlineSnapshot(
      `[BetterAuthError: dbsc() checks each DBSC proof's \`aud\` against the origin of Better Auth's \`baseURL\`, but this \`auth.api\` call has none: without \`baseURL\` or \`BETTER_AUTH_URL\`, Better Auth reads it from each HTTP request only. Set \`baseURL\`, or dbsc()'s \`scope.origin\`.]`,
    );
    // An origin can't be guessed, so a proof without `aud` throws too.
    await expect(register({ aud: undefined })).rejects.toThrow(BetterAuthError);
    expect(await browser.status()).toBe("unbound");

    // Over HTTP, Better Auth has the origin, so the same challenge registers.
    const bound = await browser.register(await device.registrationProof(challenge));
    expect(bound.status).toBe(200);
    const proof = await device.refreshProof(
      challengeFrom(bound.headers.get("secure-session-challenge")),
    );
    await expect(
      auth.api.refreshDbscSession({
        headers: new Headers({
          cookie: browser.cookieHeader,
          "sec-secure-session-id": '"better-auth"',
          "secure-session-response": proof,
        }),
      }),
    ).rejects.toThrow(BetterAuthError);
    // The challenge wasn't spent, so the same proof refreshes over HTTP.
    expect((await browser.refresh(proof)).status).toBe(200);
    expect(events.map(({ type }) => type)).toEqual(["registered", "refreshed"]);
  });

  it("checks proofs through auth.api against scope.origin alone", async () => {
    const events: DbscEvent[] = [];
    const { auth } = await createTestAuth(
      { scope: { origin: ORIGIN }, onEvent: (event) => void events.push(event) },
      { baseURL: undefined },
    );
    const browser = new Browser(auth);
    const device = await Device.create();
    const signUp = await browser.signUp();
    const challenge = challengeFrom(signUp.headers.get("secure-session-registration"));
    const register = (aud: string) =>
      device.registrationProof(challenge, { aud }).then((proof) =>
        auth.api.registerDbscSession({
          headers: new Headers({ cookie: browser.cookieHeader, "secure-session-response": proof }),
          returnHeaders: true,
        }),
      );
    const refusal = await register("https://evil.example/api/auth/dbsc/register").catch(
      (error: unknown) => error,
    );
    expect(refusal).toMatchObject({ body: { code: "DBSC_INVALID_PROOF" } });

    const bound = await register(`${ORIGIN}/api/auth/dbsc/register`);
    expect(bound.response).toMatchObject({
      refresh_url: "/api/auth/dbsc/refresh",
      scope: { origin: ORIGIN },
    });
    const refreshChallenge = challengeFrom(bound.headers.get("secure-session-challenge"));
    const refresh = (aud: string) =>
      device.refreshProof(refreshChallenge, { aud }).then((proof) =>
        auth.api.refreshDbscSession({
          headers: new Headers({
            cookie: browser.cookieHeader,
            "sec-secure-session-id": '"better-auth"',
            "secure-session-response": proof,
          }),
          returnHeaders: true,
        }),
      );
    // The bound key signed it, for another origin: still refused and reported.
    const rejected = await refresh("https://evil.example/api/auth/dbsc/refresh").catch(
      (error: unknown) => error,
    );
    expect(rejected).toMatchObject({ statusCode: 403 });

    const renewed = await refresh(`${ORIGIN}/api/auth/dbsc/refresh`);
    expect(renewed.response).toMatchObject({ scope: { origin: ORIGIN } });
    expect(renewed.headers.getSetCookie().join()).toContain(`${BOUND_COOKIE}=`);
    expect(
      events.flatMap((event) => ("reason" in event ? [[event.type, event.reason]] : [])),
    ).toEqual([
      ["registration_refused", "invalid_proof"],
      ["proof_rejected", "AUDIENCE_MISMATCH"],
    ]);
  });
});

describe("enforcement", () => {
  it("leaves sessions alone in browsers without DBSC", async () => {
    const { auth } = await createTestAuth();
    const browser = new Browser(auth);
    await browser.signUp();
    expect(browser.cookies.has(BOUND_COOKIE)).toBe(false);
    expect(await browser.getSession()).not.toBeNull();
    expect(await browser.status()).toBe("unbound");
    expect((await browser.fetch("/list-sessions")).status).toBe(200);
  });

  it("treats a bound session without its bound cookie as signed out", async () => {
    const { auth } = await createTestAuth();
    const { browser } = await signUpAndBind(auth);
    expect(await browser.getSession()).not.toBeNull();

    browser.cookies.delete(BOUND_COOKIE);
    expect(await browser.getSession()).toBeNull();
    expect((await browser.fetch("/list-sessions")).status).toBe(401);
    expect(await browser.status()).toBe("no-session");
  });

  it("never lets a copied cookie sign the owner out", async () => {
    const { auth } = await createTestAuth();
    const { browser: owner } = await signUpAndBind(auth);
    const thief = new Browser(auth);
    thief.cookies.set("better-auth.session_token", owner.cookies.get("better-auth.session_token")!);

    expect((await thief.post("/revoke-sessions", {})).status).toBe(401);
    await thief.post("/sign-out", {});
    expect(await owner.getSession()).not.toBeNull();
  });

  it("refuses an expired bound cookie until the browser refreshes", async () => {
    const { auth, clock } = await createTestAuth({ boundCookieMaxAge: 60 });
    const { browser, device } = await signUpAndBind(auth);
    clock.advance(61);
    // The jar still sends the cookie; the server does not trust its own Max-Age.
    expect(await browser.getSession()).toBeNull();
    expect((await refreshLikeChrome(browser, device)).status).toBe(200);
    expect(await browser.getSession()).not.toBeNull();
  });

  it("refuses a bound cookie minted for another session", async () => {
    const { auth } = await createTestAuth();
    const a = await signUpAndBind(auth);
    const b = await signUpAndBind(auth);
    b.browser.cookies.set(BOUND_COOKIE, a.browser.cookies.get(BOUND_COOKIE)!);
    expect(await b.browser.getSession()).toBeNull();
  });

  it("applies to auth.api.getSession calls from server code", async () => {
    const { auth } = await createTestAuth();
    const { browser } = await signUpAndBind(auth);
    expect(
      await auth.api.getSession({ headers: new Headers({ cookie: browser.cookieHeader }) }),
    ).not.toBeNull();
    browser.cookies.delete(BOUND_COOKIE);
    expect(
      await auth.api.getSession({ headers: new Headers({ cookie: browser.cookieHeader }) }),
    ).toBeNull();
  });

  it("observes server-side revocation while the session cookie cache is warm", async () => {
    const { auth } = await createTestAuth({}, { session: { cookieCache: { enabled: true } } });
    const { browser } = await signUpAndBind(auth);
    const session = await browser.getSession();
    expect(session).not.toBeNull();
    expect([...browser.cookies.keys()].some((name) => name.endsWith("session_data"))).toBe(true);
    const { internalAdapter } = await auth.$context;
    await internalAdapter.deleteSession(String(session!.session.token));
    expect(
      await auth.api.getSession({ headers: new Headers({ cookie: browser.cookieHeader }) }),
    ).toBeNull();
  });

  it("does not answer from session.cookieCache for a copied cookie", async () => {
    const { auth } = await createTestAuth(
      {},
      { session: { cookieCache: { enabled: true, maxAge: 300 } } },
    );
    const { browser } = await signUpAndBind(auth);
    expect(await browser.getSession()).not.toBeNull();
    expect([...browser.cookies.keys()].some((name) => name.endsWith("session_data"))).toBe(true);
    browser.cookies.delete(BOUND_COOKIE);
    expect(await browser.getSession()).toBeNull();
  });

  it("refuses a bound session sent as a bearer token", async () => {
    const { auth } = await createTestAuth({}, { plugins: [bearer()] });
    const { browser } = await signUpAndBind(auth);
    const token = decodeURIComponent(browser.cookies.get("better-auth.session_token")!);
    const viaBearer = new Browser(auth);
    const headers = { authorization: `Bearer ${token}` };
    expect((await viaBearer.fetch("/get-session", { headers })).status).toBe(401);
    expect((await viaBearer.fetch("/list-sessions", { headers })).status).toBe(401);
  });

  it("throws from auth.api.getSession for a bound session sent as a bearer token", async () => {
    const { auth } = await createTestAuth({}, { plugins: [bearer()] });
    const { browser } = await signUpAndBind(auth);
    const token = decodeURIComponent(browser.cookies.get("better-auth.session_token")!);
    const headers = new Headers({ authorization: `Bearer ${token}` });
    await expect(auth.api.getSession({ headers })).rejects.toMatchObject({
      statusCode: 401,
      body: { code: DBSC_ERROR_CODES.DBSC_CREDENTIAL_REQUIRED.code },
    });
  });

  it("ignores Authorization without bearer(), which is all that reads a session from it", async () => {
    const events: DbscEvent[] = [];
    const { auth } = await createTestAuth({ onEvent: (event) => void events.push(event) });
    const { browser } = await signUpAndBind(auth);
    const token = decodeURIComponent(browser.cookies.get("better-auth.session_token")!);
    events.length = 0;
    for (const value of [token, token.split(".")[0]!]) {
      const headers = new Headers({ authorization: `Bearer ${value}` });
      expect(await auth.api.getSession({ headers })).toBeNull();
      const response = await new Browser(auth).fetch("/get-session", { headers });
      expect(response.status).toBe(200);
      expect(await response.json()).toBeNull();
    }
    expect(events).toEqual([]);
  });

  it("lets a user whose device key is gone sign in again", async () => {
    const { auth } = await createTestAuth();
    const email = "returning@example.com";
    const { browser } = await signUpAndBind(auth, { email });
    browser.cookies.delete(BOUND_COOKIE);

    const signIn = await browser.signIn(email);
    expect(signIn.status).toBe(200);
    expect(signIn.headers.get("secure-session-registration")).not.toBeNull();
    expect(await browser.status()).toBe("unbound");
  });

  it("observes without refusing when enforcement is off, and honors exclude", async () => {
    const observe = await createTestAuth({ enforcement: { enabled: false } });
    const a = await signUpAndBind(observe.auth);
    a.browser.cookies.delete(BOUND_COOKIE);
    expect(await a.browser.getSession()).not.toBeNull();

    const excluded = await createTestAuth({ enforcement: { exclude: ["/list-sessions"] } });
    const b = await signUpAndBind(excluded.auth);
    b.browser.cookies.delete(BOUND_COOKIE);
    expect((await b.browser.fetch("/list-sessions")).status).toBe(200);
    expect(await b.browser.getSession()).toBeNull();
  });

  it("clears the DBSC cookies on sign-out and drops the binding with the session", async () => {
    const { auth, database } = await createTestAuth();
    const { browser } = await signUpAndBind(auth);
    const rows = () =>
      (database.prepare('select count(*) as n from "dbscSession"').get() as { n: number }).n;
    expect(rows()).toBe(1);

    const response = await browser.post("/sign-out", {});
    expect(response.status).toBe(200);
    expect(browser.cookies.has(BOUND_COOKIE)).toBe(false);
    expect(rows()).toBe(0);
  });
});

const SESSION_COOKIE = "better-auth.session_token";
const POPUP_COOKIE = `better-auth.${POPUP_MARKER_COOKIE}`;

/** The signed session token in a jar, as `bearer()` hands it out in `set-auth-token`. */
const tokenOf = (browser: Browser) => decodeURIComponent(browser.cookies.get(SESSION_COOKIE)!);
const multiCookieOf = (browser: Browser) =>
  [...browser.cookies].find(([name]) => name.startsWith(`${SESSION_COOKIE}_multi-`))!;

describe("which sessions are offered DBSC", () => {
  const denyUnbound: DbscOptions = {
    freshProof: { paths: { "/update-user": { unbound: "deny" } } },
  };

  /** The thief has no binding to answer `unbound: "deny"` with, and the owner keeps the session. */
  async function expectThiefStillDenied(thief: Browser, owner: Browser) {
    const denied = await thief.post("/update-user", { name: "thief was here" });
    expect(denied.status).toBe(403);
    expect((await denied.json()).code).toBe("DBSC_BINDING_REQUIRED");
    expect(await owner.status()).toBe("unbound");
  }

  it("does not offer DBSC for a copied session that multiSession() switches to", async () => {
    const { auth } = await createTestAuth(denyUnbound, { plugins: [multiSession()] });
    const owner = new Browser(auth); // a browser without DBSC, so its session stays unbound
    await owner.signUp();
    const sessionToken = tokenOf(owner).split(".")[0]!;
    const thief = new Browser(auth);
    // A signed cookie's MAC covers its value, not its name, so the copied session cookie
    // works unchanged as a `_multi-` cookie.
    thief.cookies.set(
      `${SESSION_COOKIE}_multi-${sessionToken.toLowerCase()}`,
      owner.cookies.get(SESSION_COOKIE)!,
    );

    const switched = await thief.post("/multi-session/set-active", { sessionToken });
    expect(switched.status).toBe(200);
    expect(switched.headers.get("secure-session-registration")).toBeNull();
    expect(switched.headers.get("sec-session-registration")).toBeNull();
    await expectThiefStillDenied(thief, owner);
  });

  it("does not offer DBSC for a copied session that a one-time token hands over", async () => {
    const { auth } = await createTestAuth(denyUnbound, { plugins: [oneTimeToken()] });
    const owner = new Browser(auth);
    await owner.signUp();
    const thief = new Browser(auth);
    thief.cookies.set(SESSION_COOKIE, owner.cookies.get(SESSION_COOKIE)!);
    const { token } = await (await thief.fetch("/one-time-token/generate")).json();
    thief.cookies.clear();

    const verified = await thief.post("/one-time-token/verify", { token });
    expect(verified.status).toBe(200);
    expect(verified.headers.get("secure-session-registration")).toBeNull();
    expect(verified.headers.get("sec-session-registration")).toBeNull();
    await expectThiefStillDenied(thief, owner);
  });

  it("does not offer DBSC for a session deviceAuthorization() hands out as a token", async () => {
    const { auth } = await createTestAuth(denyUnbound, {
      plugins: [deviceAuthorization(), bearer()],
    });
    const owner = new Browser(auth);
    await owner.signUp();
    const thief = new Browser(auth);
    thief.cookies.set(SESSION_COOKIE, owner.cookies.get(SESSION_COOKIE)!);
    await expectThiefStillDenied(thief, owner);

    // The copied cookie approves the thief's own device code, and the poll creates a session.
    const device = new Browser(auth);
    const code = await (await device.post("/device/code", { client_id: "cli" })).json();
    expect((await thief.fetch(`/device?user_code=${code.user_code}`)).status).toBe(200);
    expect((await thief.post("/device/approve", { userCode: code.user_code })).status).toBe(200);
    const poll = await device.post("/device/token", {
      grant_type: "urn:ietf:params:oauth:grant-type:device_code",
      device_code: code.device_code,
      client_id: "cli",
    });
    expect(poll.status).toBe(200);
    expect(poll.headers.get("secure-session-registration")).toBeNull();
    expect(poll.headers.get("sec-session-registration")).toBeNull();

    const { access_token } = await poll.json();
    const update = await device.fetch("/update-user", {
      method: "POST",
      headers: {
        authorization: `Bearer ${access_token}`,
        "content-type": "application/json",
        origin: ORIGIN,
      },
      body: JSON.stringify({ name: "thief was here" }),
    });
    expect(update.status).toBe(403);
    expect((await update.json()).code).toBe("DBSC_BINDING_REQUIRED");
    expect((await owner.getSession())!.user.name).toBe("Test User");
  });

  it("offers DBSC through auth.api only for a session the call created", async () => {
    const { auth } = await createTestAuth({}, { plugins: [multiSession()] });
    const email = `user-${crypto.randomUUID()}@example.com`;
    await new Browser(auth).signUp(email);

    const signIn = await auth.api.signInEmail({
      body: { email, password: "correct-horse-battery" },
      returnHeaders: true,
    });
    expect(signIn.headers.get("secure-session-registration")).not.toBeNull();

    const multi = signIn.headers
      .getSetCookie()
      .map((line) => line.split(";")[0]!)
      .find((pair) => pair.startsWith(`${SESSION_COOKIE}_multi-`))!;
    // Plugins passed to `createTestAuth` don't reach the type of `auth.api`.
    const api = auth.api as typeof auth.api & {
      setActiveSession: (input: object) => Promise<{
        headers: Headers;
        response: { session: { token: string } } | null;
      }>;
    };
    const switched = await api.setActiveSession({
      body: { sessionToken: signIn.response.token },
      headers: new Headers({ cookie: multi }),
      returnHeaders: true,
    });
    expect(switched.response?.session.token).toBe(signIn.response.token);
    expect(switched.headers.get("secure-session-registration")).toBeNull();
  });

  /** An OAuth provider whose token and user info endpoints answer without a network. */
  const idp = () =>
    genericOAuth({
      config: [
        {
          providerId: "idp",
          clientId: "client",
          clientSecret: "secret",
          authorizationUrl: "https://idp.example.com/authorize",
          tokenUrl: "https://idp.example.com/token",
          getToken: async () => ({ accessToken: "idp-access-token" }),
          getUserInfo: async () => ({
            id: "idp-user",
            email: "oauth@example.com",
            emailVerified: true,
            name: "OAuth User",
          }),
        },
      ],
    });
  const withOAuthPopup = () => ({
    plugins: [idp(), oauthPopup(), bearer()],
    trustedOrigins: [ORIGIN],
  });

  /** Signs `browser` in through `idp()` by redirect, and returns the callback's response. */
  async function oauthCallback(browser: Browser) {
    const started = await browser.post("/sign-in/social", {
      provider: "idp",
      callbackURL: "/dashboard",
    });
    const state = new URL((await started.json()).url).searchParams.get("state");
    const response = await browser.fetch(`/callback/idp?code=idp-code&state=${state}`);
    expect(new URL(response.headers.get("location")!, ORIGIN).pathname).toBe("/dashboard");
    return response;
  }

  /** Opens `oauthPopup()`'s sign-in in `popup`, as `signIn.popup` does, up to the IdP. */
  async function startPopup(popup: Browser) {
    const started = await popup.fetch(
      `/oauth-popup/start?provider=idp&popupOrigin=${encodeURIComponent(ORIGIN)}&popupNonce=n1`,
    );
    expect(started.status).toBe(302);
    return new URL(started.headers.get("location")!).searchParams.get("state");
  }

  /** Each signs a new browser in a different way, and returns the response that did it. */
  const signIns: Record<string, () => Promise<{ browser: Browser; response: Response }>> = {
    "an email sign-in": async () => {
      const { auth } = await createTestAuth();
      const email = `user-${crypto.randomUUID()}@example.com`;
      await new Browser(auth).signUp(email);
      const browser = new Browser(auth);
      return { browser, response: await browser.signIn(email) };
    },
    "an OAuth callback": async () => {
      const { auth } = await createTestAuth({}, { plugins: [idp()] });
      const browser = new Browser(auth);
      return { browser, response: await oauthCallback(browser) };
    },
    "an OAuth callback by redirect, with oauthPopup() installed": async () => {
      const { auth } = await createTestAuth({}, withOAuthPopup());
      const browser = new Browser(auth);
      return { browser, response: await oauthCallback(browser) };
    },
    // `oauthPopup()`'s marker cookie lives 10 minutes and only its callback clears it.
    "an email sign-in after a popup sign-in was closed at the IdP": async () => {
      const { auth } = await createTestAuth({}, withOAuthPopup());
      const email = `user-${crypto.randomUUID()}@example.com`;
      await new Browser(auth).signUp(email);
      const browser = new Browser(auth);
      await startPopup(browser);
      expect(browser.cookies.has(POPUP_COOKIE)).toBe(true);
      return { browser, response: await browser.signIn(email) };
    },
    "a magic link": async () => {
      let token = "";
      const sendMagicLink = async (data: { token: string }) => void (token = data.token);
      const { auth } = await createTestAuth({}, { plugins: [magicLink({ sendMagicLink })] });
      const browser = new Browser(auth);
      await browser.post("/sign-in/magic-link", { email: "magic@example.com" });
      const response = await browser.fetch(`/magic-link/verify?token=${token}`);
      return { browser, response };
    },
    "a magic link that redirects": async () => {
      let token = "";
      const sendMagicLink = async (data: { token: string }) => void (token = data.token);
      const { auth } = await createTestAuth({}, { plugins: [magicLink({ sendMagicLink })] });
      const browser = new Browser(auth);
      await browser.post("/sign-in/magic-link", { email: "magic@example.com" });
      const response = await browser.fetch(
        `/magic-link/verify?token=${token}&callbackURL=/dashboard`,
      );
      expect(new URL(response.headers.get("location")!, ORIGIN).pathname).toBe("/dashboard");
      return { browser, response };
    },
    "an email OTP": async () => {
      let otp = "";
      const sendVerificationOTP = async (data: { otp: string }) => void (otp = data.otp);
      const { auth } = await createTestAuth({}, { plugins: [emailOTP({ sendVerificationOTP })] });
      const browser = new Browser(auth);
      const email = "otp@example.com";
      await browser.post("/email-otp/send-verification-otp", { email, type: "sign-in" });
      const response = await browser.post("/sign-in/email-otp", { email, otp });
      return { browser, response };
    },
    "an anonymous sign-in": async () => {
      const { auth } = await createTestAuth({}, { plugins: [anonymous()] });
      const browser = new Browser(auth);
      return { browser, response: await browser.post("/sign-in/anonymous", {}) };
    },
    "a second factor": async () => {
      let otp = "";
      const sendOTP = async (data: { otp: string }) => void (otp = data.otp);
      const { auth } = await createTestAuth(
        {},
        { plugins: [twoFactor({ skipVerificationOnEnable: true, otpOptions: { sendOTP } })] },
      );
      const browser = new Browser(auth);
      const email = "two-factor@example.com";
      await browser.signUp(email);
      await browser.post("/two-factor/enable", { password: "correct-horse-battery" });
      browser.cookies.clear();
      expect((await (await browser.signIn(email)).json()).twoFactorRedirect).toBe(true);
      await browser.post("/two-factor/send-otp", {});
      const response = await browser.post("/two-factor/verify-otp", { code: otp });
      return { browser, response };
    },
  };

  it.each(Object.entries(signIns))("offers DBSC for a session created by %s", async (_, signIn) => {
    const { browser, response } = await signIn();
    expect([200, 302]).toContain(response.status);
    const offered = response.headers.get("secure-session-registration");
    const device = await Device.create();
    const register = await browser.register(await device.registrationProof(challengeFrom(offered)));
    expect(register.status).toBe(200);
    expect(await browser.status()).toBe("bound");
  });

  // `oauthPopup()` posts the session token to the page that opened the popup. An opener in a
  // cross-site iframe sends it as `Authorization: Bearer`, without the popup's cookies, and
  // the server can't tell that opener from a top-level one.
  it.each([false, true])(
    "does not offer DBSC for a session oauthPopup() hands to the page that opened the popup, dbscLast: %s",
    async (dbscLast) => {
      const { auth } = await createTestAuth({}, withOAuthPopup(), { dbscLast });
      const popup = new Browser(auth);
      const state = await startPopup(popup);
      const completion = await popup.fetch(`/callback/idp?code=idp-code&state=${state}`);
      expect(completion.status).toBe(200);
      const data = new RegExp(`id="${OAUTH_POPUP_DATA_ELEMENT_ID}">(.*?)</script>`).exec(
        await completion.text(),
      )![1]!;
      const { token } = JSON.parse(data) as { token: string };
      // Chrome registers any session it's offered.
      if (completion.headers.has("secure-session-registration")) await bindFrom(popup, completion);

      const opener = await new Browser(auth).fetch("/get-session", {
        headers: { authorization: `Bearer ${decodeURIComponent(token)}` },
      });
      expect(opener.status).toBe(200);
      expect((await opener.json()).user.email).toBe("oauth@example.com");
      expect(completion.headers.get("secure-session-registration")).toBeNull();
      expect(completion.headers.get("sec-session-registration")).toBeNull();
      expect(await popup.status()).toBe("unbound");
    },
  );

  it("offers DBSC for an OAuth callback that carries oauthPopup()'s marker once oauthPopup() is removed", async () => {
    const before = await createTestAuth({}, withOAuthPopup());
    const opened = new Browser(before.auth);
    await startPopup(opened);
    // The same secret, so the marker still verifies, but nothing completes a popup now.
    const { auth } = await createTestAuth({}, { plugins: [idp()] });
    const browser = new Browser(auth);
    browser.cookies.set(POPUP_COOKIE, opened.cookies.get(POPUP_COOKIE)!);

    const response = await oauthCallback(browser);
    await bindFrom(browser, response);
    expect(await browser.status()).toBe("bound");
  });

  // `oauthPopup()` turns any OAuth callback that carries its signed marker into its popup page,
  // and only a completed callback clears the marker. `/oauth-popup/start` mints one for anyone.
  it("offers DBSC for a redirect sign-in after an unfinished popup only once its marker expires", async () => {
    const { auth } = await createTestAuth({}, withOAuthPopup());
    /** Signs `browser` in through `idp()` by redirect, wherever the callback leads. */
    const signInByRedirect = async (browser: Browser) => {
      const started = await browser.post("/sign-in/social", {
        provider: "idp",
        callbackURL: "/dashboard",
      });
      const state = new URL((await started.json()).url).searchParams.get("state");
      return browser.fetch(`/callback/idp?code=idp-code&state=${state}`);
    };
    const expectPopupPage = async (browser: Browser, page: Response) => {
      expect(page.status).toBe(200);
      expect(page.headers.get("content-type")).toBe("text/html; charset=utf-8");
      expect(page.headers.get("secure-session-registration")).toBeNull();
      expect(page.headers.get("sec-session-registration")).toBeNull();
      expect(await browser.status()).toBe("unbound");
    };

    // The user closes the popup at the IdP, and the browser keeps its marker for 10 minutes.
    const closed = new Browser(auth);
    const opened = await closed.fetch(
      `/oauth-popup/start?provider=idp&popupOrigin=${encodeURIComponent(ORIGIN)}`,
    );
    const marker = opened.headers
      .getSetCookie()
      .find((line) => line.startsWith(`${POPUP_COOKIE}=`));
    expect(parseSetCookieHeader(marker!).get(POPUP_COOKIE)?.["max-age"]).toBe(600);
    await expectPopupPage(closed, await signInByRedirect(closed));

    // A marker minted in another browser and planted in this one does the same.
    const minted = new Browser(auth);
    await startPopup(minted);
    const planted = new Browser(auth);
    planted.cookies.set(POPUP_COOKIE, minted.cookies.get(POPUP_COOKIE)!);
    await expectPopupPage(planted, await signInByRedirect(planted));

    // Once the browser drops the marker at its `Max-Age`, a redirect sign-in is offered.
    const later = new Browser(auth);
    await startPopup(later);
    later.cookies.delete(POPUP_COOKIE);
    const response = await oauthCallback(later);
    await bindFrom(later, response);
    expect(await later.status()).toBe("bound");
  });

  // `multiSession()` deletes the browser's older session of the same user in its after hook,
  // which runs before dbsc()'s when dbsc() comes last. A `hooks.before` that reads the session
  // makes that older session the one the request acts as.
  it.each([
    ["", () => ({}), false],
    [" with multiSession(), dbsc() first", () => ({ plugins: [multiSession()] }), false],
    [" with multiSession(), dbsc() last", () => ({ plugins: [multiSession()] }), true],
    [
      " with multiSession(), dbsc() first, after hooks.before read the session",
      () => ({ plugins: [multiSession()], hooks: { before: readsSession } }),
      false,
    ],
    [
      " with multiSession(), dbsc() last, after hooks.before read the session",
      () => ({ plugins: [multiSession()], hooks: { before: readsSession } }),
      true,
    ],
  ] as const)(
    "offers DBSC when a browser that still has a plain session signs in again%s",
    async (_, extra, dbscLast) => {
      const { auth } = await createTestAuth({}, extra(), { dbscLast });
      const browser = new Browser(auth);
      const email = `user-${crypto.randomUUID()}@example.com`;
      await browser.signUp(email); // offered, but not registered, so the session stays plain
      const plain = browser.cookies.get(SESSION_COOKIE);

      const signIn = await browser.signIn(email);
      expect(signIn.status).toBe(200);
      expect(browser.cookies.get(SESSION_COOKIE)).not.toBe(plain);
      await bindFrom(browser, signIn);
      expect(await browser.status()).toBe("bound");
    },
  );

  // `anonymous()` deletes the anonymous user and its session in its after hook. Listed
  // before dbsc(), it refuses to start: see the next test.
  it("offers DBSC when an anonymous user signs up", async () => {
    const { auth } = await createTestAuth({}, { plugins: [anonymous()] });
    const browser = new Browser(auth);
    await browser.post("/sign-in/anonymous", {}); // offered, but not registered

    const signUp = await browser.signUp();
    expect(signUp.status).toBe(200);
    await bindFrom(browser, signUp);
    expect(await browser.status()).toBe("bound");
    expect((await browser.getSession())?.user.isAnonymous).toBe(false);
  });

  // `anonymous()`'s before hook keeps the session it read for a later request, so it has to
  // run after the check.
  it("refuses to start when anonymous() is listed before dbsc()", async () => {
    const first = await createTestAuth({}, { plugins: [anonymous()] }, { dbscLast: true });
    await expect(first.auth.$context).rejects.toThrowErrorMatchingInlineSnapshot(
      `[BetterAuthError: List dbsc() before anonymous() in \`plugins\`: anonymous()'s hook reads the session before dbsc() checks the bound cookie and keeps what it read for a later request, so a copied session cookie could get past the check.]`,
    );
    const between = await createTestAuth(
      {},
      { plugins: [anonymous(), multiSession()] },
      { dbscLast: true },
    );
    await expect(between.auth.$context).rejects.toThrow(/List dbsc\(\) before anonymous\(\)/);
  });

  it("starts with dbsc() listed before anonymous()", async () => {
    const { auth } = await createTestAuth({}, { plugins: [anonymous()] });
    await expect(auth.$context).resolves.toBeDefined();
    // Other plugins can still come before dbsc().
    const withOthers = betterAuth({
      baseURL: ORIGIN,
      secret: "test-secret-that-is-long-enough-for-better-auth-0123456789",
      database: new DatabaseSync(":memory:"),
      logger: { disabled: true },
      plugins: [multiSession(), dbsc(), anonymous()],
    });
    await expect(withOthers.$context).resolves.toBeDefined();
  });

  // `username()`'s before hook on `/update-user` reads the session and acts on what it read,
  // so it has to run after the check too.
  it("refuses to start when username() is listed before dbsc()", async () => {
    const first = await createTestAuth({}, { plugins: [username()] }, { dbscLast: true });
    await expect(first.auth.$context).rejects.toThrowErrorMatchingInlineSnapshot(
      `[BetterAuthError: List dbsc() before username() in \`plugins\`: username()'s hook on \`/update-user\` reads the session before dbsc() checks the bound cookie and acts on what it read, so a copied session cookie could get past the check.]`,
    );
    const between = await createTestAuth(
      {},
      { plugins: [username(), multiSession()] },
      { dbscLast: true },
    );
    await expect(between.auth.$context).rejects.toThrow(/List dbsc\(\) before username\(\)/);
  });

  it("starts with dbsc() listed before username()", async () => {
    const { auth } = await createTestAuth({}, { plugins: [username()] });
    await expect(auth.$context).resolves.toBeDefined();
  });

  /** Starts Better Auth with exactly these `plugins`. */
  const startWith = (plugins: BetterAuthPlugin[]) =>
    betterAuth({
      baseURL: ORIGIN,
      secret: "test-secret-that-is-long-enough-for-better-auth-0123456789",
      database: new DatabaseSync(":memory:"),
      logger: { disabled: true },
      plugins,
    }).$context;

  // Each dbsc() runs its check in its own hook, so each looks at the plugins listed before it.
  it("refuses to start when anonymous() is listed before the dbsc() that checks", async () => {
    await expect(startWith([dbsc({ enabled: false }), anonymous(), dbsc()])).rejects.toThrow(
      /List dbsc\(\) before anonymous\(\)/,
    );
  });

  it("starts with a plugin of the same id that has no before hooks listed first", async () => {
    await expect(
      startWith([{ id: "anonymous" }, { id: "username" }, dbsc()]),
    ).resolves.toBeDefined();
  });

  // `twoFactor()` deletes the session of a sign-in that still needs a second factor, in its
  // after hook, which runs after dbsc()'s when dbsc() comes first.
  it.each([false, true])(
    "offers DBSC for a sign-in that needs a second factor only once it is given, dbscLast: %s",
    async (dbscLast) => {
      let otp = "";
      const sendOTP = async (data: { otp: string }) => void (otp = data.otp);
      const { auth } = await createTestAuth(
        {},
        { plugins: [twoFactor({ otpOptions: { sendOTP } })] },
        { dbscLast },
      );
      const email = `user-${crypto.randomUUID()}@example.com`;
      const browser = new Browser(auth);
      await browser.signUp(email);
      browser.cookies.clear();
      const withoutTwoFactor = await browser.signIn(email);
      expect(withoutTwoFactor.status).toBe(200);
      await bindFrom(browser, withoutTwoFactor);
      expect(await browser.status()).toBe("bound");
      await browser.post("/two-factor/enable", {
        password: "correct-horse-battery",
        method: "otp",
      });
      expect((await browser.post("/sign-out", {})).status).toBe(200);

      const pending = await browser.signIn(email);
      expect((await pending.json()).twoFactorRedirect).toBe(true);
      expect(pending.headers.get("secure-session-registration")).toBeNull();
      expect(pending.headers.get("sec-session-registration")).toBeNull();

      await browser.post("/two-factor/send-otp", {});
      const verified = await browser.post("/two-factor/verify-otp", {
        code: otp,
        trustDevice: true,
      });
      expect(verified.status).toBe(200);
      await bindFrom(browser, verified);
      expect(await browser.status()).toBe("bound");

      // A trusted device skips the second factor, so its sign-in keeps its session.
      expect((await browser.post("/sign-out", {})).status).toBe(200);
      const trusted = await browser.signIn(email);
      expect((await trusted.json()).twoFactorRedirect).toBeUndefined();
      await bindFrom(browser, trusted);
      expect(await browser.status()).toBe("bound");
    },
  );

  /**
   * A user who signs in by magic link has no password, so with `allowPasswordless` whoever
   * holds their session cookie can enable or disable two-factor. Better Auth then replaces
   * the session the request carried with a new one.
   */
  async function passwordlessTwoFactor(
    twoFactorOptions: Parameters<typeof twoFactor>[0],
    dbscOptions: DbscOptions,
    /** Adds `multiSession()` with dbsc() last, and a `hooks.before` that reads the session. */
    withMultiSession = false,
  ) {
    let token = "";
    const sendMagicLink = async (data: { token: string }) => void (token = data.token);
    const { auth } = await createTestAuth(
      dbscOptions,
      {
        plugins: [
          magicLink({ sendMagicLink }),
          twoFactor({
            allowPasswordless: true,
            otpOptions: { sendOTP: async () => {} },
            ...twoFactorOptions,
          }),
          ...(withMultiSession ? [multiSession()] : []),
        ],
        ...(withMultiSession && { hooks: { before: readsSession } }),
      },
      { dbscLast: withMultiSession },
    );
    const owner = new Browser(auth);
    await owner.post("/sign-in/magic-link", { email: "owner@example.com" });
    const signedIn = await owner.fetch(`/magic-link/verify?token=${token}`);
    return { auth, owner, signedIn };
  }

  /** Each makes a request that replaces the session `browser` carries with a new one. */
  const replacements: Record<
    string,
    {
      options: Parameters<typeof twoFactor>[0];
      /** Run by the owner first. */
      prepare?: (owner: Browser) => Promise<Response>;
      replace: (browser: Browser) => Promise<Response>;
    }
  > = {
    "/two-factor/enable with OTP": {
      options: {},
      replace: (browser) => browser.post("/two-factor/enable", { method: "otp" }),
    },
    "/two-factor/enable with TOTP and skipVerificationOnEnable": {
      options: { skipVerificationOnEnable: true },
      replace: (browser) => browser.post("/two-factor/enable", { method: "totp" }),
    },
    "/two-factor/verify-totp enrolling TOTP": {
      options: {},
      replace: async (browser) => {
        const enabled = await browser.post("/two-factor/enable", { method: "totp" });
        const { totpURI } = await enabled.json();
        return browser.post("/two-factor/verify-totp", { code: totpCode(totpURI) });
      },
    },
    "/two-factor/disable": {
      options: {},
      prepare: (owner) => owner.post("/two-factor/enable", { method: "otp" }),
      replace: (browser) => browser.post("/two-factor/disable", {}),
    },
  };

  it.each(
    Object.entries(replacements).flatMap(([name, replacement]) => [
      [name, replacement, false] as const,
      [
        `${name}, with multiSession(), dbsc() last, after hooks.before read the session`,
        replacement,
        true,
      ] as const,
    ]),
  )(
    "keeps unbound a session that replaces a copied plain one: %s",
    async (_, { options, prepare, replace }, withMultiSession) => {
      const { auth, owner } = await passwordlessTwoFactor(options, denyUnbound, withMultiSession);
      if (prepare) expect((await prepare(owner)).status).toBe(200);
      const thief = new Browser(auth);
      thief.cookies.set(SESSION_COOKIE, owner.cookies.get(SESSION_COOKIE)!);

      const replaced = await replace(thief);
      expect(replaced.status).toBe(200);
      expect(thief.cookies.get(SESSION_COOKIE)).not.toBe(owner.cookies.get(SESSION_COOKIE));
      expect(replaced.headers.get("secure-session-registration")).toBeNull();
      expect(replaced.headers.get("sec-session-registration")).toBeNull();
      const denied = await thief.post("/update-user", { name: "thief was here" });
      expect(denied.status).toBe(403);
      expect((await denied.json()).code).toBe("DBSC_BINDING_REQUIRED");
      expect(await thief.status()).toBe("unbound");
    },
  );

  // `/change-password` deletes the request's session inside a transaction. With `onEvent`,
  // the delete hook also reads the binding there.
  it.each<[string, DbscOptions]>([
    ["", {}],
    [", with onEvent", { onEvent: () => {} }],
  ])(
    "offers DBSC for the session /change-password replaces only when it was bound%s",
    async (_, pluginOptions) => {
      const { auth } = await createTestAuth(pluginOptions, cheapPasswords);
      const body = {
        currentPassword: "correct-horse-battery",
        newPassword: "another-horse-battery",
        revokeOtherSessions: true,
      };
      const plain = new Browser(auth);
      await plain.signUp();
      const fromPlain = await settled(plain.post("/change-password", body));
      expect(fromPlain.status).toBe(200);
      expect(fromPlain.headers.get("secure-session-registration")).toBeNull();

      const { browser } = await signUpAndBind(auth);
      const fromBound = await settled(browser.post("/change-password", body));
      expect(fromBound.status).toBe(200);
      await bindFrom(browser, fromBound);
      expect(await browser.status()).toBe("bound");
    },
  );

  it.each(Object.entries(replacements))(
    "offers DBSC for a session that replaces a bound one: %s",
    async (_, { options, prepare, replace }) => {
      const { owner, signedIn } = await passwordlessTwoFactor(options, {});
      await bindFrom(owner, signedIn);
      if (prepare) await bindFrom(owner, await prepare(owner));

      const replaced = await replace(owner);
      expect(replaced.status).toBe(200);
      await bindFrom(owner, replaced);
      expect(await owner.status()).toBe("bound");
    },
  );

  it.each<[string, Partial<BetterAuthOptions>]>([
    ["a cookie prefix", { advanced: { disableOriginCheck: false, cookiePrefix: "my-app" } }],
    ["the __Secure- prefix", { advanced: { disableOriginCheck: false, useSecureCookies: true } }],
    ["the session cookie cache", { session: { cookieCache: { enabled: true } } }],
  ])("offers DBSC on sign-up with %s", async (_, options) => {
    const { auth } = await createTestAuth({}, options);
    const { browser, register } = await signUpAndBind(auth);
    expect(register.status).toBe(200);
    expect(await browser.status()).toBe("bound");
  });
});

/**
 * `promise`, or a failure once it has been pending for `ms`. A request stuck on a database
 * lock never settles, and this fails the test instead of leaving it waiting.
 */
async function settled<T>(promise: Promise<T>, ms = 3000): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const stuck = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(`Still pending after ${ms} ms.`)), ms);
  });
  try {
    return await Promise.race([promise, stuck]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Better Auth with passwords stored as they are, for tests that bound how long a request may
 * take: on a loaded machine, scrypt alone can take seconds.
 */
const cheapPasswords = {
  emailAndPassword: {
    enabled: true,
    password: {
      hash: async (password: string) => password,
      verify: async ({ hash, password }: { hash: string; password: string }) => hash === password,
    },
  },
} satisfies Partial<BetterAuthOptions>;

/** Registers a new device key from the offer in `response`, as Chrome would. */
async function bindFrom(browser: Browser, response: Response) {
  const offered = challengeFrom(response.headers.get("secure-session-registration"));
  const device = await Device.create();
  const register = await browser.register(await device.registrationProof(offered));
  expect(register.status).toBe(200);
}

/** The current code for a `totpURI`, as an authenticator app computes it (RFC 6238). */
function totpCode(totpURI: string): string {
  const secret = new URL(totpURI).searchParams.get("secret")!;
  const bits = [...secret.toUpperCase()]
    .map((char) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(char).toString(2).padStart(5, "0"))
    .join("");
  const key = Buffer.from(bits.match(/.{8}/g)!.map((byte) => parseInt(byte, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000)));
  const mac = createHmac("sha1", key).update(counter).digest();
  const code = (mac.readUInt32BE(mac[mac.length - 1]! & 0xf) & 0x7fffffff) % 1_000_000;
  return String(code).padStart(6, "0");
}

describe("DBSC helper authentication", () => {
  it.each([
    ["disabled", [], false],
    ["signature required", [bearer({ requireSignature: true })], false],
    ["enabled before DBSC", [bearer()], true],
    ["enabled after DBSC", [bearer()], false],
  ] as const)(
    "follows Better Auth bearer authentication when %s",
    async (_name, plugins, dbscLast) => {
      const { auth } = await createTestAuth({}, { plugins: [...plugins] }, { dbscLast });
      const plain = new Browser(auth);
      await plain.signUp();
      const signed = tokenOf(plain);
      for (const token of [signed, signed.split(".")[0]!]) {
        const headers = new Headers({ authorization: `Bearer ${token}` });
        const session = await auth.api.getSession({ headers });
        const expected = session ? "unbound" : "no-session";
        expect((await auth.api.getDbscStatus({ headers })).state).toBe(expected);
        expect(
          (await auth.api.requireFreshProof({ headers, body: { action: "export" } })).state,
        ).toBe(expected);
      }
    },
  );
});

// Better Auth merges before hooks in order and the last `cookie` written wins, so every
// carrier is tested with dbsc() both before and after the plugin that reads it.
for (const dbscLast of [false, true]) {
  describe(`other session carriers, dbsc() ${dbscLast ? "after" : "before"} the others`, () => {
    const withBearer = () => createTestAuth({}, { plugins: [bearer()] }, { dbscLast });
    const withMultiSession = (plugins: BetterAuthPlugin[] = []) =>
      createTestAuth({}, { plugins: [multiSession(), ...plugins] }, { dbscLast });

    it("refuses a stolen cookie sent again as a bearer token", async () => {
      const { auth } = await withBearer();
      const { browser: owner } = await signUpAndBind(auth);
      const thief = new Browser(auth);
      thief.cookies.set(SESSION_COOKIE, owner.cookies.get(SESSION_COOKIE)!);
      const headers = { authorization: `Bearer ${tokenOf(owner)}` };
      expect((await thief.fetch("/get-session", { headers })).status).toBe(401);
      expect((await thief.fetch("/list-sessions", { headers })).status).toBe(401);
      expect(await owner.getSession()).not.toBeNull();
    });

    it("refuses a stolen bearer token next to the thief's own session cookie", async () => {
      const { auth } = await withBearer();
      const { browser: owner } = await signUpAndBind(auth);
      const thief = new Browser(auth);
      await thief.signUp();
      for (const token of [tokenOf(owner), tokenOf(owner).split(".")[0]!]) {
        const headers = { authorization: `Bearer ${token}` };
        expect((await thief.fetch("/get-session", { headers })).status).toBe(401);
        expect((await thief.fetch("/list-sessions", { headers })).status).toBe(401);
      }
    });

    it("refuses a stolen bearer token alone", async () => {
      const { auth } = await withBearer();
      const { browser: owner } = await signUpAndBind(auth);
      const headers = { authorization: `Bearer ${tokenOf(owner)}` };
      expect((await new Browser(auth).fetch("/get-session", { headers })).status).toBe(401);
    });

    it("lets the bound browser send its own session as a bearer token", async () => {
      const { auth } = await withBearer();
      const { browser } = await signUpAndBind(auth);
      const headers = { authorization: `Bearer ${tokenOf(browser)}` };
      const response = await browser.fetch("/get-session", { headers });
      expect(response.status).toBe(200);
      expect((await response.json()).session.token).toBe(tokenOf(browser).split(".")[0]);
    });

    it("refuses a bound browser that sends another session as a bearer token", async () => {
      const { auth } = await withBearer();
      const { browser } = await signUpAndBind(auth);
      const other = new Browser(auth);
      await other.signUp();
      const headers = { authorization: `Bearer ${tokenOf(other)}` };
      expect((await browser.fetch("/get-session", { headers })).status).toBe(401);
    });

    it("ignores a bearer token that names no session, such as an OAuth access token", async () => {
      // Without bearer(): with it, the endpoint itself reads such a token as signed out.
      const { auth } = await createTestAuth({}, {}, { dbscLast });
      const { browser } = await signUpAndBind(auth);
      const headers = { authorization: "Bearer an-oauth-access-token" };
      expect((await browser.fetch("/list-sessions", { headers })).status).toBe(200);
    });

    it("leaves unbound sessions alone over bearer", async () => {
      const { auth } = await withBearer();
      const plain = new Browser(auth);
      await plain.signUp();
      const headers = { authorization: `Bearer ${tokenOf(plain)}` };
      const response = await new Browser(auth).fetch("/get-session", { headers });
      expect(response.status).toBe(200);
      expect(await response.json()).not.toBeNull();
    });

    it("does not leak a bound session through a copied multiSession() cookie", async () => {
      const events: Record<string, unknown>[] = [];
      const { auth } = await createTestAuth(
        { onEvent: (event) => void events.push(event) },
        { plugins: [multiSession()] },
        { dbscLast },
      );
      const { browser: owner } = await signUpAndBind(auth);
      const [name, value] = multiCookieOf(owner);
      const ownerSession = await owner.getSession();
      const thief = new Browser(auth);
      await thief.signUp();
      thief.cookies.set(name, value);

      const list = await thief.fetch("/multi-session/list-device-sessions");
      expect(list.status).toBe(200);
      const listed = (await list.json()) as { session: { id: string } }[];
      expect(listed.map(({ session }) => session.id)).not.toContain(ownerSession!.session.id);
      const sessionToken = tokenOf(owner).split(".")[0]!;
      expect((await thief.post("/multi-session/set-active", { sessionToken })).status).toBe(401);
      expect((await thief.post("/multi-session/revoke", { sessionToken })).status).toBe(401);
      expect((await thief.getSession())?.user.id).not.toBe(ownerSession!.user.id);
      expect(await owner.getSession()).not.toBeNull();
      expect(events).toContainEqual({
        type: "credential_missing",
        sessionId: ownerSession!.session.id,
        userId: ownerSession!.user.id,
        via: "multi-session",
      });
    });

    it("refuses a copied multiSession() cookie sent with a bearer token", async () => {
      const { auth } = await withMultiSession([bearer()]);
      const { browser: owner } = await signUpAndBind(auth);
      const thief = new Browser(auth);
      await thief.signUp();
      thief.cookies.set(...multiCookieOf(owner));
      const headers = { authorization: `Bearer ${tokenOf(thief)}` };
      const list = await thief.fetch("/multi-session/list-device-sessions", { headers });
      expect(list.status).toBe(401);
    });

    it("keeps multiSession() working for the bound browser", async () => {
      const { auth } = await withMultiSession();
      const { browser } = await signUpAndBind(auth);
      const list = await browser.fetch("/multi-session/list-device-sessions");
      expect(((await list.json()) as unknown[]).length).toBe(1);
      const sessionToken = tokenOf(browser).split(".")[0]!;
      expect((await browser.post("/multi-session/set-active", { sessionToken })).status).toBe(200);
    });

    /**
     * A bound admin impersonating a plain user: the jar holds both sessions. Like Chrome,
     * the browser answers any registration the response offers. It does that with a new
     * key under the same session identifier, so the new DBSC session replaces the admin's.
     */
    const impersonating = async (pluginOptions: DbscOptions = {}) => {
      const { auth, database, clock } = await createTestAuth(
        pluginOptions,
        { plugins: [admin()] },
        { dbscLast },
      );
      const { browser: adminBrowser, device } = await signUpAndBind(auth);
      const adminSession = await adminBrowser.getSession();
      database
        .prepare('update "user" set "role" = ? where "id" = ?')
        .run("admin", adminSession!.user.id as string);
      const target = new Browser(auth);
      await target.signUp();
      const userId = (await target.getSession())!.user.id;
      const response = await adminBrowser.post("/admin/impersonate-user", { userId });
      expect(response.status).toBe(200);
      const offered = response.headers.get("secure-session-registration");
      if (offered) {
        const key = await Device.create();
        await adminBrowser.register(await key.registrationProof(challengeFrom(offered)));
      }
      return { auth, clock, adminBrowser, device, response, adminSession: adminSession! };
    };

    it("does not offer DBSC for an impersonation session", async () => {
      const { response } = await impersonating();
      expect(response.headers.get("secure-session-registration")).toBeNull();
      expect(response.headers.get("sec-session-registration")).toBeNull();
    });

    it("reports nothing while a bound admin impersonates", async () => {
      const events: DbscEvent[] = [];
      const { adminBrowser, adminSession } = await impersonating({
        onEvent: (event) => void events.push(event),
      });
      for (let i = 0; i < 3; i++) {
        const session = await adminBrowser.getSession();
        expect(session?.session.impersonatedBy).toBe(adminSession.user.id);
      }
      expect(events.filter(({ type }) => type === "credential_missing")).toEqual([]);
      // The impersonation session stays plain, and the admin's own stays bound.
      expect(await adminBrowser.status()).toBe("unbound");
    });

    it("keeps refreshing the bound admin's session while they impersonate", async () => {
      const events: DbscEvent[] = [];
      const { clock, adminBrowser, device, adminSession } = await impersonating({
        onEvent: (event) => void events.push(event),
      });
      // The bound cookie lapses mid-impersonation, and Chrome refreshes with the admin's key.
      clock.advance(301);
      const challenged = await adminBrowser.refresh();
      expect(challenged.status).toBe(403);
      const challenge = challengeFrom(challenged.headers.get("secure-session-challenge"));
      expect((await adminBrowser.refresh(await device.refreshProof(challenge))).status).toBe(200);
      expect(events).toContainEqual({
        type: "refreshed",
        sessionId: adminSession.session.id,
        userId: adminSession.user.id,
      });

      expect((await adminBrowser.getSession())?.session.impersonatedBy).toBe(adminSession.user.id);
      expect(events.filter(({ type }) => type === "credential_missing")).toEqual([]);
      const stop = await adminBrowser.post("/admin/stop-impersonating", {});
      expect(stop.status).toBe(200);
      expect(await adminBrowser.status()).toBe("bound");
    });

    it("reports nothing and keeps refreshing while a bound admin impersonates, with enforcement off", async () => {
      const events: DbscEvent[] = [];
      const { clock, adminBrowser, device, adminSession } = await impersonating({
        enforcement: { enabled: false },
        onEvent: (event) => void events.push(event),
      });
      for (let i = 0; i < 3; i++) {
        const session = await adminBrowser.getSession();
        expect(session?.session.impersonatedBy).toBe(adminSession.user.id);
      }
      expect(events.filter(({ type }) => type === "credential_missing")).toEqual([]);
      clock.advance(301);
      const challenged = await adminBrowser.refresh();
      expect(challenged.status).toBe(403);
      const challenge = challengeFrom(challenged.headers.get("secure-session-challenge"));
      expect((await adminBrowser.refresh(await device.refreshProof(challenge))).status).toBe(200);
      expect(events).toContainEqual({
        type: "refreshed",
        sessionId: adminSession.session.id,
        userId: adminSession.user.id,
      });

      expect((await adminBrowser.getSession())?.session.impersonatedBy).toBe(adminSession.user.id);
      expect(events.filter(({ type }) => type === "credential_missing")).toEqual([]);
      const stop = await adminBrowser.post("/admin/stop-impersonating", {});
      expect(stop.status).toBe(200);
      expect(await adminBrowser.status()).toBe("bound");
    });

    it("does not refresh a bound admin's session for a copied admin_session cookie", async () => {
      const events: DbscEvent[] = [];
      const { auth, adminSession, adminBrowser } = await impersonating({
        onEvent: (event) => void events.push(event),
      });
      const thief = new Browser(auth);
      for (const [name, value] of adminBrowser.cookies) {
        if (name === SESSION_COOKIE || name.endsWith("admin_session"))
          thief.cookies.set(name, value);
      }
      const challenged = await thief.refresh();
      const challenge = challengeFrom(challenged.headers.get("secure-session-challenge"));
      const thiefKey = await Device.create();
      expect((await thief.refresh(await thiefKey.refreshProof(challenge))).status).toBe(403);
      expect(thief.cookies.has(BOUND_COOKIE)).toBe(false);
      expect(events).toContainEqual(
        expect.objectContaining({ type: "proof_rejected", sessionId: adminSession.session.id }),
      );
      expect((await thief.post("/admin/stop-impersonating", {})).status).not.toBe(200);
    });

    it("does not leak a bound admin session through a copied admin_session cookie", async () => {
      const events: Record<string, unknown>[] = [];
      const { auth, adminBrowser, adminSession } = await impersonating({
        onEvent: (event) => void events.push(event),
      });
      const thief = new Browser(auth);
      for (const [name, value] of adminBrowser.cookies) {
        if (name === SESSION_COOKIE || name.endsWith("admin_session"))
          thief.cookies.set(name, value);
      }

      const stop = await thief.post("/admin/stop-impersonating", {});
      expect(stop.status).not.toBe(200);
      expect(await stop.text()).not.toContain(adminSession.user.email);
      // The copied impersonation session is plain: the thief is the target user, not the admin.
      expect((await thief.getSession())?.user.id).not.toBe(adminSession.user.id);
      expect(events).toContainEqual({
        type: "credential_missing",
        sessionId: adminSession.session.id,
        userId: adminSession.user.id,
        via: "admin-session",
      });
    });

    it("lets the bound admin stop impersonating", async () => {
      const { adminBrowser, adminSession } = await impersonating();
      const stop = await adminBrowser.post("/admin/stop-impersonating", {});
      expect(stop.status).toBe(200);
      expect((await stop.json()).user.id).toBe(adminSession.user.id);
      expect((await adminBrowser.getSession())?.session.id).toBe(adminSession.session.id);
      expect(await adminBrowser.status()).toBe("bound");
    });

    it("does not mint a jwt() token from a copied cookie", async () => {
      const { auth } = await createTestAuth({}, { plugins: [jwt()] }, { dbscLast });
      const { browser: owner } = await signUpAndBind(auth);
      expect((await owner.fetch("/token")).status).toBe(200);
      const thief = new Browser(auth);
      thief.cookies.set(SESSION_COOKIE, owner.cookies.get(SESSION_COOKIE)!);
      expect((await thief.fetch("/token")).status).toBe(401);
      const session = await thief.fetch("/get-session");
      expect(session.headers.get("set-auth-jwt")).toBeNull();
      expect(await session.json()).toBeNull();
    });

    // better-call's getters read the first copy of a repeated cookie name, and `bearer()`
    // rebuilds the header with Better Auth's `parseCookies`, which keeps the last.
    describe("a cookie name sent twice", () => {
      /** A fresh client whose `Cookie` header is exactly `cookie`, so a name can repeat. */
      const send = (
        auth: Awaited<ReturnType<typeof createTestAuth>>["auth"],
        path: string,
        cookie: string,
        { token, body }: { token?: string; body?: unknown } = {},
      ) => {
        const headers: Record<string, string> = { origin: ORIGIN, cookie };
        if (token) headers.authorization = `Bearer ${token}`;
        if (body === undefined) return new Browser(auth).fetch(path, { headers });
        headers["content-type"] = "application/json";
        return new Browser(auth).fetch(path, {
          method: "POST",
          headers,
          body: JSON.stringify(body),
        });
      };
      /** A bound owner, and the `_multi-` cookie name its session cookie works under. */
      const ownerWithMulti = async () => {
        const { auth } = await withMultiSession([bearer()]);
        const { browser: owner } = await signUpAndBind(auth);
        const ownerToken = tokenOf(owner).split(".")[0]!;
        const multi = `${SESSION_COOKIE}_multi-${ownerToken.toLowerCase()}`;
        return { auth, owner, ownerToken, multi };
      };

      it("does not let a copied bound session through as the last of two _multi- cookies", async () => {
        const { auth, owner, ownerToken, multi } = await ownerWithMulti();
        const thief = new Browser(auth);
        await thief.signUp();
        const token = tokenOf(thief);
        const copied = owner.cookies.get(SESSION_COOKIE)!;
        const list = (cookie: string) =>
          send(auth, "/multi-session/list-device-sessions", cookie, { token });
        expect((await list(`${multi}=${copied}`)).status).toBe(401);

        const smuggled = `${multi}=garbage; ${multi}=${copied}`;
        const listed = await list(smuggled);
        const revoke = await send(auth, "/multi-session/revoke", smuggled, {
          token,
          body: { sessionToken: ownerToken },
        });
        expect({
          listStatus: listed.status,
          listsOwnerSession: (await listed.text()).includes(ownerToken),
          revokeStatus: revoke.status,
          ownerSignedIn: (await owner.getSession()) !== null,
        }).toEqual({
          listStatus: 401,
          listsOwnerSession: false,
          revokeStatus: 401,
          ownerSignedIn: true,
        });
      });

      it("refuses a copied bound session sent last next to a bearer token that names no session", async () => {
        const { auth, owner, multi } = await ownerWithMulti();
        const smuggled = `${multi}=garbage; ${multi}=${owner.cookies.get(SESSION_COOKIE)!}`;
        // `bearer()` signs an unsigned token itself, so any value makes it rebuild the header.
        const token = "not-a-session-token";
        const list = await send(auth, "/multi-session/list-device-sessions", smuggled, { token });
        expect(list.status).toBe(401);
      });

      it("verifies each copy the way better-call does, whatever the signature's spelling", async () => {
        const { auth, owner, multi } = await ownerWithMulti();
        const thief = new Browser(auth);
        await thief.signUp();
        // `atob` ignores the unused low bits of the last base64 character, so better-call
        // takes this spelling of the owner's signature as the same signature.
        const signed = tokenOf(owner);
        const last = signed.length - 2;
        const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        const respelled = `${signed.slice(0, last)}${alphabet[alphabet.indexOf(signed[last]!) ^ 1]}=`;
        expect(respelled).not.toBe(signed);
        const copied = encodeURIComponent(respelled);
        const list = (cookie: string) =>
          send(auth, "/multi-session/list-device-sessions", cookie, { token: tokenOf(thief) });
        expect((await list(`${multi}=${copied}`)).status).toBe(401);
        expect((await list(`${multi}=garbage; ${multi}=${copied}`)).status).toBe(401);
      });

      it("does not hand a bound admin's session to a copy of the impersonation session", async () => {
        const { auth, database } = await createTestAuth(
          {},
          { plugins: [admin(), bearer()] },
          { dbscLast },
        );
        const { browser: adminBrowser } = await signUpAndBind(auth);
        const adminSession = (await adminBrowser.getSession())!;
        database
          .prepare('update "user" set "role" = ? where "id" = ?')
          .run("admin", adminSession.user.id as string);
        const target = new Browser(auth);
        await target.signUp();
        const userId = (await target.getSession())!.user.id;
        expect((await adminBrowser.post("/admin/impersonate-user", { userId })).status).toBe(200);
        const [name, value] = [...adminBrowser.cookies].find(([n]) => n.endsWith("admin_session"))!;
        // The thief holds a copy of the impersonation session, sent as a bearer token.
        const token = tokenOf(adminBrowser);
        const stop = (cookie: string) =>
          send(auth, "/admin/stop-impersonating", cookie, { token, body: {} });
        expect((await stop(`${name}=${value}`)).status).toBe(401);

        const smuggled = await stop(`${name}=garbage; ${name}=${value}`);
        expect(smuggled.status).toBe(401);
        expect(await smuggled.text()).not.toContain(adminSession.user.email);
      });

      it("checks every copy of the session cookie, with and without a bearer token", async () => {
        const events: DbscEvent[] = [];
        const { auth } = await createTestAuth(
          { onEvent: (event) => void events.push(event) },
          { plugins: [bearer()] },
          { dbscLast },
        );
        const { browser: owner } = await signUpAndBind(auth);
        const ownerSession = (await owner.getSession())!;
        const thief = new Browser(auth);
        await thief.signUp();
        const thiefUserId = (await thief.getSession())!.user.id;
        const token = tokenOf(thief);
        const copied = owner.cookies.get(SESSION_COOKIE)!;
        const own = thief.cookies.get(SESSION_COOKIE)!;

        for (const first of ["garbage", own]) {
          const cookie = `${SESSION_COOKIE}=${first}; ${SESSION_COOKIE}=${copied}`;
          // Without a bearer token the copied copy goes, and the endpoint reads the first one left.
          const session = await send(auth, "/get-session", cookie);
          expect(session.status).toBe(200);
          expect((await session.json())?.user.id ?? null).toBe(first === own ? thiefUserId : null);
          // With one, the request is refused, as it is for a single copy.
          expect((await send(auth, "/get-session", cookie, { token })).status).toBe(401);
        }
        expect(events).toContainEqual({
          type: "credential_missing",
          sessionId: ownerSession.session.id,
          userId: ownerSession.user.id,
          via: "cookie",
        });
        expect(await owner.getSession()).not.toBeNull();
      });

      it("applies freshProof to the copy the endpoint reads once a copied one is dropped", async () => {
        const { auth } = await createTestAuth(
          { freshProof: { paths: { "/update-user": { unbound: "deny" } } } },
          {},
          { dbscLast },
        );
        const { browser: owner } = await signUpAndBind(auth);
        const thief = new Browser(auth);
        await thief.signUp();
        const copies = [owner.cookies.get(SESSION_COOKIE)!, thief.cookies.get(SESSION_COOKIE)!];
        for (const order of [copies, [...copies].reverse()]) {
          const cookie = order.map((value) => `${SESSION_COOKIE}=${value}`).join("; ");
          // The thief's own plain session is what /update-user would act as.
          const update = await send(auth, "/update-user", cookie, { body: { name: "thief" } });
          expect(update.status).toBe(403);
          expect((await update.json()).code).toBe("DBSC_BINDING_REQUIRED");
        }
      });

      it.each([
        ["just signed in", false],
        ["bound in turn", true],
      ])(
        "keeps a fresh session %s working next to a stale copy naming an older bound one",
        async (_, registerFresh) => {
          const { auth } = await createTestAuth({}, { plugins: [bearer()] }, { dbscLast });
          const email = `user-${crypto.randomUUID()}@example.com`;
          // The older bound session, left in a cookie under a Path or Domain the app no longer
          // uses, after its bound cookie lapsed.
          const { browser: before } = await signUpAndBind(auth, { email });
          const stale = before.cookies.get(SESSION_COOKIE)!;
          const fresh = new Browser(auth);
          const signIn = await fresh.signIn(email);
          if (registerFresh) {
            const offered = challengeFrom(signIn.headers.get("secure-session-registration"));
            const device = await Device.create();
            expect((await fresh.register(await device.registrationProof(offered))).status).toBe(
              200,
            );
          }
          const own = (await fresh.getSession())!.session.id;
          const bound = fresh.cookies.get(BOUND_COOKIE);
          const copies = [
            `${SESSION_COOKIE}=${stale}`,
            `${SESSION_COOKIE}=${fresh.cookies.get(SESSION_COOKIE)!}`,
          ];

          for (const order of [copies, [...copies].reverse()]) {
            const cookie = [...order, ...(bound ? [`${BOUND_COOKIE}=${bound}`] : [])].join("; ");
            const session = await send(auth, "/get-session", cookie);
            expect((await session.json())?.session.id).toBe(own);
            // With a bearer token, the stale copy still gets the request refused.
            const token = tokenOf(fresh);
            expect((await send(auth, "/get-session", cookie, { token })).status).toBe(401);
          }
        },
      );

      it("keeps working for copies that differ only by Path or Domain", async () => {
        const { auth } = await withMultiSession([bearer()]);
        const email = `user-${crypto.randomUUID()}@example.com`;
        const { browser } = await signUpAndBind(auth, { email });
        const own = (await browser.getSession())!.session.id;
        // An older plain session of the same user, left in a cookie under another Path.
        const old = new Browser(auth);
        await old.signIn(email);
        const [multi, multiValue] = multiCookieOf(browser);
        const cookie = [
          `${SESSION_COOKIE}=${browser.cookies.get(SESSION_COOKIE)!}`,
          `${SESSION_COOKIE}=${old.cookies.get(SESSION_COOKIE)!}`,
          `${multi}=${multiValue}`,
          `${multi}=${multiValue}`,
          `${BOUND_COOKIE}=${browser.cookies.get(BOUND_COOKIE)!}`,
        ].join("; ");

        const session = await send(auth, "/get-session", cookie);
        expect((await session.json())?.session.id).toBe(own);
        const list = await send(auth, "/multi-session/list-device-sessions", cookie);
        expect(list.status).toBe(200);
        expect(((await list.json()) as { session: { id: string } }[])[0]?.session.id).toBe(own);
        const overBearer = await send(auth, "/get-session", cookie, { token: tokenOf(browser) });
        expect(overBearer.status).toBe(200);
        expect((await overBearer.json())?.session.id).toBe(own);
      });
    });
  });
}

describe("a stale copy of the session cookie sent first", () => {
  type Auth = Awaited<ReturnType<typeof createTestAuth>>["auth"];

  /**
   * A browser that sends `stale` as the first copy of the session cookie, ahead of its jar,
   * as it does for a cookie left under a Path or Domain the app no longer uses.
   */
  class StaleFirstBrowser extends Browser {
    constructor(
      auth: Auth,
      readonly stale: string,
    ) {
      super(auth);
    }

    override send(request: Request, handler?: (request: Request) => Promise<Response>) {
      const headers = new Headers(request.headers);
      const jar = this.cookies.size > 0 ? [this.cookieHeader] : [];
      headers.set("cookie", [`${SESSION_COOKIE}=${this.stale}`, ...jar].join("; "));
      return super.send(new Request(request, { headers }), handler);
    }
  }

  const sessionIdOf = async (browser: Browser) =>
    ((await browser.getSession())?.session.id as string | undefined) ?? null;

  /**
   * The user's older session S0, bound to `oldKey` unless `staleBound` is false, left as a
   * stale copy. Then the same browser signs in again (S1) and holds `device` to register.
   */
  const staleThenFresh = async ({ staleBound = true } = {}) => {
    const events: DbscEvent[] = [];
    const { auth, clock } = await createTestAuth({ onEvent: (event) => void events.push(event) });
    const email = `user-${crypto.randomUUID()}@example.com`;
    const oldKey = await Device.create();
    let old = new Browser(auth);
    if (staleBound) ({ browser: old } = await signUpAndBind(auth, { email, device: oldKey }));
    else await old.signUp(email);
    const stale = (await old.getSession())!.session;
    const browser = new StaleFirstBrowser(auth, old.cookies.get(SESSION_COOKIE)!);
    const signIn = await browser.signIn(email);
    expect(signIn.status).toBe(200);
    const offered = challengeFrom(signIn.headers.get("secure-session-registration"));
    const device = await Device.create();
    /** A jar that holds only S1, and the browser's bound cookie when it has one. */
    const freshAlone = () => {
      const alone = new Browser(auth);
      alone.cookies.set(SESSION_COOKIE, browser.cookies.get(SESSION_COOKIE)!);
      const bound = browser.cookies.get(BOUND_COOKIE);
      if (bound) alone.cookies.set(BOUND_COOKIE, bound);
      return alone;
    };
    const fresh = (await freshAlone().getSession())!.session;
    /** Whether the browser's bound cookie proves S1. */
    const provesFresh = async () => (await freshAlone().status()) === "bound";
    /** Binds S1 from a jar that holds only S1, so refresh is tested apart from registration. */
    const bindFresh = async () => {
      const alone = freshAlone();
      const register = await alone.register(await device.registrationProof(offered));
      expect(register.status).toBe(200);
      browser.cookies.set(BOUND_COOKIE, alone.cookies.get(BOUND_COOKIE)!);
      return register;
    };
    return {
      auth,
      clock,
      events,
      browser,
      device,
      offered,
      oldKey,
      stale,
      fresh,
      provesFresh,
      bindFresh,
    };
  };

  /** Refreshes like Chrome without a cached challenge: signs each challenge a 403 carries. */
  const refreshFollowing = async (browser: Browser, device: Device) => {
    let response = await browser.refresh();
    const statuses = [response.status];
    while (response.status === 403 && statuses.length < 4) {
      const challenge = challengeFrom(response.headers.get("secure-session-challenge"));
      response = await browser.refresh(await device.refreshProof(challenge));
      statuses.push(response.status);
    }
    return statuses;
  };

  it.each([
    ["bound", true],
    ["plain", false],
  ])("registers the new session behind a %s stale copy", async (_, staleBound) => {
    const { browser, device, offered, events, fresh, provesFresh } = await staleThenFresh({
      staleBound,
    });
    const register = await browser.register(await device.registrationProof(offered));
    expect(register.status).toBe(200);
    expect(events).toContainEqual({
      type: "registered",
      sessionId: fresh.id,
      userId: fresh.userId,
    });
    expect(events.filter(({ type }) => type === "registration_refused")).toEqual([]);
    expect(await provesFresh()).toBe(true);
  });

  it.each([
    ["bound", true],
    ["plain", false],
  ])(
    "keeps the new session signed in across refreshes behind a %s stale copy, with no proof_rejected",
    async (_, staleBound) => {
      const { browser, device, events, clock, stale, fresh, provesFresh, bindFresh } =
        await staleThenFresh({ staleBound });
      const register = await bindFresh();
      // A plain stale copy is never dropped, so endpoints still read it first.
      const own = staleBound ? fresh.id : stale.id;
      const start = clock.ms;
      // Chrome signs the challenge the last answer carried when the bound cookie lapses.
      let cached = challengeFrom(register.headers.get("secure-session-challenge"));
      for (const at of [300, 600, 900]) {
        clock.ms = start + at * 1000;
        browser.cookies.delete(BOUND_COOKIE);
        const refresh = await browser.refresh(await device.refreshProof(cached));
        const ended = (await refresh.clone().json()).continue === false;
        expect({ at, status: refresh.status, ended }).toEqual({ at, status: 200, ended: false });
        cached = challengeFrom(refresh.headers.get("secure-session-challenge"));
        expect({ at, proven: await provesFresh() }).toEqual({ at, proven: true });
        expect({ at, session: await sessionIdOf(browser) }).toEqual({ at, session: own });
      }
      // Without a challenge in hand, a bound stale copy gets the first challenge, then the
      // browser's own session gets one, then a cookie.
      clock.ms = start + 1200 * 1000;
      browser.cookies.delete(BOUND_COOKIE);
      const trips = staleBound ? [403, 403, 200] : [403, 200];
      expect(await refreshFollowing(browser, device)).toEqual(trips);
      expect(await provesFresh()).toBe(true);
      expect(await sessionIdOf(browser)).toBe(own);
      expect(events.filter(({ type }) => type === "proof_rejected")).toEqual([]);
    },
  );

  it("refuses a challenge issued for another copy, and challenges the copy the key proves", async () => {
    const { browser, device, events, stale, fresh, bindFresh } = await staleThenFresh();
    await bindFresh();
    browser.cookies.delete(BOUND_COOKIE);
    // A proof-less refresh is challenged for the first copy, the stale one.
    const challenged = await browser.refresh();
    const forStale = challengeFrom(challenged.headers.get("secure-session-challenge"));
    expect(events.at(-1)).toEqual({
      type: "refresh_challenged",
      sessionId: stale.id,
      userId: stale.userId,
      reason: "missing_proof",
    });

    const refused = await browser.refresh(await device.refreshProof(forStale));
    expect(refused.status).toBe(403);
    expect(browser.cookies.has(BOUND_COOKIE)).toBe(false);
    expect(events.at(-1)).toEqual({
      type: "refresh_challenged",
      sessionId: fresh.id,
      userId: fresh.userId,
      reason: "stale_challenge",
    });
    const own = challengeFrom(refused.headers.get("secure-session-challenge"));
    expect((await browser.refresh(await device.refreshProof(own))).status).toBe(200);
    expect(events.filter(({ type }) => type === "proof_rejected")).toEqual([]);
  });

  /** A browser that sends both copies of the session cookie in `order`, and no bound cookie. */
  const sendingBoth = (auth: Auth, [first, second]: readonly [string, string]) => {
    const holder = new StaleFirstBrowser(auth, first);
    holder.cookies.set(SESSION_COOKIE, second);
    return holder;
  };

  it("lets the old key refresh only the old session, in either order", async () => {
    const { auth, clock, browser, oldKey, stale, bindFresh } = await staleThenFresh();
    await bindFresh();
    const fresh = browser.cookies.get(SESSION_COOKIE)!;
    for (const [order, trips] of [
      [
        [browser.stale, fresh],
        [403, 200],
      ],
      [
        [fresh, browser.stale],
        [403, 403, 200],
      ],
    ] as const) {
      // A later challenge, so the old session's last refresh doesn't make this one a replay.
      clock.advance(1);
      const holder = sendingBoth(auth, order);
      expect(await refreshFollowing(holder, oldKey)).toEqual(trips);
      // The bound cookie it got proves the old session, never the new one.
      expect(await sessionIdOf(holder)).toBe(stale.id);
      const newOnly = new Browser(auth);
      newOnly.cookies.set(SESSION_COOKIE, fresh);
      newOnly.cookies.set(BOUND_COOKIE, holder.cookies.get(BOUND_COOKIE)!);
      expect(await newOnly.getSession()).toBeNull();
    }
  });

  it("refuses a key bound to neither session, in either order", async () => {
    const { auth, browser, events, stale, fresh, bindFresh } = await staleThenFresh();
    await bindFresh();
    const freshCookie = browser.cookies.get(SESSION_COOKIE)!;
    const stranger = await Device.create();
    for (const order of [
      [browser.stale, freshCookie],
      [freshCookie, browser.stale],
    ] as const) {
      const holder = sendingBoth(auth, order);
      expect(await refreshFollowing(holder, stranger)).toEqual([403, 403, 403, 403]);
      expect(holder.cookies.has(BOUND_COOKIE)).toBe(false);
    }
    // A key bound to no copy is a real rejection, reported for the copy it was challenged for.
    const rejected = events.flatMap((event) =>
      event.type === "proof_rejected" ? [event.sessionId] : [],
    );
    expect(new Set(rejected)).toEqual(new Set([stale.id, fresh.id]));
  });
});

const readsSession = createAuthMiddleware(async (ctx) => {
  await getSessionFromCtx(ctx);
});
const readsSessionPlugin = {
  id: "reads-session",
  hooks: { before: [{ matcher: () => true, handler: readsSession }] },
} satisfies BetterAuthPlugin;

/** The session cookie, cookie cache, and account cookie names a response sets, chunks included. */
const sessionCookiesSet = (response: Response) =>
  response.headers
    .getSetCookie()
    .map((line) => line.slice(0, line.indexOf("=")))
    .filter((name) =>
      /^better-auth\.(session_token|session_data|account_data)(\.\d+)?$/.test(name),
    );

/** Session cookie options under which every session read queues cookies for the response. */
const queuesSessionCookies = (strategy: "compact" | "jwt" | "jwe" = "compact") => ({
  // `updateAge: 0` renews the session, and so sets the session cookie again, on every read.
  session: { cookieCache: { enabled: true, strategy }, updateAge: 0 },
});

// Better Auth caches the first session read in a request on `ctx.context.session`, and
// `sessionMiddleware` answers from that cache. It runs `hooks.before` first, then plugin
// hooks in array order, and applies the request changes a hook returns only after all of
// them have run. So a session can be read before dbsc() checks it, or after dbsc() but
// from the request as it arrived.
const readers = [
  [
    "in hooks.before",
    (pluginOptions: DbscOptions = {}, extra: Partial<BetterAuthOptions> = {}) =>
      createTestAuth(pluginOptions, { ...extra, hooks: { before: readsSession } }),
  ],
  [
    "in a plugin before dbsc()",
    (pluginOptions: DbscOptions = {}, extra: Partial<BetterAuthOptions> = {}) =>
      createTestAuth(
        pluginOptions,
        { ...extra, plugins: [readsSessionPlugin, ...(extra.plugins ?? [])] },
        { dbscLast: true },
      ),
  ],
  [
    "in a plugin after dbsc()",
    (pluginOptions: DbscOptions = {}, extra: Partial<BetterAuthOptions> = {}) =>
      createTestAuth(pluginOptions, {
        ...extra,
        plugins: [readsSessionPlugin, ...(extra.plugins ?? [])],
      }),
  ],
] as const;

for (const [where, withReader] of readers) {
  describe(`a session read ${where}`, () => {
    it("does not let a copied cookie act as the owner", async () => {
      const { auth } = await withReader();
      const { browser: owner } = await signUpAndBind(auth);
      const thief = new Browser(auth);
      thief.cookies.set(SESSION_COOKIE, owner.cookies.get(SESSION_COOKIE)!);

      expect((await thief.fetch("/list-sessions")).status).toBe(401);
      expect((await thief.post("/update-user", { name: "thief was here" })).status).toBe(401);
      expect((await owner.getSession())?.user.name).toBe("Test User");
    });

    it("does not let a copied cookie act as the owner through auth.api", async () => {
      const { auth } = await withReader();
      const { browser: owner } = await signUpAndBind(auth);
      const cookie = `${SESSION_COOKIE}=${owner.cookies.get(SESSION_COOKIE)}`;
      const headers = new Headers({ cookie });

      expect((await auth.api.listSessions({ headers, asResponse: true })).status).toBe(401);
      const body = { name: "thief was here" };
      expect((await auth.api.updateUser({ headers, body, asResponse: true })).status).toBe(401);
      expect((await owner.getSession())?.user.name).toBe("Test User");
    });

    it("keeps the bound browser working", async () => {
      const { auth } = await withReader();
      const { browser } = await signUpAndBind(auth);
      const headers = new Headers({ cookie: browser.cookieHeader });

      expect((await auth.api.listSessions({ headers, asResponse: true })).status).toBe(200);
      expect((await browser.fetch("/list-sessions")).status).toBe(200);
      expect((await browser.post("/update-user", { name: "Owner" })).status).toBe(200);
      expect((await browser.getSession())?.user.name).toBe("Owner");
    });

    it("keeps plain sessions working", async () => {
      const { auth } = await withReader();
      const plain = new Browser(auth);
      await plain.signUp();
      const headers = new Headers({ cookie: plain.cookieHeader });

      expect((await auth.api.listSessions({ headers, asResponse: true })).status).toBe(200);
      expect((await plain.fetch("/list-sessions")).status).toBe(200);
      expect((await plain.post("/update-user", { name: "Plain" })).status).toBe(200);
      expect((await plain.getSession())?.user.name).toBe("Plain");
    });

    it("applies freshProof to the session it read", async () => {
      const { auth, clock } = await withReader({
        freshProof: { paths: { "/update-user": { unbound: "deny" } } },
      });
      const plain = new Browser(auth);
      await plain.signUp();
      const denied = await plain.post("/update-user", { name: "Plain" });
      expect((await denied.json()).code).toBe("DBSC_BINDING_REQUIRED");

      // The bound session read here is checked as bound, never as plain.
      const { browser, device } = await signUpAndBind(auth);
      clock.advance(1);
      const challenged = await browser.post("/update-user", { name: "Owner" });
      expect((await challenged.json()).code).toBe("DBSC_FRESH_PROOF_REQUIRED");
      clock.advance(1);
      await refreshLikeChrome(browser, device);
      expect((await browser.post("/update-user", { name: "Owner" })).status).toBe(200);
    });

    it("refuses a bound session carried by a bearer token", async () => {
      const { auth } = await withReader({}, { plugins: [bearer()] });
      const { browser: owner } = await signUpAndBind(auth);
      const headers = { authorization: `Bearer ${tokenOf(owner)}` };
      const thief = new Browser(auth);

      expect((await thief.fetch("/list-sessions", { headers })).status).toBe(401);
      // With the copied cookie too, the session read first is the one the bearer token names.
      thief.cookies.set(SESSION_COOKIE, owner.cookies.get(SESSION_COOKIE)!);
      expect((await thief.fetch("/list-sessions", { headers })).status).toBe(401);
      // A before hook's refusal is thrown from auth.api even with `asResponse`.
      const apiHeaders = new Headers({ ...headers, cookie: thief.cookieHeader });
      await expect(auth.api.listSessions({ headers: apiHeaders })).rejects.toMatchObject({
        statusCode: 401,
      });
      // The bound browser can still send its own session as a bearer token.
      expect((await owner.fetch("/list-sessions", { headers })).status).toBe(200);
    });

    it("reports a copied cookie once per request", async () => {
      const events: DbscEvent[] = [];
      const { auth } = await withReader({ onEvent: (event) => void events.push(event) });
      const { browser: owner } = await signUpAndBind(auth);
      const thief = new Browser(auth);
      thief.cookies.set(SESSION_COOKIE, owner.cookies.get(SESSION_COOKIE)!);

      await thief.fetch("/list-sessions");
      await auth.api.listSessions({
        headers: new Headers({ cookie: thief.cookieHeader }),
        asResponse: true,
      });
      expect(events.filter(({ type }) => type === "credential_missing")).toHaveLength(2);
    });

    it("observes server-side revocation while the session cookie cache is warm", async () => {
      const { auth } = await withReader({}, { session: { cookieCache: { enabled: true } } });
      const { browser } = await signUpAndBind(auth);
      const session = await browser.getSession();
      expect([...browser.cookies.keys()].some((name) => name.endsWith("session_data"))).toBe(true);
      const { internalAdapter } = await auth.$context;
      await internalAdapter.deleteSession(String(session!.session.token));

      const headers = new Headers({ cookie: browser.cookieHeader });
      expect((await auth.api.listSessions({ headers, asResponse: true })).status).toBe(401);
      expect((await browser.fetch("/list-sessions")).status).toBe(401);
    });

    it.each(["compact", "jwt", "jwe"] as const)(
      "does not send session cookies an earlier hook queued for a session the check drops, with the %s cookie cache",
      async (strategy) => {
        const { auth } = await withReader({}, queuesSessionCookies(strategy));
        const { browser: owner } = await signUpAndBind(auth);
        const cookie = `${SESSION_COOKIE}=${owner.cookies.get(SESSION_COOKIE)}`;

        const listed = await new Browser(auth).fetch("/list-sessions", { headers: { cookie } });
        expect(listed.status).toBe(401);
        expect(sessionCookiesSet(listed)).toEqual([]);
        const read = await new Browser(auth).fetch("/get-session", { headers: { cookie } });
        expect(await read.json()).toBeNull();
        expect(sessionCookiesSet(read)).toEqual([]);
        const headers = new Headers({ cookie });
        const api = await auth.api.listSessions({ headers, asResponse: true });
        expect(api.status).toBe(401);
        expect(sessionCookiesSet(api)).toEqual([]);
      },
    );

    it("does not send a chunked cookie cache or account cookie an earlier hook queued for a session the check drops", async () => {
      // Values this long are split into numbered cookies.
      const idp = genericOAuth({
        config: [
          {
            providerId: "idp",
            clientId: "client",
            clientSecret: "secret",
            authorizationUrl: "https://idp.example.com/authorize",
            tokenUrl: "https://idp.example.com/token",
            getToken: async () => ({ accessToken: "a".repeat(6000) }),
            getUserInfo: async () => ({
              id: "idp-user",
              email: "oauth@example.com",
              emailVerified: true,
              name: "n".repeat(6000),
            }),
          },
        ],
      });
      const { auth } = await withReader(
        {},
        { ...queuesSessionCookies(), account: { storeAccountCookie: true }, plugins: [idp] },
      );
      const owner = new Browser(auth);
      const started = await owner.post("/sign-in/social", { provider: "idp", callbackURL: "/" });
      const state = new URL((await started.json()).url).searchParams.get("state");
      const callback = await owner.fetch(`/callback/idp?code=idp-code&state=${state}`);
      const challenge = challengeFrom(callback.headers.get("secure-session-registration"));
      const device = await Device.create();
      expect((await owner.register(await device.registrationProof(challenge))).status).toBe(200);
      expect(owner.cookies.has("better-auth.session_data.0")).toBe(true);
      expect(owner.cookies.has("better-auth.account_data.0")).toBe(true);

      const other = new Browser(auth);
      for (const [name, value] of owner.cookies) {
        if (name === SESSION_COOKIE || name.startsWith("better-auth.account_data"))
          other.cookies.set(name, value);
      }
      const listed = await other.fetch("/list-sessions");
      expect(listed.status).toBe(401);
      expect(sessionCookiesSet(listed)).toEqual([]);
    });

    it("sends no session cookies with the 401 for a bound session carried by a bearer token", async () => {
      const { auth } = await withReader({}, { ...queuesSessionCookies(), plugins: [bearer()] });
      const { browser: owner } = await signUpAndBind(auth);
      const other = new Browser(auth);
      other.cookies.set(SESSION_COOKIE, owner.cookies.get(SESSION_COOKIE)!);

      const headers = { authorization: `Bearer ${tokenOf(owner)}` };
      const refused = await other.fetch("/list-sessions", { headers });
      expect(refused.status).toBe(401);
      expect(sessionCookiesSet(refused)).toEqual([]);
    });

    it("keeps sending the session cookies a read queues for the bound browser", async () => {
      // The session cookies a bound browser's `/list-sessions` gets. Without the cookie
      // cache, the read goes to the database and renews the session.
      const listSessions = async (pluginOptions: DbscOptions) => {
        const { auth } = await withReader(pluginOptions, queuesSessionCookies());
        const { browser } = await signUpAndBind(auth);
        browser.cookies.delete("better-auth.session_data");
        const listed = await browser.fetch("/list-sessions");
        expect(listed.status).toBe(200);
        return { browser, set: sessionCookiesSet(listed) };
      };
      // What Better Auth itself queues, with the check only observing. Better Auth 1.7.0
      // queues nothing for a read in a hook; later versions set both cookies again.
      const queued = (await listSessions({ enforcement: { enabled: false } })).set;

      const { browser, set } = await listSessions({});
      expect(set).toEqual(queued);
      expect(browser.cookies.has("better-auth.session_data")).toBe(
        queued.includes("better-auth.session_data"),
      );
      expect((await browser.fetch("/list-sessions")).status).toBe(200);
    });
  });
}

describe("enforce", () => {
  /** `hooks.before` that runs the check first, then reads the session the way app code does. */
  const checkFirst =
    (seen: (string | null)[]) =>
    (plugin: DbscPlugin): Partial<BetterAuthOptions> => ({
      hooks: {
        before: createAuthMiddleware(async (ctx) => {
          await plugin.enforce(ctx);
          seen.push((await getSessionFromCtx(ctx))?.session.id ?? null);
        }),
      },
    });

  it("lets hooks.before check the request before it reads the session", async () => {
    const seen: (string | null)[] = [];
    const events: DbscEvent[] = [];
    const { auth } = await createTestAuth(
      { onEvent: (event) => void events.push(event) },
      checkFirst(seen),
    );
    const { browser: owner } = await signUpAndBind(auth);
    const ownerSession = (await owner.getSession())!;
    const thief = new Browser(auth);
    thief.cookies.set(SESSION_COOKIE, owner.cookies.get(SESSION_COOKIE)!);

    seen.length = 0;
    expect((await thief.fetch("/list-sessions")).status).toBe(401);
    const headers = new Headers({ cookie: thief.cookieHeader });
    expect((await auth.api.listSessions({ headers, asResponse: true })).status).toBe(401);
    expect(seen).toEqual([null, null]);
    // One event per request, though the check ran in hooks.before and again in dbsc()'s hook.
    const missing = {
      type: "credential_missing",
      sessionId: ownerSession.session.id,
      userId: ownerSession.user.id,
      via: "cookie",
    };
    expect(events.filter(({ type }) => type === "credential_missing")).toEqual([missing, missing]);

    seen.length = 0;
    expect((await owner.fetch("/list-sessions")).status).toBe(200);
    expect(seen).toEqual([ownerSession.session.id]);
  });

  it("does not send session cookies hooks.before queued before it called enforce", async () => {
    const { auth } = await createTestAuth({}, (plugin) => ({
      ...queuesSessionCookies(),
      hooks: {
        before: createAuthMiddleware(async (ctx) => {
          await getSessionFromCtx(ctx);
          await plugin.enforce(ctx);
        }),
      },
    }));
    const { browser: owner } = await signUpAndBind(auth);
    const other = new Browser(auth);
    other.cookies.set(SESSION_COOKIE, owner.cookies.get(SESSION_COOKIE)!);

    const listed = await other.fetch("/list-sessions");
    expect(listed.status).toBe(401);
    expect(sessionCookiesSet(listed)).toEqual([]);
    const read = await other.fetch("/get-session");
    expect(await read.json()).toBeNull();
    expect(sessionCookiesSet(read)).toEqual([]);
  });

  it("refuses a bound session sent as a bearer token before hooks.before goes on", async () => {
    const seen: (string | null)[] = [];
    const { auth } = await createTestAuth({}, (plugin) => ({
      ...checkFirst(seen)(plugin),
      plugins: [bearer()],
    }));
    const { browser: owner } = await signUpAndBind(auth);
    seen.length = 0;
    const headers = { authorization: `Bearer ${tokenOf(owner)}` };
    expect((await new Browser(auth).fetch("/list-sessions", { headers })).status).toBe(401);
    expect(seen).toEqual([]);
  });

  it("checks only where dbsc() checks", async () => {
    const seen: (string | null)[] = [];
    const { auth } = await createTestAuth(
      { enforcement: { exclude: ["/list-sessions"] } },
      checkFirst(seen),
    );
    const { browser: owner } = await signUpAndBind(auth);
    const ownerSession = (await owner.getSession())!;
    const thief = new Browser(auth);
    thief.cookies.set(SESSION_COOKIE, owner.cookies.get(SESSION_COOKIE)!);

    seen.length = 0;
    expect((await thief.fetch("/list-sessions")).status).toBe(200);
    expect((await thief.fetch("/get-session")).status).toBe(200);
    expect(seen).toEqual([ownerSession.session.id, null]);
  });

  it("drops nothing while enforcement is off, and the hook reports once", async () => {
    const seen: (string | null)[] = [];
    const events: DbscEvent[] = [];
    const { auth } = await createTestAuth(
      { enforcement: { enabled: false }, onEvent: (event) => void events.push(event) },
      checkFirst(seen),
    );
    const { browser: owner } = await signUpAndBind(auth);
    const ownerSession = (await owner.getSession())!;
    const thief = new Browser(auth);
    thief.cookies.set(SESSION_COOKIE, owner.cookies.get(SESSION_COOKIE)!);

    seen.length = 0;
    expect((await thief.fetch("/list-sessions")).status).toBe(200);
    expect(seen).toEqual([ownerSession.session.id]);
    expect(events.filter(({ type }) => type === "credential_missing")).toEqual([
      {
        type: "credential_missing",
        sessionId: ownerSession.session.id,
        userId: ownerSession.user.id,
        via: "cookie",
      },
    ]);
  });
});

describe("enforcement off", () => {
  /** Answers with the request as the endpoint got it, after every before hook ran. */
  const echo = {
    id: "echo",
    endpoints: {
      echo: createAuthEndpoint("/echo", { method: "GET", requireHeaders: true }, async (ctx) =>
        ctx.json({
          cookie: ctx.headers.get("cookie"),
          authorization: ctx.headers.get("authorization"),
          disableCookieCache: (ctx.query as Record<string, unknown> | undefined)
            ?.disableCookieCache,
          session: ctx.context.session?.session.id ?? null,
        }),
      ),
    },
  } satisfies BetterAuthPlugin;
  type Echoed = {
    cookie: string | null;
    authorization: string | null;
    disableCookieCache?: unknown;
    session: string | null;
  };

  it("reports a copied cookie and lets it through, signed in", async () => {
    const events: DbscEvent[] = [];
    const { auth } = await createTestAuth({
      enforcement: { enabled: false, exclude: ["/list-sessions"] },
      onEvent: (event) => void events.push(event),
    });
    const { browser: owner } = await signUpAndBind(auth);
    const ownerSession = (await owner.getSession())!;
    const thief = new Browser(auth);
    thief.cookies.set(SESSION_COOKIE, owner.cookies.get(SESSION_COOKIE)!);

    events.length = 0;
    expect((await thief.getSession())?.session.id).toBe(ownerSession.session.id);
    expect(events).toEqual([
      {
        type: "credential_missing",
        sessionId: ownerSession.session.id,
        userId: ownerSession.user.id,
        via: "cookie",
      },
    ]);

    // Where enforcement would leave the request alone, so does the report.
    events.length = 0;
    expect((await thief.fetch("/list-sessions")).status).toBe(200);
    // The owner proves the session, so it is not reported.
    expect(await owner.getSession()).not.toBeNull();
    expect(events).toEqual([]);
  });

  it("hands the endpoint the request as it arrived, and reports what enforcement would", async () => {
    /** Four bound sessions, one per carrier, copied into one jar without their bound cookies. */
    const copiedEverywhere = async (enabled: boolean) => {
      const events: DbscEvent[] = [];
      const { auth, database } = await createTestAuth(
        { enforcement: { enabled }, onEvent: (event) => void events.push(event) },
        { plugins: [readsSessionPlugin, admin(), multiSession(), bearer(), echo] },
        { dbscLast: true },
      );
      const missingFor = async (browser: Browser, via: DbscCarrier) => {
        const { session } = (await browser.getSession())!;
        return { type: "credential_missing", sessionId: session.id, userId: session.userId, via };
      };
      const cookieOwner = (await signUpAndBind(auth)).browser;
      const bearerOwner = (await signUpAndBind(auth)).browser;
      const multiOwner = (await signUpAndBind(auth)).browser;
      const adminOwner = (await signUpAndBind(auth)).browser;
      const missing = {
        cookie: await missingFor(cookieOwner, "cookie"),
        bearer: await missingFor(bearerOwner, "bearer"),
        multi: await missingFor(multiOwner, "multi-session"),
        admin: await missingFor(adminOwner, "admin-session"),
      };
      database
        .prepare('update "user" set "role" = ? where "id" = ?')
        .run("admin", missing.admin.userId as string);
      const target = new Browser(auth);
      await target.signUp();
      const userId = (await target.getSession())!.user.id;
      expect((await adminOwner.post("/admin/impersonate-user", { userId })).status).toBe(200);

      const thief = new Browser(auth);
      thief.cookies.set(SESSION_COOKIE, cookieOwner.cookies.get(SESSION_COOKIE)!);
      const multiToken = tokenOf(multiOwner).split(".")[0]!.toLowerCase();
      thief.cookies.set(
        `${SESSION_COOKIE}_multi-${multiToken}`,
        multiOwner.cookies.get(SESSION_COOKIE)!,
      );
      thief.cookies.set(
        ...[...adminOwner.cookies].find(([name]) => name.endsWith("admin_session"))!,
      );
      const authorization = `Bearer ${tokenOf(bearerOwner)}`;
      /** The jar's cookies, with or without the bearer token: what the endpoint got, and the events. */
      const send = async (withBearer: boolean) => {
        events.length = 0;
        const headers: Record<string, string> = withBearer ? { authorization } : {};
        const response = await thief.fetch("/echo", { headers });
        const echoed = response.ok ? ((await response.json()) as Echoed) : null;
        return { status: response.status, echoed, events: [...events] };
      };
      // `bearer()` hands the endpoint the bearer token as the session cookie, the rest as sent.
      const viaBearer = thief.cookieHeader.replace(
        cookieOwner.cookies.get(SESSION_COOKIE)!,
        bearerOwner.cookies.get(SESSION_COOKIE)!,
      );
      return { send, cookie: thief.cookieHeader, viaBearer, authorization, missing };
    };

    const observed = await copiedEverywhere(false);
    const { missing } = observed;
    // Nothing dropped or flagged, and the session a plugin before dbsc() read is still there.
    expect(await observed.send(true)).toEqual({
      status: 200,
      echoed: {
        cookie: observed.viaBearer,
        authorization: observed.authorization,
        session: missing.cookie.sessionId,
      },
      events: [missing.cookie, missing.bearer, missing.multi, missing.admin],
    });
    expect(await observed.send(false)).toEqual({
      status: 200,
      echoed: { cookie: observed.cookie, authorization: null, session: missing.cookie.sessionId },
      events: [missing.cookie, missing.multi, missing.admin],
    });

    // The same requests with enforcement on: the same events, then a refusal or the drops.
    const enforced = await copiedEverywhere(true);
    expect(await enforced.send(true)).toEqual({
      status: 401,
      echoed: null,
      events: [
        enforced.missing.cookie,
        enforced.missing.bearer,
        enforced.missing.multi,
        enforced.missing.admin,
      ],
    });
    expect(await enforced.send(false)).toEqual({
      status: 200,
      echoed: { cookie: "", authorization: null, session: null },
      events: [enforced.missing.cookie, enforced.missing.multi, enforced.missing.admin],
    });
  });

  it("reports a request once when an endpoint runs inside another, as enforcement does", async () => {
    // The OAuth provider's consent endpoint re-enters `/oauth2/authorize` this way, with
    // the same request. Enforcement drops the cookie before the inner one runs; this doesn't.
    const inner = createAuthEndpoint("/inner", { method: "POST" }, (ctx) =>
      ctx.json({ inner: true }),
    );
    const outer = createAuthEndpoint("/outer", { method: "POST" }, async (ctx) =>
      dispatchAuthEndpoint(inner, {
        ...ctx,
        asResponse: false,
        returnHeaders: false,
        returnStatus: false,
      } as never),
    );
    const nesting = { id: "nesting", endpoints: { inner, outer } } satisfies BetterAuthPlugin;
    for (const enabled of [false, true]) {
      const events: DbscEvent[] = [];
      const { auth } = await createTestAuth(
        { enforcement: { enabled }, onEvent: (event) => void events.push(event) },
        { plugins: [nesting] },
      );
      const { browser: owner } = await signUpAndBind(auth);
      const thief = new Browser(auth);
      thief.cookies.set(SESSION_COOKIE, owner.cookies.get(SESSION_COOKIE)!);

      events.length = 0;
      expect((await thief.post("/outer", {})).status).toBe(200);
      expect(events.map(({ type }) => type)).toEqual(["credential_missing"]);
    }
  });

  it("leaves the session cookie cache to Better Auth", async () => {
    const revoked = async (enabled: boolean) => {
      const { auth } = await createTestAuth(
        { enforcement: { enabled } },
        {
          plugins: [readsSessionPlugin, echo],
          session: { cookieCache: { enabled: true, maxAge: 300 } },
        },
        { dbscLast: true },
      );
      const browser = new Browser(auth);
      await browser.signUp();
      const { session } = (await browser.getSession())!;
      expect([...browser.cookies.keys()].some((name) => name.endsWith("session_data"))).toBe(true);
      await (await auth.$context).internalAdapter.deleteSession(String(session.token));
      const cookie = browser.cookieHeader;
      const echoed = (await (await browser.fetch("/echo")).json()) as Echoed;
      return { echoed, cookie, sessionId: String(session.id) };
    };

    const observed = await revoked(false);
    expect(observed.echoed).toEqual({
      cookie: observed.cookie,
      authorization: null,
      session: observed.sessionId,
    } satisfies Echoed);

    const enforced = await revoked(true);
    expect(enforced.echoed.disableCookieCache).toBe(true);
    expect(enforced.echoed.cookie).not.toContain("session_data");
    expect(enforced.echoed.session).toBeNull();
  });
});

describe("database reads", () => {
  /**
   * A signed-in browser's `/get-session`, alone and with a `_multi-` cookie for each of five
   * other live sessions, named the way `multiSession()` names them. The first names a bound
   * session. The last goes twice with an unsigned first copy, so only the repeated-name check
   * reads it. Better Auth's SQLite dialect prepares one statement per query, so counting
   * `prepare` calls counts the reads.
   */
  const getSessionWithMultiCookies = async (plugins: BetterAuthPlugin[]) => {
    const events: DbscEvent[] = [];
    const { auth, database } = await createTestAuth(
      { onEvent: (event) => void events.push(event) },
      { plugins },
    );
    const { browser: owner } = await signUpAndBind(auth);
    const others = [owner];
    for (let i = 0; i < 4; i++) {
      const other = new Browser(auth);
      await other.signUp();
      others.push(other);
    }
    const browser = new Browser(auth);
    await browser.signUp();
    const session = `${SESSION_COOKIE}=${browser.cookies.get(SESSION_COOKIE)!}`;
    const multi = others.map((other, i) => {
      const name = `${SESSION_COOKIE}_multi-${tokenOf(other).split(".")[0]!.toLowerCase()}`;
      const value = other.cookies.get(SESSION_COOKIE)!;
      return i === others.length - 1 ? `${name}=unsigned; ${name}=${value}` : `${name}=${value}`;
    });
    const ownerSession = (await owner.getSession())!;
    const userId = (await browser.getSession())!.user.id;

    const statements = vi.spyOn(database, "prepare");
    const getSession = async (cookie: string) => {
      statements.mockClear();
      events.length = 0;
      const response = await new Browser(auth).fetch("/get-session", { headers: { cookie } });
      const body = (await response.json()) as { user: { id: string } } | null;
      return {
        userId: body?.user.id,
        statements: statements.mock.calls.length,
        events: [...events],
      };
    };
    return {
      alone: await getSession(session),
      withMulti: await getSession([session, ...multi].join("; ")),
      userId,
      owner: ownerSession,
      sessions: others.length,
    };
  };

  it("reads no _multi- cookie without multiSession(), since nothing else reads one", async () => {
    const { alone, withMulti, userId } = await getSessionWithMultiCookies([]);
    expect(alone).toMatchObject({ userId, events: [] });
    expect(alone.statements).toBeGreaterThan(0);
    expect(withMulti).toEqual(alone);
  });

  it("reads and checks every _multi- cookie with multiSession()", async () => {
    const { alone, withMulti, userId, owner, sessions } = await getSessionWithMultiCookies([
      multiSession(),
    ]);
    expect(alone).toMatchObject({ userId, events: [] });
    expect(withMulti.userId).toBe(userId);
    // At least the session and its binding for each.
    expect(withMulti.statements - alone.statements).toBeGreaterThanOrEqual(2 * sessions);
    expect(withMulti.events).toEqual([
      {
        type: "credential_missing",
        sessionId: owner.session.id,
        userId: owner.user.id,
        via: "multi-session",
      },
    ]);
  });
});

describe("enabled", () => {
  it("does nothing while off, and enforces again once back on", async () => {
    let on = true;
    const { auth } = await createTestAuth({ enabled: () => on });
    const { browser, device } = await signUpAndBind(auth);
    browser.cookies.delete(BOUND_COOKIE);

    on = false;
    expect(
      (await new Browser(auth).signUp()).headers.get("secure-session-registration"),
    ).toBeNull();
    expect(await browser.getSession()).not.toBeNull();
    expect(await browser.status()).toBe("off");
    expect(await (await browser.refresh()).json()).toEqual({ continue: false });
    expect((await browser.register(await device.registrationProof("x"))).status).toBe(400);

    on = true;
    expect(await browser.getSession()).toBeNull();
    expect((await refreshLikeChrome(browser, device)).status).toBe(200);
    expect(await browser.getSession()).not.toBeNull();
  });
});

describe("store", () => {
  it("binds with dates MySQL's timestamp column accepts", async () => {
    // Better Auth makes a date a `timestamp(3)` on MySQL, which starts one second after
    // the epoch. Strict mode refuses anything earlier, and registration fails with it.
    const { auth, database } = await createTestAuth();
    await signUpAndBind(auth);
    const row = database
      .prepare('select "lastRefreshAt", "lastFreshProofAt", "createdAt" from "dbscSession"')
      .get() as Record<string, string>;
    const earliest = Date.parse("1970-01-01T00:00:01Z");
    expect(Object.entries(row).filter(([, value]) => Date.parse(value) < earliest)).toEqual([]);
  });

  it.each([
    ["as bind writes it", null],
    ["still holding the epoch an earlier version wrote", "1970-01-01T00:00:00.000Z"],
  ])("spends each proof once on a binding %s", async (_, spentAt) => {
    const { auth, database, clock } = await createTestAuth({
      freshProof: { paths: ["/update-user"] },
    });
    const { browser, device, register } = await signUpAndBind(auth);
    if (spentAt) {
      database
        .prepare('update "dbscSession" set "lastRefreshAt" = ?, "lastFreshProofAt" = ?')
        .run(spentAt, spentAt);
    }

    // A refresh proof is spent once, and an older challenge is refused after a newer one.
    const older = challengeFrom(register.headers.get("secure-session-challenge"));
    clock.advance(1);
    const newer = challengeFrom((await browser.refresh()).headers.get("secure-session-challenge"));
    const proof = await device.refreshProof(newer);
    expect((await browser.refresh(proof)).status).toBe(200);
    expect((await browser.refresh(proof)).status).toBe(403);
    expect((await browser.refresh(await device.refreshProof(older))).status).toBe(403);

    // A fresh proof is answered once, and a copy of the answered challenge is refused.
    clock.advance(1);
    expect((await browser.post("/update-user", { name: "x" })).status).toBe(403);
    const freshProof = browser.cookies.get(FRESH_PROOF_COOKIE)!;
    expect((await refreshLikeChrome(browser, device)).status).toBe(200);
    expect((await browser.post("/update-user", { name: "y" })).status).toBe(200);
    browser.cookies.set(FRESH_PROOF_COOKIE, freshProof);
    expect((await browser.post("/update-user", { name: "z" })).status).toBe(403);
  });

  it("keeps bindings wherever the store puts them", async () => {
    const store = createMemoryDbscStore();
    const { auth, database } = await createTestAuth({ store });
    const { browser, device } = await signUpAndBind(auth);
    const session = await browser.getSession();

    expect(store.bindings.get(session?.session.id as string)?.thumbprint).toBeTypeOf("string");
    // The store owns its bindings, so dbsc() adds no table.
    expect(tableNames(database)).not.toContain("dbscSession");
    browser.cookies.delete(BOUND_COOKIE);
    expect(await browser.getSession()).toBeNull();
    expect((await refreshLikeChrome(browser, device)).status).toBe(200);
  });

  it("releases a binding in a custom store when its session ends", async () => {
    const store = createMemoryDbscStore();
    const { auth } = await createTestAuth({ store });
    const signedOut = await signUpAndBind(auth);
    expect(store.bindings.size).toBe(1);
    await signedOut.browser.post("/sign-out", {});
    expect(store.bindings.size).toBe(0);

    const revoked = await signUpAndBind(auth);
    expect(store.bindings.size).toBe(1);
    await revoked.browser.post("/revoke-sessions", {});
    expect(store.bindings.size).toBe(0);
  });

  it("releases a binding in a custom store when its user is deleted", async () => {
    const store = createMemoryDbscStore();
    const { auth } = await createTestAuth({ store }, { user: { deleteUser: { enabled: true } } });
    const { browser } = await signUpAndBind(auth);
    expect(store.bindings.size).toBe(1);
    expect((await browser.post("/delete-user", {})).status).toBe(200);
    expect(store.bindings.size).toBe(0);
  });

  it("releases a binding in a custom store when Better Auth finds its session expired", async () => {
    const store = createMemoryDbscStore();
    const { auth, database } = await createTestAuth({ store });
    const { browser } = await signUpAndBind(auth);
    expect(store.bindings.size).toBe(1);
    database
      .prepare('update "session" set "expiresAt" = ?')
      .run(new Date(Date.now() - 1000).toISOString());
    expect(await browser.getSession()).toBeNull();
    expect(store.bindings.size).toBe(0);
  });

  it("refuses to start when sessions live only in secondary storage", async () => {
    const { auth } = await createTestAuth({}, { secondaryStorage: memorySecondaryStorage() });
    await expect(auth.$context).rejects.toThrow(/storeSessionInDatabase/);
  });

  it("adds no table with a custom store, so sessions can live only in secondary storage", async () => {
    const store = createMemoryDbscStore();
    const { auth, database } = await createTestAuth(
      { store },
      { secondaryStorage: memorySecondaryStorage(), user: { deleteUser: { enabled: true } } },
    );
    const { browser, register } = await signUpAndBind(auth);
    expect(register.status).toBe(200);
    expect(store.bindings.size).toBe(1);
    expect((await browser.post("/delete-user", {})).status).toBe(200);
    expect((database.prepare('select count(*) as n from "user"').get() as { n: number }).n).toBe(0);
    // Better Auth creates no `session` table here, so a `dbscSession` table would reference
    // one that doesn't exist, and deleting a user would fail on it.
    expect(tableNames(database)).not.toContain("session");
    expect(tableNames(database)).not.toContain("dbscSession");
  });

  it("keeps the dbscSession table for a custom store that declares it", async () => {
    const { auth, database } = await createTestAuth(
      { store: (ctx) => createAdapterDbscStore(ctx.adapter as unknown as DbscStoreAdapter) },
      { plugins: [{ id: "dbsc-session-table", schema: structuredClone(dbscSchema) }] },
    );
    expect((await signUpAndBind(auth)).register.status).toBe(200);
    expect(
      (database.prepare('select count(*) as n from "dbscSession"').get() as { n: number }).n,
    ).toBe(1);
  });

  it("binds and refreshes on the README's recipe for a store that keeps the table", async () => {
    const { auth } = await createTestAuth(
      { store: (ctx) => createAdapterDbscStore(ctx.adapter) },
      { plugins: [{ id: "dbsc-session-table", schema: structuredClone(dbscSchema) }] },
    );
    const { browser, device, register } = await signUpAndBind(auth);
    expect(register.status).toBe(200);
    expect(await browser.status()).toBe("bound");
    browser.cookies.delete(BOUND_COOKIE);
    expect(await browser.getSession()).toBeNull();
    expect((await refreshLikeChrome(browser, device)).status).toBe(200);
    expect(await browser.getSession()).not.toBeNull();
  });

  // Better Auth creates no `session` table when sessions live only in `secondaryStorage`, so a
  // declared table that references it fails every registration with `no such table`. The
  // README's declaration drops the reference there.
  it("binds on a declared table without the session reference when sessions live only in secondary storage", async () => {
    const table = structuredClone(dbscSchema).dbscSession;
    const { references: _, ...sessionId } = table.fields.sessionId;
    const { auth, database } = await createTestAuth(
      { store: (ctx) => createAdapterDbscStore(ctx.adapter) },
      {
        secondaryStorage: memorySecondaryStorage(),
        plugins: [
          {
            id: "dbsc-session-table",
            schema: { dbscSession: { ...table, fields: { ...table.fields, sessionId } } },
          },
        ],
      },
    );
    expect(tableNames(database)).not.toContain("session");
    const { browser, device, register } = await signUpAndBind(auth);
    expect(register.status).toBe(200);
    expect(await browser.status()).toBe("bound");
    expect((await refreshLikeChrome(browser, device)).status).toBe(200);
  });

  it("declares the dbscSession table, renamed by `schema`, for the default store", async () => {
    expect(dbsc().schema).toEqual(dbscSchema);
    // Its own copy: Better Auth 1.7.0 writes into the schema a plugin gives it.
    expect(dbsc().schema).not.toBe(dbscSchema);
    expect(dbsc({ store: createMemoryDbscStore() }).schema).toBeUndefined();
    expect(dbsc({ store: () => createMemoryDbscStore() }).schema).toBeUndefined();

    const { auth, database } = await createTestAuth({
      schema: { dbscSession: { modelName: "dbsc_session", fields: { sessionId: "session_id" } } },
    });
    const { browser, device } = await signUpAndBind(auth);
    expect(tableNames(database)).not.toContain("dbscSession");
    expect(database.prepare('select "session_id" from "dbsc_session"').all()).toHaveLength(1);
    expect((await refreshLikeChrome(browser, device)).status).toBe(200);
    // The rename stays with that instance.
    expect(dbscSchema.dbscSession).not.toHaveProperty("modelName");
    expect(dbscSchema.dbscSession.fields.sessionId).not.toHaveProperty("fieldName");
  });

  it("migrates the default table exactly as the checked-in SQL says", async () => {
    // What scripts/generate-migrations.ts writes: the SQL dbsc() adds to Better Auth's.
    const base = {
      database: new DatabaseSync(":memory:"),
      secret: "x".repeat(32),
      baseURL: ORIGIN,
    } satisfies BetterAuthOptions;
    await (await getMigrations(base)).runMigrations();
    const sql = await (await getMigrations({ ...base, plugins: [dbsc()] })).compileMigrations();
    expect(
      `-- Generated by scripts/generate-migrations.ts. Do not edit by hand.\n${sql.trim()}\n`,
    ).toBe(
      readFileSync(new URL("../migrations/sqlite/0001_dbsc_session.sql", import.meta.url), "utf8"),
    );
  });

  // Without either, Better Auth keeps sessions in the cookie cache and in the memory of the
  // process that created them. Another instance, or this one after a restart, finds no
  // session, and the check would sign every user out.
  it("refuses to start without a database or secondary storage", async () => {
    const stateless = (options: DbscOptions) =>
      betterAuth({
        baseURL: ORIGIN,
        secret: "test-secret-that-is-long-enough-for-better-auth-0123456789",
        emailAndPassword: { enabled: true },
        logger: { disabled: true },
        plugins: [dbsc(options)],
      }).$context;
    await expect(stateless({})).rejects.toThrowErrorMatchingInlineSnapshot(
      `[BetterAuthError: dbsc() looks up each request's session on the server, but there is no \`database\` or \`secondaryStorage\`, so sessions live only in the cookie cache and in the memory of the process that created them. Every other instance, and this one after a restart, would sign them out. Set \`database\`.]`,
    );
    // A custom store holds bindings, not sessions.
    await expect(stateless({ store: createMemoryDbscStore() })).rejects.toThrow(
      /no `database` or `secondaryStorage`/,
    );
  });

  it("starts on a memory adapter passed as the database, or with sessions in both stores", async () => {
    // Passed on purpose, it is the database: Better Auth treats it like any other adapter.
    const memory = betterAuth({
      baseURL: ORIGIN,
      secret: "test-secret-that-is-long-enough-for-better-auth-0123456789",
      database: memoryAdapter({
        user: [],
        session: [],
        account: [],
        verification: [],
        dbscSession: [],
      }),
      emailAndPassword: { enabled: true },
      advanced: { disableOriginCheck: false },
      logger: { disabled: true },
      plugins: [dbsc()],
    });
    // `signUpAndBind` is typed for the options `createTestAuth` passes.
    const onMemory = await signUpAndBind(memory as never);
    expect(onMemory.register.status).toBe(200);
    expect(await onMemory.browser.status()).toBe("bound");

    const { auth } = await createTestAuth(
      {},
      { secondaryStorage: memorySecondaryStorage(), session: { storeSessionInDatabase: true } },
    );
    const inBoth = await signUpAndBind(auth);
    expect(inBoth.register.status).toBe(200);
    expect(await inBoth.browser.status()).toBe("bound");
  });

  // Without `database`, Better Auth gives each process its own memory adapter, and the default
  // store keeps bindings through it. A session bound on one instance would count as unbound on
  // every other, and on the same one after a restart, so a copy of its session cookie would work
  // there without the bound cookie.
  it("refuses to start the default store without a database, even with shared secondary storage", async () => {
    const shared = memorySecondaryStorage();
    await expect(
      sharingSessions(shared, dbsc()).$context,
    ).rejects.toThrowErrorMatchingInlineSnapshot(
      `[BetterAuthError: dbsc() keeps bindings in a \`dbscSession\` table through Better Auth's adapter, but there is no \`database\`, so Better Auth keeps that table in the memory of each process. A session bound on one instance would count as unbound on every other, and on this one after a restart, so a copy of its session cookie would work there without the bound cookie. Set \`database\`, or pass a \`store\` with its own backend that every instance shares, such as Redis. A store on Better Auth's adapter, such as one built on \`createAdapterDbscStore\`, and \`createMemoryDbscStore()\` keep bindings in the memory of each process too.]`,
    );
    // Ahead of the `storeSessionInDatabase` refusal, whose advice doesn't help without a database.
    await expect(sharingSessions(shared, dbsc(), { session: {} }).$context).rejects.toThrow(
      /no `database`, so Better Auth keeps that table/,
    );
    // Without `secondaryStorage` too, it's stateless, and gets that refusal instead.
    await expect(sharingSessions(undefined, dbsc()).$context).rejects.toThrow(
      /no `database` or `secondaryStorage`/,
    );
  });

  it("starts without a database on a store every instance shares, or on a memory adapter passed as the database", async () => {
    const shared = memorySecondaryStorage();
    const store = createMemoryDbscStore();
    const first = sharingSessions(shared, dbsc({ store }));
    const second = sharingSessions(shared, dbsc({ store }));
    // `signUpAndBind` and `Browser` are typed for the options `createTestAuth` passes.
    const { browser, register } = await signUpAndBind(first as never);
    expect(register.status).toBe(200);
    // The second instance finds the binding the first made, so it wants the bound cookie too.
    const copy = new Browser(second as never);
    for (const [name, value] of browser.cookies) copy.cookies.set(name, value);
    expect(await copy.getSession()).not.toBeNull();
    copy.cookies.delete(BOUND_COOKIE);
    expect(await copy.getSession()).toBeNull();

    // Passed on purpose, it is the database, as with any other adapter.
    const onMemory = sharingSessions(shared, dbsc(), {
      database: memoryAdapter({
        user: [],
        session: [],
        account: [],
        verification: [],
        dbscSession: [],
      }),
    });
    const bound = await signUpAndBind(onMemory as never);
    expect(bound.register.status).toBe(200);
    expect(await bound.browser.status()).toBe("bound");
  });

  // A store built on Better Auth's adapter reads the table another plugin declares. Without
  // `database`, Better Auth keeps that table in the memory of each process, as it would the
  // default store's, so a copy of a session cookie bound on one instance would work on another.
  it("refuses to start a store on a declared dbscSession table without a database, renamed or not", async () => {
    const shared = memorySecondaryStorage();
    const store = (ctx: { adapter: unknown }) =>
      createAdapterDbscStore(ctx.adapter as DbscStoreAdapter);
    const table = structuredClone(dbscSchema).dbscSession;
    await expect(
      sharingSessions(shared, [
        dbsc({ store }),
        { id: "dbsc-session-table", schema: { dbscSession: table } },
      ]).$context,
    ).rejects.toThrowErrorMatchingInlineSnapshot(
      `[BetterAuthError: dbsc() has a custom \`store\`, and the \`dbsc-session-table\` plugin declares the \`dbscSession\` model, but there is no \`database\`, so Better Auth keeps that table in the memory of each process. A store that reads it through Better Auth's adapter, such as one built on \`createAdapterDbscStore\`, would count a session bound on one instance as unbound on every other, and on this one after a restart, so a copy of its session cookie would work there without the bound cookie. Set \`database\`, or keep bindings in a store with its own backend that every instance shares, such as Redis, and stop declaring the table.]`,
    );
    // Matched by its key, so a table renamed with `modelName` is caught too.
    const renamed = { dbscSession: { ...table, modelName: "dbsc_session" } };
    await expect(
      sharingSessions(shared, [dbsc({ store }), { id: "renamed-table", schema: renamed }]).$context,
    ).rejects.toThrow(/`renamed-table` plugin declares the `dbscSession` model/);
    // Without `secondaryStorage` too, it's stateless, and gets that refusal first.
    await expect(
      sharingSessions(undefined, [dbsc({ store }), { id: "dbsc-session-table", schema: renamed }])
        .$context,
    ).rejects.toThrow(/no `database` or `secondaryStorage`/);
  });

  it("starts without a database on a store with its own backend, and with a declared table on a memory adapter passed as the database", async () => {
    const shared = memorySecondaryStorage();
    // Each instance builds its own store over a key-value store they share, as with Redis.
    const kv = new Map<string, string>();
    const instance = () =>
      sharingSessions(shared, [dbsc({ store: () => kvStore(kv) }), anonymous()]);
    const first = instance();
    const second = instance();
    // `signUpAndBind` and `Browser` are typed for the options `createTestAuth` passes.
    const { browser, register } = await signUpAndBind(first as never);
    expect(register.status).toBe(200);
    const copy = new Browser(second as never);
    for (const [name, value] of browser.cookies) copy.cookies.set(name, value);
    copy.cookies.delete(BOUND_COOKIE);
    expect(await copy.getSession()).toBeNull();
    await expect(
      sharingSessions(shared, [dbsc({ store: createMemoryDbscStore() }), anonymous()]).$context,
    ).resolves.toBeDefined();

    // Passed on purpose, it is the database, so a store on a table it declares starts too.
    const onMemory = sharingSessions(
      shared,
      [
        dbsc({
          store: (ctx) => createAdapterDbscStore(ctx.adapter as unknown as DbscStoreAdapter),
        }),
        { id: "dbsc-session-table", schema: structuredClone(dbscSchema) },
      ],
      {
        database: memoryAdapter({
          user: [],
          session: [],
          account: [],
          verification: [],
          dbscSession: [],
        }),
      },
    );
    const bound = await signUpAndBind(onMemory as never);
    expect(bound.register.status).toBe(200);
    expect(await bound.browser.status()).toBe("bound");
  });

  // dbsc() declares no table for a custom store, so `schema` there renamed nothing. An app on
  // 0.3.0, which declared the renamed table for any store, would migrate a new, empty
  // `dbscSession` table after upgrading, and every binding made before would read as plain.
  it("refuses `schema` next to a custom store, and says where the rename goes", () => {
    const schema = { dbscSession: { modelName: "dbsc_session" } };
    expect(() => dbsc({ store: createMemoryDbscStore(), schema }))
      .toThrowErrorMatchingInlineSnapshot(`
      [BetterAuthError: Invalid dbsc() options:
        - \`schema\` is set next to \`store\`, but dbsc() declares no table for a custom store, so the rename would be dropped and a store that reads the table through Better Auth's adapter would get a new, empty \`dbscSession\` table. Rename it in the plugin that declares the table, such as \`{ id: "dbsc-session-table", schema: { dbscSession: { ...structuredClone(dbscSchema).dbscSession, modelName: "dbsc_session" } } }\`, as the README's Store section shows, or remove \`schema\`.]
    `);
    expect(() => dbsc({ store: () => createMemoryDbscStore(), schema })).toThrow(
      "`schema` is set next to `store`",
    );
    // It renames the default store's table, as before.
    expect(() => dbsc({ schema })).not.toThrow();
  });

  it("keeps bindings in a table renamed where it's declared, as the README shows for a custom store", async () => {
    const store = (ctx: { adapter: unknown }) =>
      createAdapterDbscStore(ctx.adapter as DbscStoreAdapter);
    // What dbsc() declared for a custom store with `schema` on 0.3.0, and for the default one now.
    const before = await createTestAuth({
      schema: { dbscSession: { modelName: "dbsc_session", fields: { sessionId: "session_id" } } },
    });
    const earlier = await signUpAndBind(before.auth);

    // The README's recipe.
    const table = structuredClone(dbscSchema).dbscSession;
    const options = {
      baseURL: ORIGIN,
      secret: "test-secret-that-is-long-enough-for-better-auth-0123456789",
      database: before.database,
      emailAndPassword: { enabled: true },
      advanced: { disableOriginCheck: false },
      logger: { disabled: true },
      plugins: [
        dbsc({ store }),
        {
          id: "dbsc-session-table",
          schema: {
            dbscSession: {
              ...table,
              modelName: "dbsc_session",
              fields: {
                ...table.fields,
                sessionId: { ...table.fields.sessionId, fieldName: "session_id" },
              },
            },
          },
        },
      ],
    } satisfies BetterAuthOptions;
    await (await getMigrations(options)).runMigrations();
    const auth = betterAuth(options);
    expect(tableNames(before.database)).not.toContain("dbscSession");

    const { browser, device } = await signUpAndBind(auth as never);
    expect((await refreshLikeChrome(browser, device)).status).toBe(200);
    const rows = before.database
      .prepare('select "session_id", "proofCount" from "dbsc_session"')
      .all() as { proofCount: number }[];
    expect(rows.map(({ proofCount }) => proofCount).sort()).toEqual([0, 1]);

    // A binding made before still needs its bound cookie, and its key still refreshes it.
    const copy = new Browser(auth as never);
    for (const [name, value] of earlier.browser.cookies) copy.cookies.set(name, value);
    copy.cookies.delete(BOUND_COOKIE);
    expect(await copy.getSession()).toBeNull();
    expect((await refreshLikeChrome(copy, earlier.device)).status).toBe(200);
    expect(await copy.getSession()).not.toBeNull();
  });
});

/**
 * Better Auth with sessions in `secondaryStorage` and the database, and no `database` unless
 * `extra` sets one. Instances given the same storage share sessions, as behind a load balancer.
 */
function sharingSessions(
  secondaryStorage: BetterAuthOptions["secondaryStorage"],
  plugins: BetterAuthPlugin | BetterAuthPlugin[],
  extra: Partial<BetterAuthOptions> = {},
) {
  return betterAuth({
    baseURL: ORIGIN,
    secret: "test-secret-that-is-long-enough-for-better-auth-0123456789",
    secondaryStorage,
    session: { storeSessionInDatabase: true },
    emailAndPassword: { enabled: true },
    advanced: { disableOriginCheck: false },
    logger: { disabled: true },
    plugins: [plugins].flat(),
    ...extra,
  });
}

/** A store with its own backend: bindings as JSON in a key-value store, as with Redis. Not atomic. */
function kvStore(kv: Map<string, string>): DbscStore {
  return {
    async find(sessionId) {
      const value = kv.get(`dbsc:${sessionId}`);
      return value ? (JSON.parse(value) as DbscBinding) : null;
    },
    async bind(binding) {
      if (kv.has(`dbsc:${binding.sessionId}`)) return false;
      kv.set(`dbsc:${binding.sessionId}`, JSON.stringify(binding));
      return true;
    },
    async spend(sessionId, kind, issuedAtMs) {
      const key = `dbsc-spent:${kind}:${sessionId}`;
      if (!kv.has(`dbsc:${sessionId}`) || Number(kv.get(key) ?? -1) >= issuedAtMs) return false;
      kv.set(key, String(issuedAtMs));
      return true;
    },
    async delete(sessionId) {
      kv.delete(`dbsc:${sessionId}`);
      kv.delete(`dbsc-spent:refresh:${sessionId}`);
      kv.delete(`dbsc-spent:fresh-proof:${sessionId}`);
    },
  };
}

/** Better Auth's `secondaryStorage`, in process memory. */
function memorySecondaryStorage() {
  const memory = new Map<string, string>();
  return {
    get: (key: string) => memory.get(key) ?? null,
    set: (key: string, value: string) => void memory.set(key, value),
    delete: (key: string) => void memory.delete(key),
    getAndDelete: (key: string) => {
      const value = memory.get(key) ?? null;
      memory.delete(key);
      return value;
    },
    increment: (key: string) => {
      const next = Number(memory.get(key) ?? 0) + 1;
      memory.set(key, String(next));
      return next;
    },
  };
}

function tableNames(database: DatabaseSync) {
  const rows = database.prepare("select name from sqlite_master where type = 'table'").all();
  return (rows as { name: string }[]).map(({ name }) => name);
}

describe("freshProof", () => {
  it("makes a bound session prove itself again before a sensitive action", async () => {
    const { auth, clock } = await createTestAuth({ freshProof: { paths: ["/update-user"] } });
    const { browser, device } = await signUpAndBind(auth);
    clock.advance(1);

    const first = await browser.post("/update-user", { name: "New Name" });
    expect(first.status).toBe(403);
    expect((await first.json()).code).toBe("DBSC_FRESH_PROOF_REQUIRED");
    expect(browser.cookies.has(BOUND_COOKIE)).toBe(false);
    const freshProof = browser.cookies.get(FRESH_PROOF_COOKIE);
    expect(freshProof).toBeTypeOf("string");

    // Chrome sees the bound cookie gone, refreshes with its key, then retries.
    clock.advance(1);
    expect((await refreshLikeChrome(browser, device)).status).toBe(200);
    expect((await browser.post("/update-user", { name: "New Name" })).status).toBe(200);

    // The answered challenge is spent, even if a copy of it is sent again.
    browser.cookies.set(FRESH_PROOF_COOKIE, freshProof!);
    expect((await browser.post("/update-user", { name: "Again" })).status).toBe(403);
  });

  it("is not answered by a bound cookie from before the challenge", async () => {
    const { auth, clock } = await createTestAuth({ freshProof: { paths: ["/update-user"] } });
    const { browser } = await signUpAndBind(auth);
    const copiedBound = browser.cookies.get(BOUND_COOKIE)!;
    clock.advance(1);
    await browser.post("/update-user", { name: "x" });

    browser.cookies.set(BOUND_COOKIE, copiedBound);
    expect((await browser.post("/update-user", { name: "x" })).status).toBe(403);
  });

  it("is not answered by a copied cookie minted on a server whose clock runs ahead", async () => {
    const { auth, clock } = await createTestAuth({ freshProof: { paths: ["/update-user"] } });
    const { browser, device } = await signUpAndBind(auth);
    // An instance 10 s ahead renews the bound cookie; the next request lands on one that isn't.
    clock.advance(10);
    expect((await refreshLikeChrome(browser, device)).status).toBe(200);
    clock.advance(-10);
    const copiedBound = browser.cookies.get(BOUND_COOKIE)!;
    expect((await browser.post("/update-user", { name: "x" })).status).toBe(403);

    // The thief ignores the response that deletes the bound cookie.
    browser.cookies.set(BOUND_COOKIE, copiedBound);
    expect((await browser.post("/update-user", { name: "x" })).status).toBe(403);
  });

  it("lets plain sessions through", async () => {
    const { auth } = await createTestAuth({ freshProof: { paths: ["/update-user"] } });
    const browser = new Browser(auth);
    await browser.signUp();
    expect((await browser.post("/update-user", { name: "x" })).status).toBe(200);
  });

  it("works for your own routes through auth.api.requireFreshProof", async () => {
    const { auth, clock } = await createTestAuth();
    const call = (cookie: string) =>
      auth.api.requireFreshProof({
        headers: new Headers({ cookie }),
        body: { action: "delete-account" },
        returnHeaders: true,
      });

    expect((await call("")).response.state).toBe("no-session");
    const plain = new Browser(auth);
    await plain.signUp();
    expect((await call(plain.cookieHeader)).response.state).toBe("unbound");

    const { browser, device } = await signUpAndBind(auth);
    clock.advance(1);
    const challenged = await call(browser.cookieHeader);
    expect(challenged.response.state).toBe("challenge");
    const freshProof = challenged.headers
      .getSetCookie()
      .find((line) => line.startsWith(`${FRESH_PROOF_COOKIE}=`))!;
    browser.cookies.set(
      FRESH_PROOF_COOKIE,
      freshProof.split(";")[0]!.slice(FRESH_PROOF_COOKIE.length + 1),
    );

    clock.advance(1);
    await refreshLikeChrome(browser, device);
    expect((await call(browser.cookieHeader)).response.state).toBe("answered");
  });

  it("puts a refusal's cookies on the error auth.api throws, for a server action to send", async () => {
    // The refusal skips the after hooks where nextCookies() copies Set-Cookie, so the
    // README's server action sends error.headers through the framework itself.
    const { auth, clock } = await createTestAuth({ freshProof: { paths: ["/update-user"] } });
    const { browser, device } = await signUpAndBind(auth);
    clock.advance(1);
    const action = async () => {
      try {
        const headers = new Headers({ cookie: browser.cookieHeader });
        await auth.api.updateUser({ headers, body: { name: "x" } });
        return "ok";
      } catch (error) {
        if (!(error instanceof APIError)) throw error;
        for (const line of new Headers(error.headers).getSetCookie()) {
          for (const [name, { value, "max-age": maxAge }] of parseSetCookieHeader(line)) {
            if (maxAge === 0) browser.cookies.delete(name);
            else browser.cookies.set(name, value);
          }
        }
        return error.body?.code;
      }
    };

    expect(await action()).toBe("DBSC_FRESH_PROOF_REQUIRED");
    expect(browser.cookies.has(BOUND_COOKIE)).toBe(false);
    expect(browser.cookies.has(FRESH_PROOF_COOKIE)).toBe(true);
    clock.advance(1);
    await refreshLikeChrome(browser, device);
    expect(await action()).toBe("ok");
  });

  it("is not reachable over HTTP", async () => {
    const { auth } = await createTestAuth();
    const response = await new Browser(auth).post("/dbsc/require-fresh-proof", { action: "x" });
    expect(response.status).toBe(404);
  });

  it("sends a navigation back to itself instead of answering it with JSON", async () => {
    const { auth, clock } = await createTestAuth({
      freshProof: { paths: ["/list-sessions", "/update-user"] },
    });
    const { browser, device } = await signUpAndBind(auth);
    clock.advance(1);
    const navigate = { "sec-fetch-mode": "navigate" };

    const first = await browser.fetch("/list-sessions?from=menu", { headers: navigate });
    expect(first.status).toBe(307);
    expect(first.headers.get("location")).toBe("/api/auth/list-sessions?from=menu");
    expect(browser.cookies.has(BOUND_COOKIE)).toBe(false);
    expect(browser.cookies.get(FRESH_PROOF_COOKIE)).toBeTypeOf("string");

    // Chrome holds the redirected request, refreshes with its key, then follows it.
    clock.advance(1);
    await refreshLikeChrome(browser, device);
    const followed = await browser.fetch("/list-sessions?from=menu", { headers: navigate });
    expect(followed.status).toBe(200);

    // A fetch from a page still gets the JSON refusal it can act on.
    clock.advance(1);
    const fetched = await browser.post("/update-user", { name: "x" });
    expect(fetched.status).toBe(403);
    expect((await fetched.json()).code).toBe("DBSC_FRESH_PROOF_REQUIRED");

    // A form post keeps its method and body through a 307.
    const { browser: other } = await signUpAndBind(auth);
    clock.advance(1);
    const form = await other.fetch("/update-user", {
      method: "POST",
      headers: { ...navigate, origin: ORIGIN, "content-type": "application/json" },
      body: JSON.stringify({ name: "From A Form" }),
    });
    expect(form.status).toBe(307);
    expect(form.headers.get("location")).toBe("/api/auth/update-user");
  });

  it("does not challenge an endpoint that an answered one runs inside its own request", async () => {
    // The OAuth provider's consent and continue endpoints re-enter `/oauth2/authorize`
    // through the hook pipeline with the same request. This plugin does the same.
    const inner = createAuthEndpoint(
      "/inner",
      { method: "POST", use: [sessionMiddleware] },
      (ctx) => ctx.json({ inner: true }),
    );
    const outer = createAuthEndpoint(
      "/outer",
      { method: "POST", use: [sessionMiddleware] },
      async (ctx) =>
        dispatchAuthEndpoint(inner, {
          ...ctx,
          asResponse: false,
          returnHeaders: false,
          returnStatus: false,
        } as never),
    );
    const nesting = { id: "nesting", endpoints: { inner, outer } } satisfies BetterAuthPlugin;
    const { auth, clock } = await createTestAuth(
      { freshProof: { paths: ["/outer", "/inner"] } },
      { plugins: [nesting] },
    );
    const { browser, device } = await signUpAndBind(auth);
    clock.advance(1);

    expect((await browser.post("/outer", {})).status).toBe(403);
    clock.advance(1);
    await refreshLikeChrome(browser, device);
    const answered = await browser.post("/outer", {});
    expect(answered.status).toBe(200);
    expect(await answered.json()).toEqual({ inner: true });

    // Called on its own, the inner endpoint still needs its own proof.
    clock.advance(1);
    expect((await browser.post("/inner", {})).status).toBe(403);
  });

  // With `allowPasswordless`, a user without a password needs only the session to read the
  // TOTP secret and to finish an enrollment, which replaces the session with one offered DBSC.
  it("keeps a copied pair of cookies from finishing a TOTP enrollment, with the README's paths", async () => {
    let token = "";
    const sendMagicLink = async (data: { token: string }) => void (token = data.token);
    // The README's example, with the paths it says to add for `twoFactor()`.
    const { auth, clock } = await createTestAuth(
      {
        freshProof: {
          paths: {
            "/change-email": {},
            "/passkey/add-passkey": {},
            "/delete-user": { unbound: "deny" },
            "/two-factor/enable": {},
            "/two-factor/disable": {},
            "/two-factor/verify-totp": {},
          },
          unbound: "fresh-session",
          expiresIn: 60,
        },
      },
      { plugins: [magicLink({ sendMagicLink }), twoFactor({ allowPasswordless: true })] },
    );
    const owner = new Browser(auth);
    await owner.post("/sign-in/magic-link", { email: "owner@example.com" });
    const signedIn = await owner.fetch(`/magic-link/verify?token=${token}`);
    const device = await Device.create();
    const offered = challengeFrom(signedIn.headers.get("secure-session-registration"));
    expect((await owner.register(await device.registrationProof(offered))).status).toBe(200);
    clock.advance(1);
    expect((await owner.post("/two-factor/enable", { method: "totp" })).status).toBe(403);
    clock.advance(1);
    await refreshLikeChrome(owner, device);
    const enabled = await owner.post("/two-factor/enable", { method: "totp" });
    expect(enabled.status).toBe(200);
    const { totpURI } = await enabled.json();

    const thief = new Browser(auth);
    const copyCookies = () => {
      for (const name of [SESSION_COOKIE, BOUND_COOKIE])
        thief.cookies.set(name, owner.cookies.get(name)!);
    };
    copyCookies();
    const read = await thief.post("/two-factor/get-totp-uri", {});
    const code = totpCode((await read.json()).totpURI);
    const refused = await thief.post("/two-factor/verify-totp", { code });
    expect(refused.status).toBe(403);
    expect((await refused.json()).code).toBe("DBSC_FRESH_PROOF_REQUIRED");
    // The thief ignores the response that deletes the bound cookie.
    copyCookies();
    expect((await thief.post("/two-factor/verify-totp", { code })).status).toBe(403);
    expect((await owner.getSession())?.user.twoFactorEnabled).toBe(false);

    // The owner finishes the enrollment through the retry, and its new session binds.
    clock.advance(1);
    expect((await owner.post("/two-factor/verify-totp", { code: totpCode(totpURI) })).status).toBe(
      403,
    );
    clock.advance(1);
    await refreshLikeChrome(owner, device);
    const enrolled = await owner.post("/two-factor/verify-totp", { code: totpCode(totpURI) });
    expect(enrolled.status).toBe(200);
    await bindFrom(owner, enrolled);
    expect(await owner.status()).toBe("bound");
    expect((await owner.getSession())?.user.twoFactorEnabled).toBe(true);

    // A second-factor sign-in carries no session, so its verify-totp needs no proof.
    const email = `user-${crypto.randomUUID()}@example.com`;
    const user = new Browser(auth);
    await user.signUp(email);
    const body = { password: "correct-horse-battery", method: "totp" };
    const { totpURI: secret } = await (await user.post("/two-factor/enable", body)).json();
    expect((await user.post("/two-factor/verify-totp", { code: totpCode(secret) })).status).toBe(
      200,
    );
    user.cookies.clear();
    expect((await (await user.signIn(email)).json()).twoFactorRedirect).toBe(true);
    const secondFactor = await user.post("/two-factor/verify-totp", { code: totpCode(secret) });
    expect(secondFactor.status).toBe(200);
    await bindFrom(user, secondFactor);
    expect(await user.status()).toBe("bound");
  });
});

describe("freshProof unbound policies", () => {
  it("denies plain sessions on paths that need a device-bound session", async () => {
    const { auth, clock } = await createTestAuth({
      freshProof: { paths: { "/update-user": { unbound: "deny" }, "/change-email": {} } },
    });
    const plain = new Browser(auth);
    await plain.signUp();
    const denied = await plain.post("/update-user", { name: "x" });
    expect(denied.status).toBe(403);
    expect((await denied.json()).code).toBe("DBSC_BINDING_REQUIRED");

    // A bound session gets there with a fresh proof.
    const { browser, device } = await signUpAndBind(auth);
    clock.advance(1);
    expect((await browser.post("/update-user", { name: "x" })).status).toBe(403);
    clock.advance(1);
    await refreshLikeChrome(browser, device);
    expect((await browser.post("/update-user", { name: "x" })).status).toBe(200);
  });

  it("asks plain sessions to be recent under fresh-session", async () => {
    const { auth, clock } = await createTestAuth(
      { freshProof: { paths: ["/update-user"], unbound: "fresh-session" } },
      { session: { freshAge: 60 } },
    );
    const plain = new Browser(auth);
    await plain.signUp();
    // Better Auth stamps `createdAt` with real time, not this clock, which stopped before
    // sign-up. Start the clock there so a slow sign-up can't keep the session fresh.
    clock.ms = new Date((await plain.getSession())!.session.createdAt as string).getTime();
    expect((await plain.post("/update-user", { name: "x" })).status).toBe(200);
    clock.advance(61);
    const stale = await plain.post("/update-user", { name: "x" });
    expect(stale.status).toBe(403);
    expect((await stale.json()).code).toBe("SESSION_NOT_FRESH");
  });

  it("checks both the cookie and the bearer session, whichever the endpoint reads", async () => {
    const { auth, database } = await createTestAuth(
      { freshProof: { paths: ["/update-user"], unbound: "fresh-session" } },
      { session: { freshAge: 60 }, plugins: [bearer()] },
    );
    const stale = new Browser(auth);
    await stale.signUp();
    const staleToken = decodeURIComponent(stale.cookies.get("better-auth.session_token")!);
    database
      .prepare('update "session" set "createdAt" = ? where "token" = ?')
      .run(new Date(Date.now() - 3_600_000).toISOString(), staleToken.split(".")[0]!);
    const fresh = new Browser(auth);
    await fresh.signUp();
    const response = await fresh.fetch("/update-user", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: ORIGIN,
        authorization: `Bearer ${staleToken}`,
      },
      body: JSON.stringify({ name: "x" }),
    });
    expect(response.status).toBe(403);
    expect((await response.json()).code).toBe("SESSION_NOT_FRESH");
  });
});

/**
 * Stands in for `apiKey({ enableSessionForAPIKeys: true })` from `@better-auth/api-key`,
 * which isn't a dependency here. Its before hook (1.7.27, `dist/index.mjs` lines 2348–2428)
 * reads only the API key header, never a cookie, and puts a session built from the key on
 * `ctx.context.session`: the key as its token, the key's id as its id, and the request time
 * as `createdAt`. No session row stands behind it. It also calls `markSessionOutsideStore`,
 * which none of the endpoints tested here read. `keys` maps a key to its id and user.
 */
function apiKeySessions(keys: Map<string, { id: string; userId: string }>) {
  return {
    id: "api-key-sessions",
    hooks: {
      before: [
        {
          matcher: (ctx) => !!ctx.headers?.get("x-api-key"),
          handler: createAuthMiddleware(async (ctx) => {
            const key = ctx.headers!.get("x-api-key")!;
            const apiKey = keys.get(key);
            const user = apiKey && (await ctx.context.internalAdapter.findUserById(apiKey.userId));
            if (!apiKey || !user) throw new APIError("UNAUTHORIZED");
            const session = {
              user,
              session: {
                id: apiKey.id,
                token: key,
                userId: apiKey.userId,
                userAgent: ctx.request?.headers.get("user-agent") ?? null,
                ipAddress: null,
                createdAt: new Date(),
                updatedAt: new Date(),
                expiresAt: new Date(Date.now() + 604_800_000),
              },
            };
            ctx.context.session = session;
            if (ctx.path === "/get-session") return session;
            return { context: ctx };
          }),
        },
      ],
    },
  } satisfies BetterAuthPlugin;
}

describe("sessions other plugins build", () => {
  /** `apiKeySessions()` listed before `dbsc()`, as the README advises. */
  async function withApiKeys(pluginOptions: DbscOptions, extra: Partial<BetterAuthOptions> = {}) {
    const keys = new Map<string, { id: string; userId: string }>();
    const created = await createTestAuth(
      pluginOptions,
      { ...extra, plugins: [apiKeySessions(keys)] },
      { dbscLast: true },
    );
    /** A new API key for the browser's user, and the id its session gets. */
    const keyFor = async (browser: Browser) => {
      const key = `key-${crypto.randomUUID()}`;
      const apiKey = { id: `id-${key}`, userId: String((await browser.getSession())!.user.id) };
      keys.set(key, apiKey);
      return { key, ...apiKey };
    };
    /** `/update-user` with only the API key, from a browser holding no cookies. */
    const updateWith = (key: string, name: string) =>
      new Browser(created.auth).fetch("/update-user", {
        method: "POST",
        headers: { "content-type": "application/json", origin: ORIGIN, "x-api-key": key },
        body: JSON.stringify({ name }),
      });
    return { ...created, keyFor, updateWith };
  }

  it("denies a session apiKey() builds on paths that need a device-bound session", async () => {
    const events: DbscEvent[] = [];
    const { auth, clock, keyFor, updateWith } = await withApiKeys({
      freshProof: { paths: { "/update-user": { unbound: "deny" } } },
      onEvent: (event) => void events.push(event),
    });
    const plain = new Browser(auth);
    await plain.signUp();
    const plainKey = await keyFor(plain);
    const refused = await updateWith(plainKey.key, "via api key");
    expect(refused.status).toBe(403);
    expect((await refused.json()).code).toBe("DBSC_BINDING_REQUIRED");
    expect(events).toContainEqual({
      type: "unbound_refused",
      sessionId: plainKey.id,
      userId: plainKey.userId,
      action: "/update-user",
      policy: "deny",
    });
    expect((await plain.getSession())?.user.name).toBe("Test User");

    // A bound user's key is still a credential nothing binds.
    const { browser, device } = await signUpAndBind(auth);
    const boundKey = await keyFor(browser);
    expect((await updateWith(boundKey.key, "via api key")).status).toBe(403);
    // Next to the bound browser's cookies, the endpoint would act as the key's session.
    const both = await browser.fetch("/update-user", {
      method: "POST",
      headers: { "content-type": "application/json", origin: ORIGIN, "x-api-key": boundKey.key },
      body: JSON.stringify({ name: "via api key" }),
    });
    expect(both.status).toBe(403);
    expect((await both.json()).code).toBe("DBSC_BINDING_REQUIRED");

    // The bound browser on its own still gets there with a fresh proof.
    clock.advance(1);
    const challenged = await browser.post("/update-user", { name: "Owner" });
    expect((await challenged.json()).code).toBe("DBSC_FRESH_PROOF_REQUIRED");
    clock.advance(1);
    await refreshLikeChrome(browser, device);
    expect((await browser.post("/update-user", { name: "Owner" })).status).toBe(200);
    expect((await browser.getSession())?.user.name).toBe("Owner");

    // The status helpers read the session cookie and the bearer token only.
    const headers = new Headers({ "x-api-key": plainKey.key });
    expect((await auth.api.getDbscStatus({ headers })).state).toBe("no-session");
  });

  it("asks a session apiKey() builds to be recent under fresh-session", async () => {
    const { auth, clock, keyFor, updateWith } = await withApiKeys(
      { freshProof: { paths: ["/update-user"], unbound: "fresh-session" } },
      { session: { freshAge: 60 } },
    );
    const plain = new Browser(auth);
    await plain.signUp();
    const { key } = await keyFor(plain);
    // `apiKey()` dates its session to the request, so in an app it always passes, as it
    // passes Better Auth's own fresh-session check. The plugin's clock moved an hour past
    // that date shows the policy reads it.
    expect((await updateWith(key, "recent")).status).toBe(200);
    clock.advance(3600);
    const stale = await updateWith(key, "stale");
    expect(stale.status).toBe(403);
    expect((await stale.json()).code).toBe("SESSION_NOT_FRESH");
  });

  it("lets a session apiKey() builds through where unbound sessions are allowed", async () => {
    const { auth, keyFor, updateWith } = await withApiKeys({
      freshProof: { paths: { "/update-user": {} } },
    });
    const plain = new Browser(auth);
    await plain.signUp();
    const { key } = await keyFor(plain);
    expect((await updateWith(key, "via api key")).status).toBe(200);
    expect((await plain.getSession())?.user.name).toBe("via api key");
  });
});

describe("onEvent", () => {
  it("reports the lifecycle and theft signals without key material", async () => {
    const events: Record<string, unknown>[] = [];
    const { auth } = await createTestAuth({ onEvent: (event) => void events.push(event) });
    const { browser, device, register, registration } = await signUpAndBind(auth);
    const session = await browser.getSession();
    const ids = { sessionId: session?.session.id, userId: session?.user.id };
    const next = challengeFrom(register.headers.get("secure-session-challenge"));

    await browser.refresh();
    await browser.refresh(await (await Device.create()).refreshProof(next));
    await browser.refresh(await device.refreshProof(next));
    browser.cookies.delete(BOUND_COOKIE);
    await browser.getSession();
    await browser.refresh(undefined, '"another-app"');

    expect(events).toEqual([
      { type: "registered", ...ids },
      { type: "refresh_challenged", ...ids, reason: "missing_proof" },
      { type: "proof_rejected", ...ids, reason: "INVALID_SIGNATURE" },
      { type: "refreshed", ...ids },
      { type: "credential_missing", ...ids, via: "cookie" },
      { type: "terminated", reason: "other_identifier" },
    ]);
    const serialized = JSON.stringify(events);
    const sessionToken = decodeURIComponent(
      browser.cookies.get("better-auth.session_token")!,
    ).split(".")[0]!;
    for (const secret of [sessionToken, registration, next, device.publicJwk.x!]) {
      expect(serialized).not.toContain(secret);
    }
  });

  it("never changes a response when the handler throws", async () => {
    const { auth } = await createTestAuth({
      onEvent: () => {
        throw new Error("telemetry is down");
      },
    });
    const { register } = await signUpAndBind(auth);
    expect(register.status).toBe(200);
  });

  it("passes the request that caused each event, for an audit log", async () => {
    const seen: { type: string; path?: string; userAgent?: string | null }[] = [];
    const { auth } = await createTestAuth({
      onEvent: (event, ctx) =>
        void seen.push({
          type: event.type,
          path: ctx?.path,
          userAgent: ctx?.headers?.get("user-agent"),
        }),
    });
    const { browser } = await signUpAndBind(auth);
    const thief = new Browser(auth);
    thief.cookies.set(SESSION_COOKIE, browser.cookies.get(SESSION_COOKIE)!);
    await thief.fetch("/get-session", { headers: { "user-agent": "curl/8.7.1" } });

    expect(seen).toEqual([
      { type: "registered", path: "/dbsc/register", userAgent: null },
      { type: "credential_missing", path: "/get-session", userAgent: "curl/8.7.1" },
    ]);
  });

  it("reports released when a bound session ends, and nothing for a plain one", async () => {
    const events: { event: DbscEvent; path: string | undefined }[] = [];
    const { auth } = await createTestAuth({
      onEvent: (event, ctx) => void events.push({ event, path: ctx?.path }),
    });
    const released = () => events.filter(({ event }) => event.type === "released");

    const signedOut = await signUpAndBind(auth);
    const signedOutSession = await signedOut.browser.getSession();
    await signedOut.browser.post("/sign-out", {});
    expect(released()).toEqual([
      {
        event: {
          type: "released",
          sessionId: signedOutSession!.session.id,
          userId: signedOutSession!.user.id,
        },
        path: "/sign-out",
      },
    ]);

    const revoked = await signUpAndBind(auth);
    const revokedSession = await revoked.browser.getSession();
    await revoked.browser.post("/revoke-sessions", {});
    expect(released().at(-1)).toEqual({
      event: {
        type: "released",
        sessionId: revokedSession!.session.id,
        userId: revokedSession!.user.id,
      },
      path: "/revoke-sessions",
    });

    const plain = new Browser(auth);
    await plain.signUp();
    await plain.post("/sign-out", {});
    expect(released()).toHaveLength(2);
  });

  // Better Auth 1.7.8 and later delete these sessions inside a transaction, which holds the
  // in-memory SQLite database's one connection until it commits.
  const transactionalDeletes: Record<
    string,
    {
      options: (inbox: string[]) => Partial<BetterAuthOptions>;
      run: (user: {
        owner: Browser;
        guest: Browser;
        email: string;
        inbox: string[];
      }) => Promise<Response>;
    }
  > = {
    "/change-password": {
      options: () => cheapPasswords,
      run: ({ owner }) =>
        owner.post("/change-password", {
          currentPassword: "correct-horse-battery",
          newPassword: "another-horse-battery",
          revokeOtherSessions: true,
        }),
    },
    "/reset-password": {
      options: (inbox) => ({
        emailAndPassword: {
          ...cheapPasswords.emailAndPassword,
          revokeSessionsOnPasswordReset: true,
          sendResetPassword: async ({ token }) => void inbox.push(token),
        },
      }),
      run: async ({ guest, email, inbox }) => {
        expect((await guest.post("/request-password-reset", { email })).status).toBe(200);
        return guest.post("/reset-password", {
          token: inbox.at(-1),
          newPassword: "another-horse-battery",
        });
      },
    },
    "/email-otp/reset-password": {
      options: (inbox) => ({
        emailAndPassword: {
          ...cheapPasswords.emailAndPassword,
          revokeSessionsOnPasswordReset: true,
        },
        plugins: [emailOTP({ sendVerificationOTP: async ({ otp }) => void inbox.push(otp) })],
      }),
      run: async ({ guest, email, inbox }) => {
        expect((await guest.post("/email-otp/request-password-reset", { email })).status).toBe(200);
        return guest.post("/email-otp/reset-password", {
          email,
          otp: inbox.at(-1),
          password: "another-horse-battery",
        });
      },
    },
  };

  it.each(Object.entries(transactionalDeletes))(
    "reports released once %s commits, for the bound session only",
    async (_, { options, run }) => {
      const inbox: string[] = [];
      const events: { event: DbscEvent; inTransaction: boolean }[] = [];
      const { auth, database } = await createTestAuth(
        { onEvent: (event) => void events.push({ event, inTransaction: database.isTransaction }) },
        options(inbox),
      );
      const email = `user-${crypto.randomUUID()}@example.com`;
      const { browser: owner } = await signUpAndBind(auth, { email });
      const bound = await owner.getSession();
      const plain = new Browser(auth);
      expect((await plain.signIn(email)).status).toBe(200);
      expect(await plain.status()).toBe("unbound");

      const response = await settled(run({ owner, guest: new Browser(auth), email, inbox }));
      expect(response.status).toBe(200);
      expect(await plain.getSession()).toBeNull();
      expect(events.filter(({ event }) => event.type === "released")).toEqual([
        {
          event: { type: "released", sessionId: bound!.session.id, userId: bound!.user.id },
          inTransaction: false,
        },
      ]);
    },
  );

  // A custom store that keeps the table, as the README's recipe builds it. Its `find` runs in
  // the delete hook inside the same transaction. Read through `ctx.adapter`, it would wait for
  // the connection the transaction holds, and this request and every later one would hang.
  it.each(Object.entries(transactionalDeletes))(
    "answers %s and later requests on a store built on createAdapterDbscStore",
    async (_, { options, run }) => {
      const inbox: string[] = [];
      const events: DbscEvent[] = [];
      const extra = options(inbox);
      const { auth } = await createTestAuth(
        {
          onEvent: (event) => void events.push(event),
          store: (ctx) => createAdapterDbscStore(ctx.adapter),
        },
        {
          ...extra,
          plugins: [
            ...(extra.plugins ?? []),
            { id: "dbsc-session-table", schema: structuredClone(dbscSchema) },
          ],
        },
      );
      const email = `user-${crypto.randomUUID()}@example.com`;
      const { browser: owner } = await signUpAndBind(auth, { email });
      const bound = await owner.getSession();

      const response = await settled(run({ owner, guest: new Browser(auth), email, inbox }));
      expect(response.status).toBe(200);
      expect((await settled(new Browser(auth).signUp())).status).toBe(200);
      expect(events.filter(({ type }) => type === "released")).toEqual([
        { type: "released", sessionId: bound!.session.id, userId: bound!.user.id },
      ]);
    },
  );

  it("reports nothing when the transaction that deleted a bound session rolls back", async () => {
    const events: DbscEvent[] = [];
    const { auth } = await createTestAuth(
      { onEvent: (event) => void events.push(event) },
      {
        ...cheapPasswords,
        // `/change-password` deletes the sessions, then writes the password, which fails.
        databaseHooks: {
          account: {
            update: {
              before: async () => {
                throw new APIError("BAD_REQUEST", { message: "Password changes are paused." });
              },
            },
          },
        },
      },
    );
    const { browser } = await signUpAndBind(auth);

    const refused = await settled(
      browser.post("/change-password", {
        currentPassword: "correct-horse-battery",
        newPassword: "another-horse-battery",
        revokeOtherSessions: true,
      }),
    );
    expect(refused.status).toBe(400);
    expect(await browser.status()).toBe("bound");
    expect(events.map(({ type }) => type)).toEqual(["registered"]);
  });

  it("keeps serving other users while a transaction deletes sessions", async () => {
    let enter!: () => void;
    const entered = new Promise<void>((resolve) => (enter = resolve));
    // Listed before dbsc(), so its delete hook runs first, inside the transaction.
    const signal: BetterAuthPlugin = {
      id: "signal",
      init: () => ({
        options: { databaseHooks: { session: { delete: { before: async () => enter() } } } },
      }),
    };
    const { auth } = await createTestAuth(
      { onEvent: () => {} },
      { ...cheapPasswords, plugins: [signal] },
      { dbscLast: true },
    );
    const owner = new Browser(auth);
    await owner.signUp();
    const other = new Browser(auth);
    await other.signUp();

    const changed = owner.post("/change-password", {
      currentPassword: "correct-horse-battery",
      newPassword: "another-horse-battery",
      revokeOtherSessions: true,
    });
    await settled(entered);
    expect((await settled(other.getSession()))?.user).toBeDefined();
    expect((await settled(changed)).status).toBe(200);
  });

  it("reports released with a null ctx when a session ends outside a request", async () => {
    const events: { event: DbscEvent; ctx: unknown }[] = [];
    const { auth } = await createTestAuth({
      onEvent: (event, ctx) => void events.push({ event, ctx }),
    });
    const { browser } = await signUpAndBind(auth);
    const session = await browser.getSession();
    const context = await auth.$context;
    await context.internalAdapter.deleteSession(session!.session.token as string);
    expect(events.at(-1)).toEqual({
      event: { type: "released", sessionId: session!.session.id, userId: session!.user.id },
      ctx: null,
    });
  });
});

describe("threat model", () => {
  it("writes nothing when it hands out a challenge (D1: challenge flood)", async () => {
    const { auth, database } = await createTestAuth();
    const { browser } = await signUpAndBind(auth);
    const snapshot = () => JSON.stringify(database.prepare('select * from "dbscSession"').all());
    const verifications = () =>
      (database.prepare('select count(*) as n from "verification"').get() as { n: number }).n;
    const before = snapshot();
    for (let i = 0; i < 5; i++) expect((await browser.refresh()).status).toBe(403);
    expect(snapshot()).toBe(before);
    expect(verifications()).toBe(0);
  });

  it("does not let garbage proofs spend a challenge (D2: lockout by replay)", async () => {
    const { auth } = await createTestAuth();
    const { browser, device, register } = await signUpAndBind(auth);
    const challenge = challengeFrom(register.headers.get("secure-session-challenge"));
    for (const garbage of [
      "a.b.c",
      `${challenge}.x.y`,
      await (await Device.create()).refreshProof(challenge),
    ]) {
      expect((await browser.refresh(garbage)).status).toBe(403);
    }
    expect((await browser.refresh(await device.refreshProof(challenge))).status).toBe(200);
  });
});

describe("rateLimit", () => {
  type Auth = Awaited<ReturnType<typeof createTestAuth>>["auth"];
  type Storage = "memory" | "database" | "secondary-storage" | "custom";

  /** Better Auth's limiter, on, keeping its counts in `storage`. */
  const limiter = (storage: Storage): Partial<BetterAuthOptions> => {
    if (storage === "memory" || storage === "database")
      return { rateLimit: { enabled: true, storage } };
    const counts = new Map<string, number>();
    const increment = (key: string) => {
      counts.set(key, (counts.get(key) ?? 0) + 1);
      return counts.get(key)!;
    };
    if (storage === "custom") {
      const consume = async (key: string, rule: { max: number }) =>
        increment(key) <= rule.max
          ? { allowed: true, retryAfter: null }
          : { allowed: false, retryAfter: 7 };
      return { rateLimit: { enabled: true, customStorage: { consume } } };
    }
    const values = new Map<string, string>();
    return {
      rateLimit: { enabled: true, storage },
      session: { storeSessionInDatabase: true },
      secondaryStorage: {
        get: (key) => values.get(key) ?? null,
        set: (key, value) => void values.set(key, value),
        delete: (key) => void values.delete(key),
        getAndDelete: (key) => {
          const value = values.get(key) ?? null;
          values.delete(key);
          return value;
        },
        increment,
      },
    };
  };

  // Better Auth's memory limiter is shared by the whole process, so each test has its own address.
  let lastOctet = 0;
  const newAddress = () => `198.51.100.${++lastOctet}`;

  /** Sends every request from `address`, like a browser behind an office's NAT. */
  const behind = (browser: Browser, address: string) => {
    const send = browser.send.bind(browser);
    browser.send = (request, handler) => {
      const headers = new Headers(request.headers);
      headers.set("x-forwarded-for", address);
      return send(new Request(request, { headers }), handler);
    };
    return browser;
  };

  /** `signUpAndBind`, from `address`. */
  const bindFrom = async (auth: Auth, address = newAddress()) => {
    const browser = behind(new Browser(auth), address);
    const device = await Device.create();
    const signUp = await browser.signUp();
    const registration = challengeFrom(signUp.headers.get("secure-session-registration"));
    const register = await browser.register(await device.registrationProof(registration));
    return { browser, device, registration, register };
  };

  /** Requests with no session and no valid proof, `times` to each DBSC path. */
  const flood = async (auth: Auth, times: number, headers: Record<string, string> = {}) => {
    const statuses = new Set<number>();
    for (const path of ["/dbsc/refresh", "/dbsc/register"]) {
      for (let i = 0; i < times; i++) {
        const request = new Request(`${BASE}${path}`, {
          method: "POST",
          headers: {
            ...headers,
            cookie: `${SESSION_COOKIE}=forged.c2lnbmF0dXJl`,
            "sec-secure-session-id": '"better-auth"',
            "secure-session-response": "a.b.c",
          },
        });
        statuses.add((await auth.handler(request)).status);
      }
    }
    return statuses;
  };

  it.each(["memory", "database", "secondary-storage", "custom"] as const)(
    "does not let a flood from the browser's address refuse its refresh or registration (%s)",
    async (storage) => {
      const { auth, database } = await createTestAuth({ rateLimit: { max: 5 } }, limiter(storage));
      const address = newAddress();
      const { browser, device } = await bindFrom(auth, address);

      const reads = vi.spyOn(database, "prepare");
      // Past the session budget, and past Better Auth's default of 100 per 10 seconds.
      const statuses = await flood(auth, 120, { "x-forwarded-for": address });
      const flooded = reads.mock.calls.length;
      reads.mockRestore();

      browser.cookies.delete(BOUND_COOKIE);
      const challenged = await browser.refresh();
      expect(challenged.status).toBe(403);
      const challenge = challengeFrom(challenged.headers.get("secure-session-challenge"));
      expect((await browser.refresh(await device.refreshProof(challenge))).status).toBe(200);
      expect(await browser.status()).toBe("bound");
      const { browser: next, register } = await bindFrom(auth, address);
      expect(register.status).toBe(200);
      expect(await next.status()).toBe("bound");
      // None of the flood was refused, and none of it read the database.
      expect(statuses).toEqual(new Set([200, 401]));
      expect(flooded).toBe(0);
    },
  );

  it("does not let requests without a usable client address refuse a browser in production", async () => {
    // In production Better Auth puts every request without a usable `x-forwarded-for` (none, or
    // two entries without `trustedProxies`) in one bucket per path. Under Vitest that bucket is
    // `127.0.0.1`, so this runs in a production process of its own.
    const script = `
      import { BASE, BOUND_COOKIE, Browser, challengeFrom, createTestAuth, signUpAndBind } from "./test/helpers.ts";
      const { auth } = await createTestAuth({ rateLimit: { max: 5 } }, { rateLimit: { enabled: true } });
      const { browser, device } = await signUpAndBind(auth);
      for (const path of ["/dbsc/refresh", "/dbsc/register"])
        for (const headers of [{}, { "x-forwarded-for": "192.0.2.1, 192.0.2.2" }])
          for (let i = 0; i < 60; i++)
            await auth.handler(new Request(BASE + path, { method: "POST", headers }));
      browser.cookies.delete(BOUND_COOKIE);
      const challenged = await browser.refresh();
      const header = challenged.headers.get("secure-session-challenge");
      const refresh = header
        ? (await browser.refresh(await device.refreshProof(challengeFrom(header)))).status
        : challenged.status;
      const next = new Browser(auth);
      const signUp = await next.signUp();
      const proof = await device.registrationProof(challengeFrom(signUp.headers.get("secure-session-registration")));
      const register = (await next.register(proof)).status;
      console.log(JSON.stringify({ env: process.env.NODE_ENV, refresh, register, state: await next.status() }));
    `;
    const env: NodeJS.ProcessEnv = { ...process.env, NODE_ENV: "production" };
    delete env.TEST;
    const { stdout } = await promisify(execFile)(
      process.execPath,
      ["--experimental-transform-types", "--no-warnings", "--input-type=module", "-e", script],
      { cwd: fileURLToPath(new URL("..", import.meta.url)), env },
    );
    expect(JSON.parse(stdout)).toEqual({
      env: "production",
      refresh: 200,
      register: 200,
      state: "bound",
    });
  });

  it.each(["memory", "database"] as const)(
    "refuses a session over its own budget with 429, and spends nothing (%s)",
    async (storage) => {
      const events: DbscEvent[] = [];
      const { auth, clock } = await createTestAuth(
        { rateLimit: { window: 60, max: 2 }, onEvent: (event) => void events.push(event) },
        limiter(storage),
      );
      const { browser, device, registration, register } = await bindFrom(auth);

      // Two tabs refreshing at once count as two: one spends the proof, the other is asked again.
      clock.advance(1);
      const proof = await device.refreshProof(
        challengeFrom(register.headers.get("secure-session-challenge")),
      );
      const tabs = await Promise.all([browser.refresh(proof), browser.refresh(proof)]);
      expect(tabs.map((response) => response.status).sort()).toEqual([200, 403]);
      const challenge = challengeFrom(tabs[0]!.headers.get("secure-session-challenge"));

      clock.advance(1);
      events.length = 0;
      const over = await device.refreshProof(challenge);
      const refused = await browser.refresh(over);
      expect(refused.status).toBe(429);
      expect(await refused.json()).toMatchObject({ code: "DBSC_RATE_LIMITED" });
      expect(refused.headers.get("x-retry-after")).toBe("59");
      expect(refused.headers.getSetCookie()).toEqual([]);
      // The proof was never checked, so nothing is reported, and the bound cookie stays.
      expect(events).toEqual([]);
      expect(await browser.status()).toBe("bound");
      // A refresh without a proof counts against the other budget: the browser still gets a challenge.
      expect((await browser.refresh()).status).toBe(403);

      // Registration has its own budget: a lost answer is sent again until it runs out.
      const again = await device.registrationProof(registration);
      expect((await browser.register(again)).status).toBe(200);
      expect((await browser.register(again)).status).toBe(429);

      // The refused proof was never spent, so it refreshes once the window is over.
      clock.advance(59);
      expect((await browser.refresh(over)).status).toBe(200);
    },
  );

  it.each(["memory", "database", "secondary-storage", "custom"] as const)(
    "keeps each session's budget to itself (%s)",
    async (storage) => {
      const events: DbscEvent[] = [];
      const { auth } = await createTestAuth(
        { rateLimit: { max: 3 }, onEvent: (event) => void events.push(event) },
        limiter(storage),
      );
      const address = newAddress();
      const noisy = await bindFrom(auth, address);
      const owner = await bindFrom(auth, address);

      // One session sends proofs over its own challenge, signed by the wrong key: each counts.
      const challenge = challengeFrom(noisy.register.headers.get("secure-session-challenge"));
      const garbage = await (await Device.create()).refreshProof(challenge);
      const statuses = [];
      for (let i = 0; i < 5; i++) statuses.push((await noisy.browser.refresh(garbage)).status);
      expect(statuses).toEqual([403, 403, 403, 429, 429]);
      expect(events.filter((event) => event.type === "proof_rejected")).toHaveLength(3);

      owner.browser.cookies.delete(BOUND_COOKIE);
      const challenged = await owner.browser.refresh();
      expect(challenged.status).toBe(403);
      const proof = await owner.device.refreshProof(
        challengeFrom(challenged.headers.get("secure-session-challenge")),
      );
      expect((await owner.browser.refresh(proof)).status).toBe(200);
    },
  );

  /** A refresh as Chrome sends it without a challenge, and a registration whose proof names none. */
  const NO_PROOF = { "sec-secure-session-id": '"better-auth"' };
  const NO_CHALLENGE = { "secure-session-response": "a.b.c" };

  /** Statuses of `times` POSTs to `path` from `browser`. */
  const repeat = async (
    browser: Browser,
    path: string,
    headers: Record<string, string>,
    times: number,
  ) => {
    const statuses = [];
    for (let i = 0; i < times; i++)
      statuses.push((await browser.fetch(path, { method: "POST", headers })).status);
    return statuses;
  };

  it.each(["memory", "database", "secondary-storage", "custom"] as const)(
    "counts requests without a valid challenge against a budget of their own, and refuses them before reading what they skip (%s)",
    async (storage) => {
      const events: DbscEvent[] = [];
      const { auth, database } = await createTestAuth(
        { rateLimit: { max: 3 }, onEvent: (event) => void events.push(event) },
        limiter(storage),
      );
      // The sender's own session, never bound, sending no challenge.
      const browser = behind(new Browser(auth), newAddress());
      await browser.signUp();
      expect(await repeat(browser, "/dbsc/refresh", NO_PROOF, 3)).toEqual([200, 200, 200]);
      expect(await repeat(browser, "/dbsc/register", NO_CHALLENGE, 3)).toEqual([400, 400, 400]);
      expect(events.map(({ type }) => type)).toEqual([
        ...Array<string>(3).fill("terminated"),
        ...Array<string>(3).fill("registration_refused"),
      ]);

      const reads = vi.spyOn(database, "prepare");
      const refused = await browser.fetch("/dbsc/refresh", { method: "POST", headers: NO_PROOF });
      const flood = [
        ...(await repeat(browser, "/dbsc/refresh", NO_PROOF, 50)),
        ...(await repeat(browser, "/dbsc/register", NO_CHALLENGE, 50)),
      ];
      const statements = reads.mock.calls.map(([sql]) => String(sql));
      reads.mockRestore();

      expect(refused.status).toBe(429);
      expect(await refused.json()).toMatchObject({ code: "DBSC_RATE_LIMITED" });
      expect(Number(refused.headers.get("x-retry-after"))).toBeGreaterThan(0);
      expect(new Set(flood)).toEqual(new Set([429]));
      // Past the budget a request reads its session, and not its binding, and sends no event.
      expect(statements.filter((sql) => sql.includes('"dbscSession"'))).toEqual([]);
      expect(events).toHaveLength(6);
    },
  );

  it.each(["memory", "database", "secondary-storage", "custom"] as const)(
    "never refuses a request whose challenge checks out for the requests a copied cookie sends without one (%s)",
    async (storage) => {
      const events: DbscEvent[] = [];
      const { auth } = await createTestAuth(
        { rateLimit: { max: 3 }, onEvent: (event) => void events.push(event) },
        limiter(storage),
      );
      const owner = await bindFrom(auth);
      // The session cookie alone, copied to another machine.
      const copy = behind(new Browser(auth), newAddress());
      copy.cookies.set(SESSION_COOKIE, owner.browser.cookies.get(SESSION_COOKIE)!);
      events.length = 0;
      expect(await repeat(copy, "/dbsc/refresh", NO_PROOF, 5)).toEqual([403, 403, 403, 429, 429]);
      expect(await repeat(copy, "/dbsc/register", NO_CHALLENGE, 5)).toEqual([
        400, 400, 400, 429, 429,
      ]);
      expect(events.map(({ type }) => type)).toEqual([
        ...Array<string>(3).fill("refresh_challenged"),
        ...Array<string>(3).fill("registration_refused"),
      ]);

      // The owner's browser signs the challenge from its last answer, and sends again a
      // registration whose answer was lost.
      owner.browser.cookies.delete(BOUND_COOKIE);
      const proof = await owner.device.refreshProof(
        challengeFrom(owner.register.headers.get("secure-session-challenge")),
      );
      expect((await owner.browser.refresh(proof)).status).toBe(200);
      const again = await owner.device.registrationProof(owner.registration);
      expect((await owner.browser.register(again)).status).toBe(200);
      expect(await owner.browser.status()).toBe("bound");

      // A refresh with no challenge, as after a restart, shares the copy's budget.
      owner.browser.cookies.delete(BOUND_COOKIE);
      expect((await owner.browser.refresh()).status).toBe(429);
    },
  );

  // A site that can set cookies for the auth host, such as a sibling subdomain, can plant its
  // own session cookie with `Path=/api/auth/dbsc/refresh`. Browsers send the cookie with the
  // longer path first, and only on refresh.
  it("charges the owner's refresh to a session cookie planted ahead of its own", async () => {
    const { auth } = await createTestAuth({ rateLimit: { max: 3 } }, limiter("memory"));
    const owner = await bindFrom(auth);
    /** A refresh from the owner's browser, with `planted` sent first. */
    const refreshUnder = (planted: Browser, headers: Record<string, string> = {}) => {
      const cookie = `${SESSION_COOKIE}=${planted.cookies.get(SESSION_COOKIE)}; ${owner.browser.cookieHeader}`;
      return owner.browser.fetch("/dbsc/refresh", {
        method: "POST",
        headers: { ...NO_PROOF, ...headers, cookie },
      });
    };

    // The planter uses up its own session's budget for requests without a challenge.
    const plain = behind(new Browser(auth), newAddress());
    await plain.signUp();
    expect(await repeat(plain, "/dbsc/refresh", NO_PROOF, 4)).toEqual([200, 200, 200, 429]);
    owner.browser.cookies.delete(BOUND_COOKIE);
    const refused = await refreshUnder(plain);
    expect(refused.status).toBe(429);
    expect(await refused.json()).toMatchObject({ code: "DBSC_RATE_LIMITED" });
    expect((await owner.browser.refresh()).status).toBe(403);
    // A refresh over the challenge kept from the last answer counts against the owner's session.
    const kept = await owner.device.refreshProof(
      challengeFrom(owner.register.headers.get("secure-session-challenge")),
    );
    expect((await refreshUnder(plain, { "secure-session-response": kept })).status).toBe(200);

    // A planted session bound to the planter's key gets the challenge, so the owner's proof
    // over it counts against the budget for valid challenges, which the planter used up.
    const bound = await bindFrom(auth);
    const own = await bound.device.refreshProof(
      challengeFrom(bound.register.headers.get("secure-session-challenge")),
    );
    const proofs = { ...NO_PROOF, "secure-session-response": own };
    expect(await repeat(bound.browser, "/dbsc/refresh", proofs, 4)).toEqual([200, 403, 403, 429]);
    owner.browser.cookies.delete(BOUND_COOKIE);
    const challenged = await refreshUnder(bound.browser);
    expect(challenged.status).toBe(403);
    const proof = await owner.device.refreshProof(
      challengeFrom(challenged.headers.get("secure-session-challenge")),
    );
    expect((await refreshUnder(bound.browser, { "secure-session-response": proof })).status).toBe(
      429,
    );
  });

  it.each(["memory", "database", "secondary-storage", "custom"] as const)(
    "lets a browser's own flows through, each sending at most one request without a valid challenge (%s)",
    async (storage) => {
      const { auth, clock } = await createTestAuth(
        { rateLimit: { window: 3600, max: 5 } },
        limiter(storage),
      );
      const { browser, device, registration, register } = await bindFrom(auth);

      // A registration whose answer was lost, sent again.
      const again = await device.registrationProof(registration);
      expect((await browser.register(again)).status).toBe(200);

      // Two tabs refresh at once over the challenge from the last answer.
      clock.advance(1);
      const proof = await device.refreshProof(
        challengeFrom(register.headers.get("secure-session-challenge")),
      );
      const tabs = await Promise.all([browser.refresh(proof), browser.refresh(proof)]);
      expect(tabs.map((response) => response.status).sort()).toEqual([200, 403]);

      // The 403-then-proof exchange of a browser that kept no challenge, as after a restart.
      clock.advance(1);
      browser.cookies.delete(BOUND_COOKIE);
      const refreshed = await refreshLikeChrome(browser, device);
      expect(refreshed.status).toBe(200);

      // A browser idle past the challenge's lifetime signs the one it kept, then the new one.
      clock.advance(301);
      const kept = challengeFrom(refreshed.headers.get("secure-session-challenge"));
      const stale = await browser.refresh(await device.refreshProof(kept));
      expect(stale.status).toBe(403);
      const next = challengeFrom(stale.headers.get("secure-session-challenge"));
      expect((await browser.refresh(await device.refreshProof(next))).status).toBe(200);
      expect(await browser.status()).toBe("bound");

      // Those sent two requests without a valid challenge, so three more fit in the budget.
      expect(await repeat(browser, "/dbsc/refresh", NO_PROOF, 4)).toEqual([403, 403, 403, 429]);
    },
  );

  it.each(["memory", "database"] as const)(
    "counts a challenge issued for a session the request doesn't refresh as no challenge (%s)",
    async (storage) => {
      const { auth } = await createTestAuth({ rateLimit: { max: 2 } }, limiter(storage));
      // A challenge for a session that has since ended...
      const ended = await bindFrom(auth);
      const endedCookie = ended.browser.cookies.get(SESSION_COOKIE)!;
      const proof = await ended.device.refreshProof(
        challengeFrom(ended.register.headers.get("secure-session-challenge")),
      );
      expect((await ended.browser.post("/sign-out", {})).status).toBe(200);

      // ...sent after the cookie of a live session, bound or not.
      const bound = await bindFrom(auth);
      const plain = behind(new Browser(auth), newAddress());
      await plain.signUp();
      for (const [browser, status] of [
        [bound.browser, 403],
        [plain, 200],
      ] as const) {
        const cookie = `${SESSION_COOKIE}=${browser.cookies.get(SESSION_COOKIE)}; ${SESSION_COOKIE}=${endedCookie}`;
        const headers = { ...NO_PROOF, "secure-session-response": proof, cookie };
        expect(await repeat(browser, "/dbsc/refresh", headers, 3)).toEqual([status, status, 429]);
      }
    },
  );

  it("never counts a bound admin's refresh while impersonating as one without a challenge", async () => {
    const { auth, database } = await createTestAuth(
      { rateLimit: { max: 2 } },
      { ...limiter("memory"), plugins: [admin()] },
    );
    const { browser, device } = await bindFrom(auth);
    const adminSession = await browser.getSession();
    database
      .prepare('update "user" set "role" = ? where "id" = ?')
      .run("admin", adminSession!.user.id as string);
    const target = behind(new Browser(auth), newAddress());
    await target.signUp();
    const userId = (await target.getSession())!.user.id;
    expect((await browser.post("/admin/impersonate-user", { userId })).status).toBe(200);

    // Refreshes without a proof count against the impersonation session, and get the admin's
    // challenge.
    browser.cookies.delete(BOUND_COOKIE);
    expect((await browser.refresh()).status).toBe(403);
    const challenged = await browser.refresh();
    expect(challenged.status).toBe(403);
    expect((await browser.refresh()).status).toBe(429);
    // The admin's key signs a challenge issued for the admin's own session.
    const proof = await device.refreshProof(
      challengeFrom(challenged.headers.get("secure-session-challenge")),
    );
    expect((await browser.refresh(proof)).status).toBe(200);
    expect((await browser.getSession())?.session.impersonatedBy).toBe(adminSession!.user.id);
  });

  it("leaves register and refresh unlimited when turned off", async () => {
    const { auth, clock } = await createTestAuth(
      { rateLimit: { enabled: false, max: 2 } },
      limiter("memory"),
    );
    const { browser, device, register } = await bindFrom(auth);
    let challenge = challengeFrom(register.headers.get("secure-session-challenge"));
    for (let i = 0; i < 4; i++) {
      clock.advance(1);
      const refreshed = await browser.refresh(await device.refreshProof(challenge));
      expect(refreshed.status).toBe(200);
      challenge = challengeFrom(refreshed.headers.get("secure-session-challenge"));
    }
    expect(await flood(auth, 120)).toEqual(new Set([200, 401]));
  });

  it("skips Better Auth's per-address limits on both paths, unless customRules names the path", async () => {
    const { auth } = await createTestAuth(
      {},
      {
        rateLimit: {
          enabled: true,
          storage: "database",
          window: 60,
          max: 1,
          customRules: {
            "/dbsc/*": { window: 60, max: 1 },
            "/dbsc/register": { window: 60, max: 1 },
          },
        },
      },
    );
    const statuses = async (path: string) => {
      const sent = [];
      for (let i = 0; i < 3; i++) {
        const request = new Request(`${BASE}${path}`, {
          method: "POST",
          headers: { "sec-secure-session-id": '"better-auth"' },
        });
        sent.push((await auth.handler(request)).status);
      }
      return sent;
    };
    expect(await statuses("/dbsc/refresh")).toEqual([200, 200, 200]);
    expect(await statuses("/dbsc/register")).toEqual([400, 429, 429]);
  });

  // Better Auth applies the first `customRules` entry that matches, and dbsc()'s come first.
  it("limits register and refresh by address only for an exact path in customRules, as Limits says", async () => {
    /** Statuses of three requests to `path`, each on its own instance, with `customRules`. */
    const statuses = async (
      customRules: NonNullable<BetterAuthOptions["rateLimit"]>["customRules"],
      path: string,
      method = "POST",
    ) => {
      const { auth } = await createTestAuth(
        {},
        { rateLimit: { enabled: true, storage: "database", customRules } },
      );
      const sent = [];
      for (let i = 0; i < 3; i++) {
        const headers = { "sec-secure-session-id": '"better-auth"' };
        sent.push((await auth.handler(new Request(`${BASE}${path}`, { method, headers }))).status);
      }
      return sent;
    };
    const wildcard = { "/dbsc/*": { window: 60, max: 1 } };
    expect(await statuses(wildcard, "/dbsc/get-status", "GET")).toEqual([200, 429, 429]);
    expect(await statuses(wildcard, "/dbsc/refresh")).toEqual([200, 200, 200]);
    expect(await statuses(wildcard, "/dbsc/register")).toEqual([400, 400, 400]);
    // The README's example path.
    const exact = { "/dbsc/refresh": { window: 60, max: 1 } };
    expect(await statuses(exact, "/dbsc/refresh")).toEqual([200, 429, 429]);
  });
});

describe("options", () => {
  it("reports every invalid option at once", () => {
    expect(() =>
      resolveDbscOptions({
        algorithms: [],
        boundCookieMaxAge: 0,
        challengeExpiresIn: 1.5,
        scope: { origin: "https://example.com/path", exclude: ["static"] },
        enforcement: { exclude: ["admin"] },
        freshProof: { paths: ["change-email"], expiresIn: -1 },
        rateLimit: { window: 0 },
        onEvent: "metrics" as unknown as DbscOptions["onEvent"],
        advanced: { sessionIdentifier: "" },
      }),
    ).toThrowErrorMatchingInlineSnapshot(`
      [BetterAuthError: Invalid dbsc() options:
        - \`algorithms\` must be a non-empty list of "ES256" and/or "RS256".
        - \`boundCookieMaxAge\` must be a positive integer.
        - \`challengeExpiresIn\` must be a positive integer.
        - \`scope.origin\` must be an origin such as \`https://app.example.com\`, with no path.
        - \`scope.exclude\` entries must be paths starting with \`/\`, such as \`/admin/\`.
        - \`enforcement.exclude\` entries must be paths starting with \`/\`, such as \`/admin/\`.
        - \`freshProof.paths\` entries must be paths starting with \`/\`, such as \`/admin/\`.
        - \`freshProof.expiresIn\` must be a positive integer.
        - \`rateLimit.window\` must be a positive integer.
        - \`onEvent\` must be a function.
        - \`advanced.sessionIdentifier\` must be non-empty printable ASCII.]
    `);
  });

  it("refuses a path that needs a fresh proof but is excluded from enforcement", () => {
    for (const exclude of ["/update-user", "/"]) {
      expect(() =>
        resolveDbscOptions({
          enforcement: { exclude: [exclude] },
          freshProof: { paths: ["/update-user"] },
        }),
      ).toThrow("`freshProof.paths` entry `/update-user` is excluded by `enforcement.exclude`");
    }
    expect(() =>
      resolveDbscOptions({
        enforcement: { exclude: ["/admin/"] },
        freshProof: { paths: { "/change-email": {}, "/admin/ban-user": { unbound: "deny" } } },
      }),
    ).toThrow("`freshProof.paths` entry `/admin/ban-user` is excluded by `enforcement.exclude`");
  });

  it("refuses a path that needs a fresh proof while enforcement is off", () => {
    expect(() =>
      dbsc({
        enforcement: { enabled: false },
        freshProof: { paths: { "/delete-user": { unbound: "deny" } } },
      }),
    ).toThrowErrorMatchingInlineSnapshot(`
      [BetterAuthError: Invalid dbsc() options:
        - \`freshProof.paths\` is set while \`enforcement.enabled\` is \`false\`, which would skip every fresh proof. Turn \`enforcement.enabled\` on, or remove \`freshProof\`.]
    `);
    // Reported with every other problem.
    expect(() =>
      resolveDbscOptions({
        boundCookieMaxAge: 0,
        enforcement: { enabled: false, exclude: ["/update-user"] },
        freshProof: { paths: ["/update-user"] },
      }),
    ).toThrowErrorMatchingInlineSnapshot(`
      [BetterAuthError: Invalid dbsc() options:
        - \`boundCookieMaxAge\` must be a positive integer.
        - \`freshProof.paths\` entry \`/update-user\` is excluded by \`enforcement.exclude\`, which would skip its fresh proof. Remove it from one of them.
        - \`freshProof.paths\` is set while \`enforcement.enabled\` is \`false\`, which would skip every fresh proof. Turn \`enforcement.enabled\` on, or remove \`freshProof\`.]
    `);
    // No path, nothing to skip.
    expect(() =>
      resolveDbscOptions({ enforcement: { enabled: false }, freshProof: { paths: [] } }),
    ).not.toThrow();
  });

  // Browsers match each entry against the requesting page's serialized host (W3C DBSC
  // §8.4), so these never match anything.
  it("refuses refresh initiators no host can match and names the fix", () => {
    expect(() =>
      resolveDbscOptions({
        rateLimit: { max: 0 },
        advanced: {
          allowedRefreshInitiators: [
            "https://idp.example.com",
            "idp.example.com:8443",
            "idp.example.com/login",
            "IdP.Example.com",
            " idp.example.com",
            "bücher.example",
            "127.1",
            "*example.com",
            "*.127.0.0.1",
            "",
            "*.",
            42 as unknown as string,
          ],
        },
      }),
    ).toThrowErrorMatchingInlineSnapshot(`
      [BetterAuthError: Invalid dbsc() options:
        - \`rateLimit.max\` must be a positive integer.
        - \`advanced.allowedRefreshInitiators\` entry \`https://idp.example.com\` never matches a host. Use \`idp.example.com\`, not \`https://idp.example.com\`.
        - \`advanced.allowedRefreshInitiators\` entry \`idp.example.com:8443\` never matches a host. Use \`idp.example.com\`, not \`idp.example.com:8443\`.
        - \`advanced.allowedRefreshInitiators\` entry \`idp.example.com/login\` never matches a host. Use \`idp.example.com\`, not \`idp.example.com/login\`.
        - \`advanced.allowedRefreshInitiators\` entry \`IdP.Example.com\` never matches a host. Use \`idp.example.com\`, not \`IdP.Example.com\`.
        - \`advanced.allowedRefreshInitiators\` entry \` idp.example.com\` never matches a host. Use \`idp.example.com\`, not \` idp.example.com\`.
        - \`advanced.allowedRefreshInitiators\` entry \`bücher.example\` never matches a host. Use \`xn--bcher-kva.example\`, not \`bücher.example\`.
        - \`advanced.allowedRefreshInitiators\` entry \`127.1\` never matches a host. Use \`127.0.0.1\`, not \`127.1\`.
        - \`advanced.allowedRefreshInitiators\` entry \`*example.com\` never matches a host. Use \`*.example.com\`, not \`*example.com\`.
        - \`advanced.allowedRefreshInitiators\` entry \`*.127.0.0.1\` never matches a host. Use \`127.0.0.1\`, not \`*.127.0.0.1\`.
        - \`advanced.allowedRefreshInitiators\` entry \`""\` never matches a host. Use \`*\`, a host such as \`idp.example.com\`, or \`*.\` and a host, such as \`*.example.com\`.
        - \`advanced.allowedRefreshInitiators\` entry \`*.\` never matches a host. Use \`*\`, a host such as \`idp.example.com\`, or \`*.\` and a host, such as \`*.example.com\`.
        - \`advanced.allowedRefreshInitiators\` entry \`42\` never matches a host. Use \`*\`, a host such as \`idp.example.com\`, or \`*.\` and a host, such as \`*.example.com\`.]
    `);
  });

  it("accepts every refresh initiator a host can match and sends it unchanged", async () => {
    const allowedRefreshInitiators = [
      "*",
      "idp.example.com",
      "*.example.com",
      "localhost",
      "127.0.0.1",
      "[::1]",
      "xn--bcher-kva.example",
    ];
    expect(
      resolveDbscOptions({ advanced: { allowedRefreshInitiators } }).advanced
        .allowedRefreshInitiators,
    ).toEqual(allowedRefreshInitiators);
    expect(resolveDbscOptions().advanced.allowedRefreshInitiators).toEqual(["*"]);
    expect(
      resolveDbscOptions({ advanced: { allowedRefreshInitiators: [] } }).advanced
        .allowedRefreshInitiators,
    ).toEqual([]);

    const { auth } = await createTestAuth({ advanced: { allowedRefreshInitiators } });
    const { register } = await signUpAndBind(auth);
    expect(register.status).toBe(200);
    expect((await register.json()).allowed_refresh_initiators).toEqual(allowedRefreshInitiators);
  });
});

describe("better auth conventions", () => {
  it("carries the package version and the same error codes on server and client", () => {
    const server = dbsc();
    const client = dbscClient();
    expect(server.version).toBe(packageJson.version);
    expect(client.version).toBe(packageJson.version);
    expect(server.$ERROR_CODES).toBe(DBSC_ERROR_CODES);
    expect(client.$ERROR_CODES).toBe(DBSC_ERROR_CODES);
    expect(DBSC_ERROR_CODES.DBSC_CREDENTIAL_REQUIRED).toMatchObject({
      code: "DBSC_CREDENTIAL_REQUIRED",
      message: "This request carries a device-bound session without its device credential",
    });
  });

  it("documents its HTTP endpoints in Better Auth's OpenAPI schema, and only those", async () => {
    const { auth } = await createTestAuth({}, { plugins: [openAPI()] });
    // `createTestAuth` types the API from dbsc() alone; openAPI() adds this endpoint.
    const api = auth.api as typeof auth.api & {
      generateOpenAPISchema(): Promise<{
        paths: Record<string, { get?: { description?: string } }>;
      }>;
    };
    const schema = await api.generateOpenAPISchema();
    const paths = Object.keys(schema.paths).filter((path) => path.startsWith("/dbsc/"));
    expect(paths.sort()).toEqual(["/dbsc/get-status", "/dbsc/refresh", "/dbsc/register"]);
    expect(schema.paths["/dbsc/get-status"]?.get?.description).toMatch(/bound to this device/);
  });
});
