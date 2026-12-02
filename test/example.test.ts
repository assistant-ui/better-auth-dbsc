import { once } from "node:events";
import type { AddressInfo } from "node:net";
import { APIError } from "better-auth/api";
import { getMigrations } from "better-auth/db/migration";
import { afterAll, describe, expect, it, vi } from "vitest";
import { DBSC_ERROR_CODES } from "../src/index.ts";
import { BOUND_COOKIE, challengeFrom, Device } from "./helpers.ts";

/** The `name=value` pair a response sets for the cookie `name`. */
const setCookie = (response: Response, name: string) =>
  response.headers
    .getSetCookie()
    .find((line) => line.startsWith(`${name}=`))!
    .split(";")[0]!;

describe("example", () => {
  const env = { ...process.env };
  afterAll(() => {
    process.env = env;
  });

  it("never runs on a checked-in secret, and listens on loopback only", async () => {
    process.env.DATABASE_PATH = ":memory:";
    process.env.PORT = "0";
    delete process.env.BETTER_AUTH_SECRET;
    delete process.env.HOST;

    const { auth } = await import("../example/auth.ts");
    const { secret } = await auth.$context;
    expect(secret).not.toBe("dev-only-secret-change-me-0123456789abcdef");
    expect(secret.length).toBeGreaterThanOrEqual(32);

    const { server } = await import("../example/server.ts");
    if (!server.listening) await once(server, "listening");
    expect((server.address() as AddressInfo).address).toBe("127.0.0.1");
    server.close();
  });

  it("answers /me instead of crashing, for a bearer token or an error from auth.api", async () => {
    const { auth } = await import("../example/auth.ts");
    const { server } = await import("../example/server.ts");
    // The test above closed it.
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    const { runMigrations } = await getMigrations(auth.options);
    await runMigrations();
    const { baseURL } = await auth.$context;
    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

    const signUp = await fetch(`${base}/api/auth/sign-up/email`, {
      method: "POST",
      headers: { "content-type": "application/json", origin: new URL(baseURL).origin },
      body: JSON.stringify({
        email: `user-${crypto.randomUUID()}@example.com`,
        password: "correct-horse-battery",
        name: "Example",
      }),
    });
    const sessionCookie = setCookie(signUp, "better-auth.session_token");
    const proof = await (
      await Device.create()
    ).registrationProof(challengeFrom(signUp.headers.get("secure-session-registration")), {
      aud: `${baseURL}/dbsc/register`,
    });
    const register = await fetch(`${base}/api/auth/dbsc/register`, {
      method: "POST",
      headers: { cookie: sessionCookie, "secure-session-response": proof },
    });
    expect(register.status).toBe(200);
    const cookie = `${sessionCookie}; ${setCookie(register, BOUND_COOKIE)}`;
    const me = (headers: HeadersInit = { cookie }) => fetch(`${base}/me`, { headers });

    // The bound session's own token, without its bound cookie.
    const token = decodeURIComponent(sessionCookie.slice(sessionCookie.indexOf("=") + 1));
    const overBearer = await me({ authorization: `Bearer ${token}` });
    expect(overBearer.status).toBe(401);
    expect(await overBearer.json()).toBeNull();

    // With `bearer()` installed, getSession throws for that request instead.
    const getSession = vi.spyOn(auth.api, "getSession");
    getSession.mockRejectedValueOnce(
      APIError.from("UNAUTHORIZED", DBSC_ERROR_CODES.DBSC_CREDENTIAL_REQUIRED),
    );
    const refused = await me();
    expect(refused.status).toBe(401);
    expect(await refused.json()).toMatchObject({ code: "DBSC_CREDENTIAL_REQUIRED" });

    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    const failure = new Error("database is unreachable");
    getSession.mockRejectedValueOnce(failure);
    expect((await me()).status).toBe(500);
    expect(logged).toHaveBeenCalledWith(failure);
    getSession.mockRestore();
    logged.mockRestore();

    const bound = await me();
    expect(bound.status).toBe(200);
    expect(await bound.json()).toMatchObject({ dbsc: "bound" });
    server.close();
  });
});
