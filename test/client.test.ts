import { createAuthClient } from "better-auth/client";
import { afterEach, describe, expect, it, vi } from "vitest";
import { dbscClient, fetchWithFreshProof } from "../src/client.ts";
import { DBSC_ERROR_CODES } from "../src/index.ts";
import {
  BASE,
  BOUND_COOKIE,
  Browser,
  createTestAuth,
  ORIGIN,
  pageFetch,
  signUpAndBind,
} from "./helpers.ts";

const FRESH_PROOF_REQUIRED = DBSC_ERROR_CODES.DBSC_FRESH_PROOF_REQUIRED;

/** A server that answers with `answers` in order and keeps every request it gets. */
function serverAnswering(...answers: Response[]) {
  const sent: Request[] = [];
  const fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
    const request = new Request(input, init);
    sent.push(request);
    const answer = answers.shift();
    if (!answer) throw new Error(`No answer left for ${request.method} ${request.url}`);
    return answer;
  };
  return { fetch, sent };
}

const refusal = (body: unknown = FRESH_PROOF_REQUIRED, status = 403) =>
  Response.json(body, { status });

const streamOf = (text: string) => new Response(text).body!;

/** Everything a retry must keep from the first send. */
async function sameRequest(request: Request) {
  return {
    method: request.method,
    url: request.url,
    headers: [...request.headers],
    body: await request.text(),
  };
}

/** Answers other than the fresh-proof refusal, which come back untouched. */
const otherAnswers: [string, () => Response][] = [
  ["another 403 code", () => refusal(DBSC_ERROR_CODES.DBSC_BINDING_REQUIRED)],
  ["the code with another status", () => refusal(FRESH_PROOF_REQUIRED, 401)],
  [
    "a 403 whose body is not JSON",
    () => new Response("DBSC_FRESH_PROOF_REQUIRED", { status: 403 }),
  ],
  ["a success", () => Response.json({ status: true })],
];

describe("dbscClient", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  const authClient = (fetch: ReturnType<typeof serverAnswering>["fetch"]) =>
    createAuthClient({
      baseURL: BASE,
      plugins: [dbscClient()],
      fetchOptions: { customFetchImpl: fetch },
    });

  it("sends a call refused for a fresh proof once more, unchanged", async () => {
    const server = serverAnswering(refusal(), Response.json({ status: true }));
    const result = await authClient(server.fetch).updateUser({
      name: "New Name",
      fetchOptions: { headers: { "x-request-id": "abc" } },
    });

    expect(result).toEqual({ data: { status: true }, error: null });
    expect(server.sent).toHaveLength(2);
    const [first, retry] = await Promise.all(server.sent.map(sameRequest));
    expect(first).toMatchObject({ method: "POST", body: JSON.stringify({ name: "New Name" }) });
    expect(first!.headers).toContainEqual(["x-request-id", "abc"]);
    expect(retry).toEqual(first);
  });

  it("hands a second refusal to the caller unchanged", async () => {
    const server = serverAnswering(refusal(), refusal());
    const { data, error } = await authClient(server.fetch).updateUser({ name: "New Name" });

    expect(data).toBeNull();
    expect(error).toMatchObject({ status: 403, code: FRESH_PROOF_REQUIRED.code });
    expect(server.sent).toHaveLength(2);
  });

  it.each(otherAnswers)("does not send again on %s", async (_, answer) => {
    const server = serverAnswering(answer());
    await authClient(server.fetch).updateUser({ name: "New Name" });
    expect(server.sent).toHaveLength(1);
  });

  it("hands the refusal back when the body was a stream it can't send twice", async () => {
    const server = serverAnswering(refusal());
    const { error } = await authClient(server.fetch).$fetch("/upload", {
      method: "POST",
      body: streamOf("payload"),
      duplex: "half",
    });

    expect(error).toMatchObject({ status: 403, code: FRESH_PROOF_REQUIRED.code });
    expect(server.sent).toHaveLength(1);
  });

  it("works where the runtime has no ReadableStream global, such as React Native", async () => {
    // Node's own Request needs the global, so this server only counts and answers.
    const answers = [Response.json({ status: true }), refusal(), Response.json({ status: true })];
    let sent = 0;
    const client = authClient(async () => (sent++, answers.shift()!));
    vi.stubGlobal("ReadableStream", undefined);

    expect(await client.updateUser({ name: "New Name" })).toEqual({
      data: { status: true },
      error: null,
    });
    expect(await client.updateUser({ name: "New Name" })).toEqual({
      data: { status: true },
      error: null,
    });
    expect(sent).toBe(3);
  });
});

describe("fetchWithFreshProof", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  const url = `${ORIGIN}/api/export`;

  it("sends a request refused for a fresh proof once more, unchanged", async () => {
    const server = serverAnswering(refusal(), Response.json({ exported: true }));
    vi.stubGlobal("fetch", server.fetch);
    const response = await fetchWithFreshProof(url, {
      method: "POST",
      headers: { "content-type": "application/json", "x-request-id": "abc" },
      body: JSON.stringify({ format: "csv" }),
    });

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ exported: true });
    expect(server.sent).toHaveLength(2);
    const [first, retry] = await Promise.all(server.sent.map(sameRequest));
    expect(first).toMatchObject({ method: "POST", body: JSON.stringify({ format: "csv" }) });
    expect(retry).toEqual(first);
  });

  it("sends a Request's body again", async () => {
    const server = serverAnswering(refusal(), Response.json({ exported: true }));
    vi.stubGlobal("fetch", server.fetch);
    const response = await fetchWithFreshProof(
      new Request(url, { method: "PUT", headers: { "x-request-id": "abc" }, body: "payload" }),
    );

    expect(response.status).toBe(200);
    const [first, retry] = await Promise.all(server.sent.map(sameRequest));
    expect(first).toMatchObject({ method: "PUT", body: "payload" });
    expect(retry).toEqual(first);
  });

  it("hands a second refusal to the caller unchanged", async () => {
    const second = refusal();
    const server = serverAnswering(refusal(), second);
    vi.stubGlobal("fetch", server.fetch);
    const response = await fetchWithFreshProof(url, { method: "POST" });

    expect(response).toBe(second);
    expect(await response.json()).toMatchObject({ code: FRESH_PROOF_REQUIRED.code });
    expect(server.sent).toHaveLength(2);
  });

  it("hands the refusal back when the body was a stream it can't send twice", async () => {
    const first = refusal();
    const server = serverAnswering(first);
    vi.stubGlobal("fetch", server.fetch);
    const init = { method: "POST", body: streamOf("payload"), duplex: "half" };
    const response = await fetchWithFreshProof(url, init as RequestInit);

    expect(response).toBe(first);
    expect(server.sent).toHaveLength(1);
  });

  it.each(otherAnswers)("returns %s untouched, body unread", async (_, answer) => {
    const original = answer();
    const body = await original.clone().text();
    const server = serverAnswering(original);
    vi.stubGlobal("fetch", server.fetch);
    const response = await fetchWithFreshProof(url, { method: "POST" });

    expect(response).toBe(original);
    expect(await response.text()).toBe(body);
    expect(server.sent).toHaveLength(1);
  });
});

describe("the fresh-proof retry against a real server", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("passes a bound session's freshProof call on the client's retry", async () => {
    const { auth, clock } = await createTestAuth({ freshProof: { paths: ["/update-user"] } });
    const { browser, device } = await signUpAndBind(auth);
    clock.advance(1);
    const sent: Request[] = [];
    const authClient = createAuthClient({
      baseURL: BASE,
      plugins: [dbscClient()],
      fetchOptions: { customFetchImpl: pageFetch(browser, device, { sent }) },
    });

    const { data, error } = await authClient.updateUser({ name: "New Name" });
    expect(error).toBeNull();
    expect(data).toEqual({ status: true });
    expect(sent.map((request) => new URL(request.url).pathname)).toEqual([
      "/api/auth/update-user",
      "/api/auth/update-user",
    ]);
    expect((await browser.getSession())?.user.name).toBe("New Name");
  });

  it("gives a copied cookie nothing: its retry is refused too", async () => {
    const { auth, clock } = await createTestAuth({ freshProof: { paths: ["/update-user"] } });
    const { browser } = await signUpAndBind(auth);
    const thief = new Browser(auth);
    for (const [name, value] of browser.cookies) thief.cookies.set(name, value);
    const copiedBound = thief.cookies.get(BOUND_COOKIE)!;
    clock.advance(1);
    const sent: Request[] = [];
    // No device key to refresh with, so the thief puts the copied bound cookie back.
    const thiefFetch = async (input: RequestInfo | URL, init?: RequestInit) => {
      const request = new Request(input, init);
      request.headers.set("origin", ORIGIN);
      thief.cookies.set(BOUND_COOKIE, copiedBound);
      sent.push(request.clone());
      return thief.send(request);
    };
    const authClient = createAuthClient({
      baseURL: BASE,
      plugins: [dbscClient()],
      fetchOptions: { customFetchImpl: thiefFetch },
    });

    const { data, error } = await authClient.updateUser({ name: "Thief" });
    expect(data).toBeNull();
    expect(error).toMatchObject({ status: 403, code: FRESH_PROOF_REQUIRED.code });
    expect(sent).toHaveLength(2);
    expect((await browser.getSession())?.user.name).toBe("Test User");
  });

  it("passes your own route through fetchWithFreshProof", async () => {
    const { auth, clock } = await createTestAuth();
    const { browser, device } = await signUpAndBind(auth);
    clock.advance(1);
    // An app's own route, refusing as the README shows.
    const exportData = async (request: Request) => {
      const { headers, response } = await auth.api.requireFreshProof({
        headers: request.headers,
        body: { action: "export-data" },
        returnHeaders: true,
      });
      if (response.state === "challenge") {
        return Response.json(FRESH_PROOF_REQUIRED, { status: 403, headers });
      }
      return Response.json({ state: response.state });
    };
    const sent: Request[] = [];
    vi.stubGlobal("fetch", pageFetch(browser, device, { handler: exportData, sent }));

    const response = await fetchWithFreshProof(`${ORIGIN}/api/export`, { method: "POST" });
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ state: "answered" });
    expect(sent).toHaveLength(2);
  });
});
