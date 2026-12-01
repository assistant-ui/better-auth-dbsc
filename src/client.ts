import type { BetterAuthClientPlugin } from "better-auth/client";
import type { dbsc } from "./dbsc-plugin.ts";
import { DBSC_ERROR_CODES } from "./error-codes.ts";
import packageJson from "../package.json" with { type: "json" };

export { DBSC_ERROR_CODES };

type FetchPlugin = NonNullable<BetterAuthClientPlugin["fetchPlugins"]>[number];

/**
 * Whether `response` is `403` with `{ code: "DBSC_FRESH_PROOF_REQUIRED" }`. Reads a copy,
 * so the caller can still read the body.
 */
async function needsFreshProof(response: Response): Promise<boolean> {
  if (response.status !== 403) return false;
  let body: unknown;
  try {
    body = await response.clone().json();
  } catch {
    return false; // Not JSON, so not this refusal.
  }
  return (
    typeof body === "object" &&
    body !== null &&
    "code" in body &&
    body.code === DBSC_ERROR_CODES.DBSC_FRESH_PROOF_REQUIRED.code
  );
}

/**
 * Whether `body` is a stream, which can be sent only once. React Native has no
 * `ReadableStream` global.
 */
const isStream = (body: unknown) =>
  typeof ReadableStream !== "undefined" && body instanceof ReadableStream;

/**
 * Sends a Better Auth call once more when it is refused for a fresh proof. The second
 * answer goes to the caller as it is.
 */
const freshProofRetry: FetchPlugin = {
  id: "dbsc-fresh-proof",
  name: "DBSC fresh proof",
  hooks: {
    async onResponse({ request, response }) {
      if (!(await needsFreshProof(response)) || isStream(request.body)) return;
      // The call better-fetch made: same URL, method, headers, body, and signal.
      return (request.customFetchImpl ?? fetch)(request.url, request);
    },
  },
};

/**
 * Client half of {@link dbsc}. The browser drives DBSC by itself; this adds
 * `authClient.dbsc.getStatus()` and the plugin's error codes to the client, and sends a
 * call refused with `403 DBSC_FRESH_PROOF_REQUIRED` once more. By then the browser has
 * refreshed with its device key, so the second answer is final.
 */
export const dbscClient = () =>
  ({
    id: "dbsc",
    version: packageJson.version,
    $InferServerPlugin: {} as ReturnType<typeof dbsc>,
    pathMethods: { "/dbsc/get-status": "GET" },
    fetchPlugins: [freshProofRetry],
    $ERROR_CODES: DBSC_ERROR_CODES,
  }) satisfies BetterAuthClientPlugin;

/**
 * `fetch` for your own routes that call `auth.api.requireFreshProof`: a request answered
 * with `403` and `{ code: "DBSC_FRESH_PROOF_REQUIRED" }` is sent once more, after the
 * browser has refreshed with its device key. The second answer comes back as it is, and
 * so does any other answer, body unread.
 *
 * ```ts
 * const response = await fetchWithFreshProof("/api/export", { method: "POST" });
 * ```
 */
export async function fetchWithFreshProof(
  input: RequestInfo | URL,
  init?: RequestInit,
): Promise<Response> {
  // A Request's body can be read once, so the retry gets a copy made before the first send.
  const again = input instanceof Request ? input.clone() : input;
  const response = await fetch(input, init);
  if (!(await needsFreshProof(response)) || isStream(init?.body)) return response;
  return fetch(again, init);
}
