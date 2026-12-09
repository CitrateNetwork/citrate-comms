/**
 * Sign-out clears every session cookie, including the two halves of the id_token's
 * detached ML-DSA-65 signature (CONSUMER-VERIFIERS).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { POST } from "./route";

afterEach(() => vi.unstubAllGlobals());

describe("POST /auth/logout", () => {
  it("clears cc_oidc_id, cc_oidc_access, cc_oidc_refresh and both signature halves", async () => {
    vi.stubGlobal("fetch", async () => new Response(null, { status: 200 }));
    const res = await POST(new Request("https://comms.example/auth/logout", { method: "POST" }));
    expect(res.status).toBe(303);
    const cleared = res.headers
      .getSetCookie()
      .filter((c) => /Max-Age=0/.test(c))
      .map((c) => c.split("=")[0])
      .sort();
    expect(cleared).toEqual(["cc_oidc_access", "cc_oidc_id", "cc_oidc_pq_0", "cc_oidc_pq_1", "cc_oidc_refresh"]);
  });
});
