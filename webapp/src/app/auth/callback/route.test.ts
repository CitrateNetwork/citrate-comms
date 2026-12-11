/**
 * CONSUMER-VERIFIERS: the OIDC callback is where the session is established, so it VERIFIES
 * the id_token before setting any cookie: RS256 under the authority JWKS (RSA >= 3072) AND
 * the detached ML-DSA-65 `citrate_pq_sig` under the PINNED key, then iss / aud / exp. It used
 * to decode the token only. The token endpoint and JWKS are stubbed; the production pin is
 * empty until the soak key sitting, so the test authority's key is pinned here.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const ISSUER = vi.hoisted(() => {
  const issuer = "https://auth.citrate.test";
  process.env.NEXT_PUBLIC_OIDC_ISSUER = issuer;
  process.env.NEXT_PUBLIC_OIDC_CLIENT_ID = "citrate-comms-web";
  return issuer;
});
vi.mock("@/lib/auth/identity-pq-pin", async () => {
  const { authority: a } = await import("@/lib/auth/__fixtures__/dualToken");
  return { IDENTITY_PQ_PIN: a().pq.pin };
});

import { GET } from "./route";
import { ID_COOKIE, PQ_COOKIE_0, PQ_COOKIE_1, REFRESH_COOKIE, pqSigFromCookies } from "@/lib/auth/cookies";
import { jwksBody, pqSigner, signDual, tamperPqSig } from "@/lib/auth/__fixtures__/dualToken";

const AUDIENCE = "citrate-comms-web";
let tokenResponse: () => Record<string, unknown> = () => ({});

function mint(o: Record<string, unknown> = {}, signers: Parameters<typeof signDual>[1] = {}) {
  const now = Math.floor(Date.now() / 1000);
  return signDual({ sub: "did:cit:U1", iss: ISSUER, aud: AUDIENCE, iat: now, exp: now + 3600, ...o }, signers);
}

function callback(): Request {
  return new Request("https://comms.example/auth/callback?code=c1&state=s1", {
    headers: { cookie: "cc_oauth_state=s1; cc_pkce_verifier=v".concat("x".repeat(43)) },
  });
}
const setCookies = (r: Response) => r.headers.getSetCookie();
const sessionSet = (r: Response) => setCookies(r).some((c) => c.startsWith(`${ID_COOKIE}=`) && !/Max-Age=0/.test(c));

beforeEach(() => {
  vi.stubEnv("OIDC_ISSUER", ISSUER);
  vi.stubEnv("OIDC_AUDIENCE", AUDIENCE);
  vi.stubEnv("OIDC_JWKS_URL", `${ISSUER}/jwks`);
  vi.stubGlobal("fetch", async (input: RequestInfo | URL) => {
    const url = String(input instanceof Request ? input.url : input);
    if (url === `${ISSUER}/jwks`) return Response.json(jwksBody());
    if (url === `${ISSUER}/token`) return Response.json(tokenResponse());
    return new Response("not found", { status: 404 });
  });
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

describe("/auth/callback establishes a session only for a dual-verified id_token", () => {
  it("sets cc_oidc_id and both ML-DSA-65 halves (same attributes and lifetime) for a valid dual token", async () => {
    const t = mint();
    tokenResponse = () => ({ id_token: t.idToken, citrate_pq_sig: t.pqSig, access_token: "opaque-at", refresh_token: "opaque-rt" });
    const r = await GET(callback());
    expect(r.status).toBe(303);
    expect(r.headers.get("location")).toBe("https://comms.example/");
    const cs = setCookies(r);
    const id = cs.find((c) => c.startsWith(`${ID_COOKIE}=`))!;
    for (const name of [PQ_COOKIE_0, PQ_COOKIE_1]) {
      const c = cs.find((x) => x.startsWith(`${name}=`));
      expect(c, name).toBeDefined();
      expect(c!.split("; ").slice(1)).toEqual(id.split("; ").slice(1));
    }
    const jar = cs.map((c) => c.split(";")[0]).join("; ");
    expect(pqSigFromCookies(new Request("https://comms.example/", { headers: { cookie: jar } }))).toBe(t.pqSig);
    expect(cs.some((c) => c.startsWith(`${REFRESH_COOKIE}=`))).toBe(true);
  });

  it("refuses a token response without citrate_pq_sig: no session cookie", async () => {
    const t = mint();
    tokenResponse = () => ({ id_token: t.idToken, access_token: "opaque-at" });
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});
    const r = await GET(callback());
    errors.mockRestore();
    expect(r.headers.get("location")).toBe("https://comms.example/auth?error=id_token_refused");
    expect(sessionSet(r)).toBe(false);
  });

  it("refuses a tampered, imposter or unpinned ML-DSA-65 half, and a token for another audience", async () => {
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});
    const t = mint();
    const imposter = mint({}, { pq: pqSigner("citrate-test-pq-1") });
    const unpinned = mint({}, { pq: pqSigner("citrate-pq-unpinned") });
    const otherAud = mint({ aud: "other-rp" });
    for (const body of [
      { id_token: t.idToken, citrate_pq_sig: tamperPqSig(t.pqSig) },
      { id_token: imposter.idToken, citrate_pq_sig: imposter.pqSig },
      { id_token: unpinned.idToken, citrate_pq_sig: unpinned.pqSig },
      { id_token: otherAud.idToken, citrate_pq_sig: otherAud.pqSig },
    ]) {
      tokenResponse = () => body;
      const r = await GET(callback());
      expect(r.headers.get("location")).toBe("https://comms.example/auth?error=id_token_refused");
      expect(sessionSet(r)).toBe(false);
    }
    errors.mockRestore();
  });
});
