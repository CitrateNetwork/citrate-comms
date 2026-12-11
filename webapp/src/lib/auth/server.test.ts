/**
 * serverSession() (pages / layouts) reads the session from `cookies()`. CONSUMER-VERIFIERS: it
 * needs the id_token AND both halves of its detached ML-DSA-65 signature, verified under the
 * pinned key; the production pin is empty until the soak key sitting, so the test key is pinned.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const jar = vi.hoisted(() => ({ cookies: new Map<string, string>() }));
vi.mock("next/headers", () => ({
  cookies: async () => ({
    get: (name: string) => (jar.cookies.has(name) ? { name, value: jar.cookies.get(name)! } : undefined),
  }),
}));
vi.mock("./identity-pq-pin", async () => {
  const { authority: a } = await import("./__fixtures__/dualToken");
  return { IDENTITY_PQ_PIN: a().pq.pin };
});

import { serverSession } from "./server";
import { commsSessionCookies, jwksBody, signDual } from "./__fixtures__/dualToken";

const ISSUER = "https://auth.citrate.test";
const AUD = "citrate-comms-web";

beforeEach(() => {
  vi.stubEnv("NEXT_PUBLIC_AUTH_MODE", "oidc");
  vi.stubEnv("OIDC_ISSUER", ISSUER);
  vi.stubEnv("OIDC_AUDIENCE", AUD);
  vi.stubEnv("OIDC_JWKS_URL", `${ISSUER}/jwks`);
  vi.stubGlobal("fetch", async () => Response.json(jwksBody()));
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

describe("serverSession requires both signature halves", () => {
  const now = Math.floor(Date.now() / 1000);
  const t = signDual({ sub: "did:cit:U1", iss: ISSUER, aud: AUD, iat: now, exp: now + 3600 });

  it("authenticates with cc_oidc_id + cc_oidc_pq_0 + cc_oidc_pq_1", async () => {
    jar.cookies = new Map(commsSessionCookies(t));
    const s = await serverSession();
    expect(s.authenticated).toBe(true);
    expect(s.sub).toBe("did:cit:U1");
  });

  it("is unauthenticated when either half is missing", async () => {
    const all = commsSessionCookies(t);
    for (const drop of ["cc_oidc_pq_0", "cc_oidc_pq_1"]) {
      jar.cookies = new Map(all.filter(([n]) => n !== drop));
      expect((await serverSession()).authenticated).toBe(false);
    }
  });
});
