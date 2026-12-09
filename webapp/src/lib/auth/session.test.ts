/**
 * Auth fail-closed tests (ported from citrate-dataroom). The WEB-1 posture: an
 * unset/unknown auth mode must resolve to `oidc` (reject everything), and `mock`
 * in production is disabled unless ALLOW_MOCK_AUTH=1.
 */
import { describe, expect, it, vi } from "vitest";
import { resolveServerAuthMode, verifyOidcToken } from "./session";
import { parsePins } from "./citrate-pqc-jws";
import { authority, commsSessionCookies, jwksBody, pqSigner, rsaSigner, signDual, tamperPqSig } from "./__fixtures__/dualToken";

describe("resolveServerAuthMode (WEB-1 fail-closed)", () => {
  it("defaults to oidc when unset", () => {
    expect(resolveServerAuthMode({})).toBe("oidc");
  });
  it("defaults to oidc on an unknown value", () => {
    expect(resolveServerAuthMode({ NEXT_PUBLIC_AUTH_MODE: "lol" })).toBe("oidc");
  });
  it("honors explicit oidc", () => {
    expect(resolveServerAuthMode({ NEXT_PUBLIC_AUTH_MODE: "oidc" })).toBe("oidc");
  });
  it("allows mock in dev", () => {
    expect(resolveServerAuthMode({ NEXT_PUBLIC_AUTH_MODE: "mock", NODE_ENV: "development" })).toBe("mock");
  });
  it("disables mock in production unless ALLOW_MOCK_AUTH=1", () => {
    expect(resolveServerAuthMode({ NEXT_PUBLIC_AUTH_MODE: "mock", NODE_ENV: "production" })).toBe("mock-disabled");
    expect(
      resolveServerAuthMode({ NEXT_PUBLIC_AUTH_MODE: "mock", NODE_ENV: "production", ALLOW_MOCK_AUTH: "1" }),
    ).toBe("mock");
  });
});

// --- CONSUMER-VERIFIERS: identity tokens need BOTH halves (RS256 + pinned ML-DSA-65) ---------
describe("verifyOidcToken / verifySession require both signatures", () => {
  const ISSUER = "https://auth.citrate.test";
  const AUDIENCE = "citrate-comms-web";
  const keys = () => ({ rsaJwks: jwksBody().keys as never, pins: parsePins(authority().pq.pin) });
  const mint = (o: Record<string, unknown> = {}, signers: Parameters<typeof signDual>[1] = {}) => {
    const now = Math.floor(Date.now() / 1000);
    return signDual(
      { sub: "did:cit:U1", iss: ISSUER, aud: AUDIENCE, iat: now, exp: now + 300, email: "A@x.io", email_verified: true, ...o },
      signers,
    );
  };
  const env = () => {
    vi.stubEnv("NEXT_PUBLIC_AUTH_MODE", "oidc");
    vi.stubEnv("OIDC_ISSUER", ISSUER);
    vi.stubEnv("OIDC_AUDIENCE", AUDIENCE);
  };

  it("accepts a dual token and reads sub + the verified email", async () => {
    env();
    const t = mint();
    const s = await verifyOidcToken(t.idToken, t.pqSig, keys());
    expect(s.authenticated).toBe(true);
    expect(s.sub).toBe("did:cit:U1");
    expect(s.email).toBe("a@x.io");
    vi.unstubAllEnvs();
  });

  it("refuses a missing, tampered, imposter or unpinned ML-DSA-65 half, and an RSA-2048 key", async () => {
    env();
    const t = mint();
    expect((await verifyOidcToken(t.idToken, null, keys())).authenticated).toBe(false);
    expect((await verifyOidcToken(t.idToken, tamperPqSig(t.pqSig), keys())).authenticated).toBe(false);
    const imposter = mint({}, { pq: pqSigner(authority().pq.kid) });
    expect((await verifyOidcToken(imposter.idToken, imposter.pqSig, keys())).authenticated).toBe(false);
    const unpinned = mint({}, { pq: pqSigner("citrate-pq-unpinned") });
    expect((await verifyOidcToken(unpinned.idToken, unpinned.pqSig, keys())).authenticated).toBe(false);
    const small = rsaSigner("rsa-2048", 2048);
    const weak = mint({}, { rsa: small });
    expect((await verifyOidcToken(weak.idToken, weak.pqSig, { ...keys(), rsaJwks: [small.jwk] as never })).authenticated).toBe(false);
    vi.unstubAllEnvs();
  });

  it("still enforces audience and issuer on the verified claims", async () => {
    env();
    const wrongAud = mint({ aud: "other-rp" });
    expect((await verifyOidcToken(wrongAud.idToken, wrongAud.pqSig, keys())).authenticated).toBe(false);
    const wrongIss = mint({ iss: "https://evil.example" });
    expect((await verifyOidcToken(wrongIss.idToken, wrongIss.pqSig, keys())).authenticated).toBe(false);
    vi.unstubAllEnvs();
  });

  it("refuses every token while the build pins no ML-DSA-65 key (production pin empty), logging why", async () => {
    vi.resetModules();
    vi.doMock("./identity-pq-pin", () => ({ IDENTITY_PQ_PIN: "" }));
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      env();
      const fresh = await import("./session");
      const t = mint();
      expect((await fresh.verifyOidcToken(t.idToken, t.pqSig, { rsaJwks: jwksBody().keys as never })).authenticated).toBe(false);
      const logged = errors.mock.calls.map((a) => String(a[0])).join("\n");
      expect(logged).toMatch(/pins no identity ML-DSA-65 key/);
      expect(logged).not.toContain(t.idToken.split(".")[1]);
    } finally {
      errors.mockRestore();
      vi.doUnmock("./identity-pq-pin");
      vi.unstubAllEnvs();
    }
  });

  it("verifySession: the cookie transport needs both halves; Bearer needs X-Citrate-PQ-Sig", async () => {
    vi.resetModules();
    vi.doMock("./identity-pq-pin", () => ({ IDENTITY_PQ_PIN: authority().pq.pin }));
    vi.stubGlobal("fetch", async () => Response.json(jwksBody()));
    try {
      env();
      vi.stubEnv("OIDC_JWKS_URL", "https://auth.citrate.test/jwks");
      const fresh = await import("./session");
      const t = mint();
      const cookies = commsSessionCookies(t);
      const cookieReq = (pairs: [string, string][]) =>
        new Request("https://comms.example/api/x", { headers: { cookie: pairs.map(([k, v]) => `${k}=${v}`).join("; ") } });
      expect((await fresh.verifySession(cookieReq(cookies))).authenticated).toBe(true);
      expect((await fresh.verifySession(cookieReq(cookies.slice(0, 2)))).authenticated).toBe(false);
      const bearer = (sig?: string) =>
        new Request("https://comms.example/api/x", {
          headers: { authorization: `Bearer ${t.idToken}`, ...(sig ? { "x-citrate-pq-sig": sig } : {}) },
        });
      expect((await fresh.verifySession(bearer(t.pqSig))).authenticated).toBe(true);
      expect((await fresh.verifySession(bearer())).authenticated).toBe(false);
    } finally {
      vi.doUnmock("./identity-pq-pin");
      vi.unstubAllGlobals();
      vi.unstubAllEnvs();
    }
  });
});
