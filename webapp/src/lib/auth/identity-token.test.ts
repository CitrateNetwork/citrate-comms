/**
 * CONSUMER-VERIFIERS (owner R6.1/R7.7): the comms webapp REQUIRES both halves of
 * an auth.citrate.ai identity token, RS256 (RSA >= 3072, key from the authority
 * JWKS by kid) AND ML-DSA-65 under the key PINNED in this build. An empty pin
 * refuses everything; there is no RSA-only path.
 *
 * Most cases inject the test authority's keys through the `keys` seam (the
 * production callers never pass it); the empty-pin and JWKS-URL cases drive the
 * production defaults.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { authority, jwksBody, pqSigner, rsaSigner, signDual, tamperPqSig } from "./__fixtures__/dualToken";
import { JwsError, parsePins, verifyDualCompact } from "./citrate-pqc-jws";
import { IDENTITY_PQ_PIN } from "./identity-pq-pin";
import { identityConfig, verifyIdentityToken } from "./identity-token";

const VENDORED_SHA256 = "ff91452eec7c8711d69ca7cf381f1525b79d2f91a9c28a11f2becc596655c05c";
const ISSUER = "https://auth.citrate.test";
const AUDIENCE = "citrate-comms-web";

const now = () => Math.floor(Date.now() / 1000);
const claims = (o: Record<string, unknown> = {}) => ({
  iss: ISSUER,
  aud: AUDIENCE,
  sub: "did:cit:Member-1",
  iat: now() - 10,
  exp: now() + 300,
  ...o,
});
const expected = { issuer: ISSUER, audience: AUDIENCE };
const keys = (rsaJwks: unknown[] = jwksBody().keys) => ({
  rsaJwks: rsaJwks as never,
  pins: parsePins(authority().pq.pin),
});
const golden = () => JSON.parse(readFileSync(join(__dirname, "__fixtures__", "jws-dual-v1.json"), "utf8"));

async function refusal(p: Promise<unknown>): Promise<Error> {
  try {
    await p;
  } catch (e) {
    return e as Error;
  }
  throw new Error("expected the identity token to be refused");
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("vendored citrate-pqc ts/src/jws.ts (citrate-pqc#28 @ de12f1bb)", () => {
  it("is byte-identical to the reviewed upstream file (sha256 tripwire)", () => {
    const bytes = readFileSync(join(__dirname, "citrate-pqc-jws.ts"));
    expect(createHash("sha256").update(bytes).digest("hex")).toBe(VENDORED_SHA256);
  });

  it("verifies the citrate-pqc golden dual token under its pin and JWKS", () => {
    const g = golden();
    const out = verifyDualCompact(g.id_token, g.citrate_pq_sig, {
      pins: parsePins(g.pin),
      rsaJwks: { keys: [g.rsa_jwk, g.pq_jwk] },
      typ: "JWT",
    });
    expect(out.claims).toEqual(g.claims);
    expect(out.pqKid).toBe(g.pq_kid);
  });

  it("refuses the golden token when its ML-DSA-65 half is tampered", () => {
    const g = golden();
    expect(() =>
      verifyDualCompact(g.id_token, tamperPqSig(g.citrate_pq_sig), {
        pins: parsePins(g.pin),
        rsaJwks: { keys: [g.rsa_jwk] },
      }),
    ).toThrow(JwsError);
  });
});

describe("the committed pin (src/lib/auth/identity-pq-pin.ts)", () => {
  it("is either empty (refuse everything, NotPinned) or 1-2 well-formed ML-DSA-65 keys", () => {
    if (IDENTITY_PQ_PIN.trim() === "") {
      expect(() => parsePins(IDENTITY_PQ_PIN)).toThrow(/pins no identity ML-DSA-65 key/);
    } else {
      const pins = parsePins(IDENTITY_PQ_PIN);
      expect(pins.length).toBeGreaterThanOrEqual(1);
      expect(pins.length).toBeLessThanOrEqual(2);
    }
  });
});

describe("verifyIdentityToken", () => {
  it("accepts a dual token (RS256 RSA-3072 + pinned ML-DSA-65) and returns its claims", async () => {
    const t = signDual(claims());
    const out = await verifyIdentityToken(t.idToken, t.pqSig, expected, keys());
    expect(out.sub).toBe("did:cit:Member-1");
  });

  it("refuses with the NotPinned message when the production pin is empty", async () => {
    vi.resetModules();
    vi.doMock("./identity-pq-pin", () => ({ IDENTITY_PQ_PIN: "" }));
    try {
      const fresh = await import("./identity-token");
      const t = signDual(claims());
      // RSA keys injected, pins left to the production default (the empty constant).
      const e = await refusal(fresh.verifyIdentityToken(t.idToken, t.pqSig, expected, { rsaJwks: jwksBody().keys }));
      expect((e as JwsError).kind).toBe("NotPinned");
      expect(e.message).toMatch(/pins no identity ML-DSA-65 key/);
    } finally {
      vi.doUnmock("./identity-pq-pin");
    }
  });

  it("refuses when citrate_pq_sig is missing", async () => {
    const t = signDual(claims());
    for (const missing of [undefined, null, ""]) {
      const e = await refusal(verifyIdentityToken(t.idToken, missing, expected, keys()));
      expect(e).toBeInstanceOf(JwsError);
    }
  });

  it("refuses a tampered ML-DSA-65 half", async () => {
    const t = signDual(claims());
    const e = await refusal(verifyIdentityToken(t.idToken, tamperPqSig(t.pqSig), expected, keys()));
    expect((e as JwsError).kind).toBe("Signature");
  });

  it("refuses a token whose RSA half is valid but whose ML-DSA-65 half is from another key", async () => {
    const t = signDual(claims(), { pq: pqSigner(authority().pq.kid) });
    const e = await refusal(verifyIdentityToken(t.idToken, t.pqSig, expected, keys()));
    expect((e as JwsError).kind).toBe("Signature");
  });

  it("refuses an ML-DSA-65 half under a kid this build does not pin", async () => {
    const t = signDual(claims(), { pq: pqSigner("citrate-pq-unpinned") });
    const e = await refusal(verifyIdentityToken(t.idToken, t.pqSig, expected, keys()));
    expect((e as JwsError).kind).toBe("UnpinnedKey");
  });

  it("refuses a tampered RS256 half even when the ML-DSA-65 half verifies", async () => {
    const t = signDual(claims());
    const [h, p, s = ""] = t.idToken.split(".");
    const bad = `${h}.${p}.${s.slice(0, 10)}${s[10] === "A" ? "B" : "A"}${s.slice(11)}`;
    const e = await refusal(verifyIdentityToken(bad, t.pqSig, expected, keys()));
    expect((e as JwsError).kind).toBe("Signature");
  });

  it("refuses an RSA key under 3072 bits", async () => {
    const small = rsaSigner("citrate-test-rsa-2048", 2048);
    const t = signDual(claims(), { rsa: small });
    const e = await refusal(verifyIdentityToken(t.idToken, t.pqSig, expected, keys([small.jwk])));
    expect(e.message).toMatch(/at least 3072/);
  });

  it("still enforces iss, aud, exp, nbf and the nonce on the verified claims", async () => {
    const cases: [Record<string, unknown>, RegExp][] = [
      [{ iss: "https://evil.example" }, /iss/],
      [{ aud: "some-other-rp" }, /aud/],
      [{ exp: now() - 120 }, /expired/],
      [{ exp: undefined }, /exp/],
      [{ nbf: now() + 600 }, /not yet valid/],
    ];
    for (const [o, why] of cases) {
      const t = signDual(claims(o));
      const e = await refusal(verifyIdentityToken(t.idToken, t.pqSig, expected, keys()));
      expect(e.message).toMatch(why);
    }
    const t = signDual(claims({ nonce: "n-1", aud: ["x", AUDIENCE] }));
    await expect(verifyIdentityToken(t.idToken, t.pqSig, { ...expected, nonce: "n-1" }, keys())).resolves.toBeTruthy();
    const e = await refusal(verifyIdentityToken(t.idToken, t.pqSig, { ...expected, nonce: "n-2" }, keys()));
    expect(e.message).toMatch(/nonce/);
  });

  it("never reads the ML-DSA-65 key from /jwks (a published AKP key does not stand in for the pin)", async () => {
    const other = pqSigner("citrate-pq-published");
    const t = signDual(claims(), { pq: other });
    const akp = { kty: "AKP", alg: "ML-DSA-65", use: "sig", kid: other.kid, pub: other.pub };
    const e = await refusal(verifyIdentityToken(t.idToken, t.pqSig, expected, keys([...jwksBody().keys, akp])));
    expect((e as JwsError).kind).toBe("UnpinnedKey");
  });

  it("production path: fetches the RSA keys from OIDC_JWKS_URL, and refuses when it cannot", async () => {
    const url = "https://auth.citrate.test/jwks-prod-path";
    vi.stubEnv("OIDC_JWKS_URL", url);
    const seen: string[] = [];
    vi.stubGlobal("fetch", async (input: RequestInfo | URL) => {
      seen.push(String(input));
      return new Response(JSON.stringify(jwksBody()), { status: 200, headers: { "content-type": "application/json" } });
    });
    const t = signDual(claims());
    const pins = { pins: parsePins(authority().pq.pin) };
    await expect(verifyIdentityToken(t.idToken, t.pqSig, expected, pins)).resolves.toBeTruthy();
    expect(seen).toContain(url);

    vi.stubEnv("OIDC_JWKS_URL", `${url}-down`);
    vi.stubGlobal("fetch", async () => new Response("down", { status: 503 }));
    const e = await refusal(verifyIdentityToken(t.idToken, t.pqSig, expected, pins));
    expect(e.message).toMatch(/identity JWKS/);
    vi.unstubAllEnvs();
  });
});

describe("identityConfig", () => {
  it("is null (fail closed) unless issuer and audience are both set", () => {
    expect(identityConfig({ OIDC_ISSUER: ISSUER })).toBeNull();
    expect(identityConfig({ OIDC_AUDIENCE: AUDIENCE })).toBeNull();
    expect(identityConfig({ OIDC_ISSUER: ISSUER, OIDC_AUDIENCE: AUDIENCE })).toEqual({
      issuer: ISSUER,
      audience: AUDIENCE,
    });
  });
});

describe("runtime", () => {
  it("package.json selects Node 24 (node:crypto ML-DSA-65 needs Node 24.7+)", () => {
    const pkg = JSON.parse(readFileSync(join(__dirname, "..", "..", "..", "package.json"), "utf8"));
    expect(pkg.engines?.node).toBe("24.x");
  });
});
