/**
 * CONSUMER-VERIFIERS: the id_token's detached ML-DSA-65 entry (~4.5 KB base64url) is over
 * the 4096-byte single-cookie limit, so it rides in two httpOnly cookies next to cc_oidc_id.
 */
import { describe, expect, it } from "vitest";
import {
  ID_COOKIE,
  PQ_COOKIE_0,
  PQ_COOKIE_1,
  PQ_SESSION_COOKIES,
  joinPqSig,
  looksLikePqSig,
  pqSigCookies,
  pqSigFromCookies,
  serializeAuthCookie,
  splitPqSig,
} from "./cookies";
import { pqSigFromRequest } from "./session";

const prot = Buffer.from(JSON.stringify({ alg: "ML-DSA-65", kid: "k", typ: "JWT" })).toString("base64url");
const SIG = `${prot}.${Buffer.alloc(3309, 7).toString("base64url")}`;
const jar = (cs: (string | undefined)[]) => cs.map((c) => (c ?? "").split(";")[0]).join("; ");

describe("ML-DSA-65 detached signature cookies (split / join)", () => {
  it("names the two halves, listed for clearing with the session", () => {
    expect(PQ_COOKIE_0).toBe("cc_oidc_pq_0");
    expect(PQ_COOKIE_1).toBe("cc_oidc_pq_1");
    expect([...PQ_SESSION_COOKIES]).toEqual([PQ_COOKIE_0, PQ_COOKIE_1]);
  });

  it("splits into two halves that each fit one cookie, with the id cookie's attributes, and join back", () => {
    const [a, b] = splitPqSig(SIG);
    expect(a + b).toBe(SIG);
    expect(a.length).toBeGreaterThan(0);
    expect(b.length).toBeGreaterThan(0);
    const cs = pqSigCookies(SIG, 3600);
    expect(cs).toHaveLength(2);
    const idAttrs = serializeAuthCookie(ID_COOKIE, "v", 3600).split("; ").slice(1);
    for (const c of cs) {
      expect(c.length).toBeLessThan(4096);
      expect(c.split("; ").slice(1)).toEqual(idAttrs);
    }
    expect(pqSigFromCookies(new Request("https://c/", { headers: { cookie: jar(cs) } }))).toBe(SIG);
    expect(joinPqSig(a, b)).toBe(SIG);
  });

  it("a missing or empty half yields no signature (the request is refused)", () => {
    const [c0, c1] = pqSigCookies(SIG, 3600);
    expect(pqSigFromCookies(new Request("https://c/", { headers: { cookie: jar([c0]) } }))).toBeNull();
    expect(pqSigFromCookies(new Request("https://c/", { headers: { cookie: jar([c1]) } }))).toBeNull();
    expect(pqSigFromCookies(new Request("https://c/", { headers: { cookie: `${jar([c0])}; ${PQ_COOKIE_1}=` } }))).toBeNull();
    expect(joinPqSig(splitPqSig(SIG)[0], undefined)).toBeNull();
  });

  it("only a <protected>.<signature> base64url shape is a signature", () => {
    expect(looksLikePqSig(SIG)).toBe(true);
    expect(looksLikePqSig("")).toBe(false);
    expect(looksLikePqSig("a.b.c")).toBe(false);
    expect(looksLikePqSig("has space.x")).toBe(false);
    expect(looksLikePqSig(`${prot}.${"A".repeat(9000)}`)).toBe(false);
  });

  it("pqSigFromRequest pairs the source with the token: header with header, cookie with cookie", () => {
    const cs = pqSigCookies(SIG, 3600);
    const both = new Request("https://c/", { headers: { authorization: "Bearer h", "x-citrate-pq-sig": SIG, cookie: jar(cs) } });
    expect(pqSigFromRequest(both)).toBe(SIG);
    const bearerOnly = new Request("https://c/", { headers: { authorization: "Bearer h", cookie: jar(cs) } });
    expect(pqSigFromRequest(bearerOnly)).toBeNull();
    expect(pqSigFromRequest(new Request("https://c/", { headers: { cookie: jar(cs) } }))).toBe(SIG);
  });
});
