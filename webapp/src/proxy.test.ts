/**
 * The request gate (src/proxy.ts): CSP on every response (PBA-L3c-008) and the
 * same-origin guard on cookie-authenticated API mutations (PBA-L3c-026).
 */
import { describe, it, expect, vi, afterEach } from "vitest";
import { NextRequest } from "next/server";
// CONSUMER-VERIFIERS: the silent refresh verifies the refreshed id_token (RS256 + the pinned
// ML-DSA-65 half) before forwarding it. The production pin is empty until the soak key sitting;
// the test authority's key is pinned here.
vi.mock("@/lib/auth/identity-pq-pin", async () => {
  const { authority: a } = await import("@/lib/auth/__fixtures__/dualToken");
  return { IDENTITY_PQ_PIN: a().pq.pin };
});
import proxy from "./proxy";
import { buildCsp } from "@/lib/security/csp";
import { commsSessionCookies, jwksBody, pqSigner, signDual, tamperPqSig } from "@/lib/auth/__fixtures__/dualToken";

const COOKIE = "cc_oidc_id=aaa.bbb.ccc";
const mk = (path: string, init: { method?: string; headers?: Record<string, string> } = {}) =>
  new NextRequest(`https://comms.example${path}`, { method: init.method ?? "GET", headers: { host: "comms.example", ...(init.headers ?? {}) } });

describe("proxy: Content-Security-Policy (PBA-L3c-008)", () => {
  it("every page response carries a nonce'd CSP, forwarded to SSR too", async () => {
    const res = await proxy(mk("/w/acme/comms"));
    const csp = res.headers.get("content-security-policy");
    expect(csp).toBeTruthy();
    const nonce = /'nonce-([^']+)'/.exec(csp!)?.[1];
    expect(nonce).toBeTruthy();
    expect(res.headers.get("x-middleware-request-content-security-policy")).toBe(csp);
    expect(res.headers.get("x-middleware-request-x-nonce")).toBe(nonce);
    const again = (await proxy(mk("/w/acme/comms"))).headers.get("content-security-policy");
    expect(again).not.toBe(csp); // fresh nonce per request
  });

  it("public/auth surfaces get the CSP too (unsubscribe, auth callback)", async () => {
    for (const p of ["/unsubscribe?t=x", "/auth/callback?code=1"]) {
      expect((await proxy(mk(p))).headers.get("content-security-policy"), p).toContain("script-src");
    }
  });

  it("the policy never allows inline or eval'd script, framing, plugins or base hijack", () => {
    const csp = buildCsp("N0nce", { NEXT_PUBLIC_OIDC_ISSUER: "https://auth.example/oidc" });
    const script = /script-src ([^;]+)/.exec(csp)![1]!;
    expect(script).toContain("'nonce-N0nce'");
    expect(script).toContain("'strict-dynamic'");
    expect(script).not.toContain("unsafe-inline");
    expect(csp).not.toContain("unsafe-eval");
    expect(csp).toContain("object-src 'none'");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).toContain("base-uri 'self'");
    expect(csp).toMatch(/connect-src 'self' https:\/\/auth\.example(;|$)/);
  });
});

describe("proxy: cross-site mutation guard (PBA-L3c-026)", () => {
  const api = "/api/workspaces/w1/accounts";
  it("refuses a cross-site, cookie-authenticated POST", async () => {
    const res = await proxy(mk(api, { method: "POST", headers: { cookie: COOKIE, "sec-fetch-site": "cross-site" } }));
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({ error: "cross-origin request refused" });
  });
  it("refuses a same-site SIBLING subdomain and a foreign Origin without fetch-metadata", async () => {
    expect((await proxy(mk(api, { method: "PATCH", headers: { cookie: COOKIE, "sec-fetch-site": "same-site" } }))).status).toBe(403);
    expect((await proxy(mk(api, { method: "DELETE", headers: { cookie: COOKIE, origin: "https://other.example" } }))).status).toBe(403);
  });
  it("admits same-origin mutations, safe methods, bearer-token and cookie-less callers", async () => {
    const ok = (r: Response) => r.status !== 403;
    expect(ok(await proxy(mk(api, { method: "POST", headers: { cookie: COOKIE, "sec-fetch-site": "same-origin" } })))).toBe(true);
    expect(ok(await proxy(mk(api, { method: "POST", headers: { cookie: COOKIE, origin: "https://comms.example" } })))).toBe(true);
    expect(ok(await proxy(mk(api, { method: "GET", headers: { cookie: COOKIE, "sec-fetch-site": "cross-site" } })))).toBe(true);
    expect(ok(await proxy(mk(api, { method: "POST", headers: { cookie: COOKIE, authorization: "Bearer x", "sec-fetch-site": "cross-site" } })))).toBe(true);
    expect(ok(await proxy(mk("/api/unsubscribe", { method: "POST", headers: { "sec-fetch-site": "cross-site" } })))).toBe(true);
  });
});

describe("proxy: CORS-simple body types on cookie-auth mutations (PBA-L3c-026)", () => {
  it("415 for a same-origin text/plain POST that rides the cookie; JSON passes", async () => {
    const r = await proxy(mk("/api/workspaces/w1/accounts", { method: "POST", headers: { cookie: COOKIE, "sec-fetch-site": "same-origin", "content-type": "text/plain" } }));
    expect(r.status).toBe(415);
    const ok = await proxy(mk("/api/workspaces/w1/accounts", { method: "POST", headers: { cookie: COOKIE, "sec-fetch-site": "same-origin", "content-type": "application/json" } }));
    expect(ok.status).not.toBe(415);
  });
});

describe("proxy: silent refresh carries and verifies the ML-DSA-65 half (CONSUMER-VERIFIERS)", () => {
  const ISSUER = "https://auth.citrate.test";
  const AUD = "citrate-comms-web";
  let tokenResponse: () => Record<string, unknown> = () => ({});
  const calls: string[] = [];
  function setup() {
    calls.length = 0;
    vi.stubEnv("OIDC_ISSUER", ISSUER);
    vi.stubEnv("OIDC_AUDIENCE", AUD);
    vi.stubEnv("OIDC_JWKS_URL", `${ISSUER}/jwks`);
    vi.stubGlobal("fetch", async (input: RequestInfo | URL) => {
      const url = String(input instanceof Request ? input.url : input);
      calls.push(url);
      if (url === `${ISSUER}/jwks`) return Response.json(jwksBody());
      if (url === `${ISSUER}/token`) return Response.json(tokenResponse());
      return new Response("not found", { status: 404 });
    });
  }
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.unstubAllEnvs();
  });
  const mint = (signers: Parameters<typeof signDual>[1] = {}) => {
    const now = Math.floor(Date.now() / 1000);
    return signDual({ sub: "did:cit:U1", iss: ISSUER, aud: AUD, iat: now, exp: now + 3600 }, signers);
  };
  const page = (cookie: string) => mk("/w/acme/comms", { headers: { cookie } });
  const idSet = (r: Response) => r.headers.getSetCookie().filter((c) => c.startsWith("cc_oidc_id="));

  it("forwards and sets the refreshed id_token together with both signature halves when both verify", async () => {
    setup();
    const t = mint();
    tokenResponse = () => ({ id_token: t.idToken, citrate_pq_sig: t.pqSig, refresh_token: "rt2", access_token: "at2" });
    const r = await proxy(page("cc_oidc_refresh=rt1"));
    expect(idSet(r)).toHaveLength(1);
    const set = r.headers.getSetCookie().map((c) => c.split(";")[0]);
    for (const [name, value] of commsSessionCookies(t)) expect(set).toContain(`${name}=${encodeURIComponent(value)}`);
    const forwarded = r.headers.get("x-middleware-request-cookie") ?? "";
    for (const [name, value] of commsSessionCookies(t)) expect(forwarded).toContain(`${name}=${value}`);
  });

  it("does NOT forward or set a refreshed id_token that arrives without citrate_pq_sig", async () => {
    setup();
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});
    const t = mint();
    tokenResponse = () => ({ id_token: t.idToken, refresh_token: "rt2" });
    const r = await proxy(page("cc_oidc_refresh=rt1"));
    errors.mockRestore();
    expect(idSet(r)).toHaveLength(0);
    expect(r.headers.get("x-middleware-request-cookie") ?? "").not.toContain(t.idToken);
  });

  it("does NOT forward a refreshed id_token whose ML-DSA-65 half is tampered or from an unpinned key", async () => {
    setup();
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});
    const t = mint();
    const u = mint({ pq: pqSigner("citrate-pq-unpinned") });
    for (const body of [
      { id_token: t.idToken, citrate_pq_sig: tamperPqSig(t.pqSig) },
      { id_token: u.idToken, citrate_pq_sig: u.pqSig },
    ]) {
      tokenResponse = () => body;
      const r = await proxy(page("cc_oidc_refresh=rt1"));
      expect(idSet(r)).toHaveLength(0);
      expect(r.headers.get("x-middleware-request-cookie") ?? "").not.toContain(body.id_token);
    }
    errors.mockRestore();
  });

  it("refreshes a session whose id cookie is fresh but carries no signature halves (pre-upgrade)", async () => {
    setup();
    const old = mint();
    const t = mint();
    tokenResponse = () => ({ id_token: t.idToken, citrate_pq_sig: t.pqSig });
    const r = await proxy(page(`cc_oidc_id=${old.idToken}; cc_oidc_refresh=rt1`));
    expect(calls).toContain(`${ISSUER}/token`);
    expect(idSet(r)).toHaveLength(1);
  });
});
