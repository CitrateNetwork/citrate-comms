import { NextResponse } from "next/server";
import {
  ID_COOKIE,
  ACCESS_COOKIE,
  REFRESH_COOKIE,
  REFRESH_MAX_AGE,
  cookieValue,
  looksLikeJwt,
  looksLikeOpaqueToken,
  serializeAuthCookie,
  clearAuthCookie,
  pqSigCookies,
} from "@/lib/auth/cookies";
import { OIDC_PUBLIC, FLOW_COOKIE } from "@/lib/auth/config";
import { identityConfig, logIdentityRefusal, verifyIdentityToken } from "@/lib/auth/identity-token";

/**
 * OIDC Authorization Code + PKCE callback. Verifies the state cookie, exchanges the
 * code at the authority's token endpoint with the PKCE verifier, VERIFIES the id_token
 * (CONSUMER-VERIFIERS: RS256 under the authority JWKS AND the detached ML-DSA-65
 * `citrate_pq_sig` under the pinned key, then iss/aud/exp) and only then sets the
 * httpOnly id/signature/access cookies. verifySession re-verifies both halves on every
 * subsequent request. Member rows are created lazily on first workspace action /
 * invite-accept, so this route stays thin.
 */
export const runtime = "nodejs";

function tokenUrl(): string {
  const issuer = OIDC_PUBLIC.issuer.replace(/\/$/, "");
  return OIDC_PUBLIC.tokenUrl || `${issuer}/token`;
}

function fail(origin: string, reason: string) {
  const res = NextResponse.redirect(`${origin}/auth?error=${encodeURIComponent(reason)}`, { status: 303 });
  for (const c of Object.values(FLOW_COOKIE)) res.headers.append("set-cookie", clearAuthCookie(c));
  return res;
}

export async function GET(req: Request) {
  const url = new URL(req.url);
  const origin = url.origin;
  const code = url.searchParams.get("code");
  const state = url.searchParams.get("state");

  const expectedState = cookieValue(req, FLOW_COOKIE.state);
  const verifier = cookieValue(req, FLOW_COOKIE.verifier);
  const returnTo = cookieValue(req, FLOW_COOKIE.returnTo) || "/";
  if (!code || !state || !expectedState || state !== expectedState || !verifier) {
    return fail(origin, "invalid_state");
  }

  let idToken: string | undefined;
  let accessToken: string | undefined;
  let refreshToken: string | undefined;
  let pqSig: string | undefined;
  try {
    const body = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: `${origin}${OIDC_PUBLIC.redirectPath}`,
      client_id: OIDC_PUBLIC.clientId,
      code_verifier: verifier,
    });
    const r = await fetch(tokenUrl(), {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body,
      cache: "no-store",
    });
    if (!r.ok) return fail(origin, "token_exchange_failed");
    const j = (await r.json()) as {
      id_token?: string;
      citrate_pq_sig?: string;
      access_token?: string;
      refresh_token?: string;
      scope?: string;
    };
    idToken = j.id_token;
    pqSig = j.citrate_pq_sig;
    accessToken = j.access_token;
    refreshToken = j.refresh_token;
  } catch {
    return fail(origin, "token_exchange_error");
  }

  if (!idToken || !looksLikeJwt(idToken)) return fail(origin, "no_id_token");
  // CONSUMER-VERIFIERS: both signatures and the claims, before any cookie is set. A missing
  // citrate_pq_sig, a failing half, an unpinned key or an empty pin is refused here.
  const cfg = identityConfig();
  let payload: Record<string, unknown>;
  try {
    if (!cfg) throw new Error("identity verification is not configured");
    payload = await verifyIdentityToken(idToken, pqSig, cfg);
  } catch (e) {
    logIdentityRefusal("callback", e);
    return fail(origin, "id_token_refused");
  }
  if (!payload.sub) return fail(origin, "no_subject");

  // returnTo is a same-origin path only (anti open-redirect).
  const safeReturn = returnTo.startsWith("/") && !returnTo.startsWith("//") ? returnTo : "/";
  const res = NextResponse.redirect(`${origin}${safeReturn}`, { status: 303 });
  res.headers.append("set-cookie", serializeAuthCookie(ID_COOKIE, idToken, 60 * 60));
  for (const c of pqSigCookies(pqSig as string, 60 * 60)) res.headers.append("set-cookie", c);
  // The access token is OPAQUE (panva default) — validate with looksLikeOpaqueToken,
  // NOT looksLikeJwt (which would silently drop it).
  if (accessToken && looksLikeOpaqueToken(accessToken)) {
    res.headers.append("set-cookie", serializeAuthCookie(ACCESS_COOKIE, accessToken, 60 * 60));
  }
  // Refresh token (offline_access) → 14-day cookie; proxy.ts uses it to silently
  // re-mint the 1-hour id_token so the session survives past an hour.
  if (refreshToken && looksLikeOpaqueToken(refreshToken)) {
    res.headers.append("set-cookie", serializeAuthCookie(REFRESH_COOKIE, refreshToken, REFRESH_MAX_AGE));
  }
  for (const c of Object.values(FLOW_COOKIE)) res.headers.append("set-cookie", clearAuthCookie(c));
  return res;
}
