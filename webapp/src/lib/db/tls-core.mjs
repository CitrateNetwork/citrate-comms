// @ts-check
/**
 * Database TLS, decided in code (L9-WP17). Server-only. Plain JS so the operator scripts
 * (`scripts/*.mjs`, run with plain Node) and the app (`tls.ts` re-exports this) share one
 * implementation.
 *
 * postgres-js reads `sslmode` from the URL, and `sslmode=require` (what DO and most providers
 * print) means TLS **without** certificate verification (`rejectUnauthorized: false`), so anyone
 * on the path can present their own certificate. Where it matters the code never lets the URL
 * decide:
 *
 * - `sslmode=disable|allow|prefer` or `ssl=false|0` is refused ({@link DB_TLS_REQUIRED});
 * - every other URL connects with `rejectUnauthorized: true`, against `DATABASE_CA_CERT` (PEM;
 *   one line with `\n` escapes is accepted) when set (DO Managed Postgres signs with its own CA),
 *   else the system CAs.
 *
 * The app applies that in production ({@link dbTlsOptions}); the scripts apply it to every
 * non-loopback database ({@link scriptTlsOptions}). Errors never quote the URL: it carries the
 * password.
 */

import { URL } from "node:url";

/** The refusal text when a connection would run without verified TLS. */
export const DB_TLS_REQUIRED = "database TLS required";

/**
 * @typedef {{ ssl?: { rejectUnauthorized: true, ca?: string } }} DbTlsOptions
 * @typedef {{ NODE_ENV?: string, DATABASE_CA_CERT?: string }} DbTlsEnv
 */

const INSECURE_SSLMODES = new Set(["disable", "allow", "prefer"]);
const PEM_CERT = /^-----BEGIN CERTIFICATE-----\r?\n[\s\S]+\r?\n-----END CERTIFICATE-----\s*$/;
const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);

/** @param {string} databaseUrl */
function parsePostgresUrl(databaseUrl) {
  let parsed;
  try {
    parsed = new URL(databaseUrl);
  } catch {
    throw new Error("the database URL must be a postgres:// URL");
  }
  if (parsed.protocol !== "postgres:" && parsed.protocol !== "postgresql:") {
    throw new Error("the database URL must be a postgres:// URL");
  }
  return parsed;
}

/** @param {DbTlsEnv} env @returns {string | undefined} */
function caFrom(env) {
  // A one-line PEM with literal "\n" escapes (how dashboards often store it) becomes real lines.
  const ca = env.DATABASE_CA_CERT?.replace(/\\n/g, "\n").trim();
  if (ca === undefined || ca === "") return undefined;
  if (!PEM_CERT.test(ca)) throw new Error("DATABASE_CA_CERT must be a PEM certificate");
  return ca;
}

/** @param {string | undefined} ca @returns {DbTlsOptions} */
function verified(ca) {
  return { ssl: ca ? { rejectUnauthorized: true, ca: `${ca}\n` } : { rejectUnauthorized: true } };
}

/** @param {URL} parsed @param {string | undefined} ca @returns {DbTlsOptions} */
function required(parsed, ca) {
  const sslmode = parsed.searchParams.get("sslmode")?.toLowerCase();
  const ssl = parsed.searchParams.get("ssl")?.toLowerCase();
  if ((sslmode && INSECURE_SSLMODES.has(sslmode)) || ssl === "false" || ssl === "0") {
    throw new Error(`${DB_TLS_REQUIRED}: the database URL turns TLS off (sslmode=${sslmode ?? "-"})`);
  }
  return verified(ca);
}

/**
 * The app's TLS options. Production: verified TLS, or a refusal. Elsewhere the URL decides (no
 * `ssl` key at all: `ssl: undefined` would switch TLS off in postgres-js), unless
 * `DATABASE_CA_CERT` is set.
 * @param {string} databaseUrl @param {DbTlsEnv} env @returns {DbTlsOptions}
 */
export function dbTlsOptions(databaseUrl, env) {
  const parsed = parsePostgresUrl(databaseUrl);
  const ca = caFrom(env);
  if (env.NODE_ENV !== "production") return ca ? verified(ca) : {};
  return required(parsed, ca);
}

/**
 * The operator scripts' TLS options. They run by hand against real databases with no NODE_ENV,
 * so every non-loopback database gets the production rule; a loopback one (local Postgres)
 * keeps its URL unless `DATABASE_CA_CERT` is set.
 * @param {string} databaseUrl @param {DbTlsEnv} env @returns {DbTlsOptions}
 */
export function scriptTlsOptions(databaseUrl, env) {
  const parsed = parsePostgresUrl(databaseUrl);
  const ca = caFrom(env);
  if (LOOPBACK_HOSTS.has(parsed.hostname)) return ca ? verified(ca) : {};
  return required(parsed, ca);
}
