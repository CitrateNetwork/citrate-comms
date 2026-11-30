/**
 * Database TLS, decided in code (L9-WP17). Server-only.
 *
 * postgres-js reads `sslmode` from the URL, and `sslmode=require` (what DO and most providers
 * print) means TLS **without** certificate verification (`rejectUnauthorized: false`), so anyone
 * on the path can present their own certificate. In production the app therefore never lets the
 * URL decide:
 *
 * - `sslmode=disable|allow|prefer` or `ssl=false|0` is refused at start-up ({@link DB_TLS_REQUIRED});
 * - every other URL connects with `rejectUnauthorized: true`, against `DATABASE_CA_CERT` (PEM) when
 *   set (DO Managed Postgres signs with its own CA, so production needs it), else the system CAs.
 *
 * Outside production the URL stays in charge (local Postgres without TLS), unless
 * `DATABASE_CA_CERT` is set, which turns verification on there too.
 *
 * Errors never quote the URL: it carries the password.
 */

/** The refusal text when production would connect without verified TLS. */
export const DB_TLS_REQUIRED = "database TLS required";

/** The TLS settings handed to `postgres()`; `ssl` is absent when the URL decides. */
export type DbTlsOptions = { ssl?: { rejectUnauthorized: true; ca?: string } };

type Env = { NODE_ENV?: string; DATABASE_CA_CERT?: string };

const INSECURE_SSLMODES = new Set(["disable", "allow", "prefer"]);
const PEM_CERT = /^-----BEGIN CERTIFICATE-----\r?\n[\s\S]+\r?\n-----END CERTIFICATE-----\s*$/;

export function dbTlsOptions(databaseUrl: string, env: Env): DbTlsOptions {
  let parsed: URL;
  try {
    parsed = new URL(databaseUrl);
  } catch {
    throw new Error("the database URL must be a postgres:// URL");
  }
  if (parsed.protocol !== "postgres:" && parsed.protocol !== "postgresql:") {
    throw new Error("the database URL must be a postgres:// URL");
  }

  // A one-line PEM with literal "\n" escapes (how dashboards often store it) becomes real lines.
  const ca = env.DATABASE_CA_CERT?.replace(/\\n/g, "\n").trim();
  if (ca !== undefined && ca !== "" && !PEM_CERT.test(ca)) {
    throw new Error("DATABASE_CA_CERT must be a PEM certificate");
  }
  const verified = (): DbTlsOptions => ({
    ssl: ca ? { rejectUnauthorized: true, ca: `${ca}\n` } : { rejectUnauthorized: true },
  });

  if (env.NODE_ENV !== "production") {
    return ca ? verified() : {};
  }

  const sslmode = parsed.searchParams.get("sslmode")?.toLowerCase();
  const ssl = parsed.searchParams.get("ssl")?.toLowerCase();
  if ((sslmode && INSECURE_SSLMODES.has(sslmode)) || ssl === "false" || ssl === "0") {
    throw new Error(`${DB_TLS_REQUIRED}: the database URL turns TLS off (sslmode=${sslmode ?? "-"})`);
  }
  return verified();
}
