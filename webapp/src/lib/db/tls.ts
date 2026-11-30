/**
 * Database TLS for the app (L9-WP17). Server-only. The implementation lives in `tls-core.mjs`,
 * shared with the operator scripts; see that file for the rules.
 *
 * Production: the server certificate is always verified (against DATABASE_CA_CERT when set), and
 * a URL that turns TLS off is refused with {@link DB_TLS_REQUIRED}. Elsewhere the URL decides.
 */
export { DB_TLS_REQUIRED, dbTlsOptions } from "./tls-core.mjs";

/** The TLS settings handed to `postgres()`; `ssl` is absent when the URL decides. */
export type DbTlsOptions = { ssl?: { rejectUnauthorized: true; ca?: string } };
