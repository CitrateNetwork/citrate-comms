import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { scriptTlsOptions } from "./tls-core.mjs";
import { dbTlsOptions as fromTs } from "./tls";

const PEM = "-----BEGIN CERTIFICATE-----\nMIIBfake\n-----END CERTIFICATE-----\n";
const SECRET = "s3cr3t-pass";

describe("operator scripts: database TLS", () => {
  it("verifies a remote database whatever NODE_ENV says", () => {
    for (const env of [{}, { NODE_ENV: "development" }, { NODE_ENV: "production" }]) {
      const o = scriptTlsOptions(`postgres://a:${SECRET}@db.example.internal:25060/app?sslmode=require`, env);
      expect(o.ssl).toEqual({ rejectUnauthorized: true });
    }
  });

  it("refuses a remote URL that turns TLS off", () => {
    expect(() => scriptTlsOptions(`postgres://a:${SECRET}@db.example.internal/app?sslmode=disable`, {})).toThrow(
      /database TLS required/,
    );
  });

  it("pins DATABASE_CA_CERT", () => {
    const o = scriptTlsOptions("postgres://a:b@db.example.internal/app", { DATABASE_CA_CERT: PEM });
    expect(o.ssl).toEqual({ rejectUnauthorized: true, ca: PEM });
  });

  it("leaves a loopback database to its URL (local Postgres without TLS)", () => {
    for (const host of ["localhost", "127.0.0.1", "[::1]"]) {
      const o = scriptTlsOptions(`postgres://a:b@${host}:5432/app_test?sslmode=disable`, {});
      expect("ssl" in o, host).toBe(false);
    }
  });

  it("never quotes the URL in an error", () => {
    try {
      scriptTlsOptions(`postgres://a:${SECRET}@db.example.internal/app?sslmode=disable`, {});
      throw new Error("expected a refusal");
    } catch (e) {
      expect(String(e)).not.toContain(SECRET);
    }
  });

  it("the app and the scripts share one implementation", () => {
    const src = readFileSync(fileURLToPath(new URL("./tls.ts", import.meta.url)), "utf8");
    expect(src).toMatch(/from "\.\/tls-core\.mjs"/);
    expect(fromTs("postgres://a:b@h/db", { NODE_ENV: "production" }).ssl).toEqual({ rejectUnauthorized: true });
  });

  it("both operator scripts pass the TLS options to postgres", () => {
    for (const s of ["db-migrate.mjs", "harden-attachment-store.mjs"]) {
      const src = readFileSync(fileURLToPath(new URL(`../../../scripts/${s}`, import.meta.url)), "utf8");
      expect(src, s).toMatch(/scriptTlsOptions\(url, process\.env\)/);
    }
  });
});
