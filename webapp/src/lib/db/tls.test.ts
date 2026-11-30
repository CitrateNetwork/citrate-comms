import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dbTlsOptions, DB_TLS_REQUIRED } from "./tls";

const PROD = { NODE_ENV: "production" };
const DEV = { NODE_ENV: "development" };
const PEM = "-----BEGIN CERTIFICATE-----\nMIIBfake\n-----END CERTIFICATE-----\n";
const SECRET = "s3cr3t-pass";
const url = (q: string) => `postgres://app:${SECRET}@db.example.internal:25061/app${q}`;

describe("database TLS (production)", () => {
  it("refuses_non_tls_url_in_production", () => {
    for (const q of ["?sslmode=disable", "?sslmode=allow", "?sslmode=prefer", "?ssl=false", "?ssl=0"]) {
      expect(() => dbTlsOptions(url(q), PROD), q).toThrow(DB_TLS_REQUIRED);
    }
  });

  it("verifies the server certificate even when the URL only says require", () => {
    // postgres-js maps sslmode=require to rejectUnauthorized: false; the app never does.
    for (const q of ["", "?sslmode=require", "?sslmode=verify-ca", "?sslmode=verify-full"]) {
      const o = dbTlsOptions(url(q), PROD);
      expect(o.ssl, q).toEqual({ rejectUnauthorized: true });
    }
  });

  it("accepts_verify_full and pins the CA when one is given", () => {
    const o = dbTlsOptions(url("?sslmode=verify-full"), { ...PROD, DATABASE_CA_CERT: PEM });
    expect(o.ssl).toEqual({ rejectUnauthorized: true, ca: PEM });
  });

  it("takes a one-line PEM with escaped newlines", () => {
    const oneLine = PEM.trim().replace(/\n/g, "\\n");
    expect(oneLine).not.toContain("\n");
    const o = dbTlsOptions(url(""), { ...PROD, DATABASE_CA_CERT: oneLine });
    expect(o.ssl).toEqual({ rejectUnauthorized: true, ca: PEM });
  });

  it("refuses a CA that is not a PEM certificate", () => {
    expect(() => dbTlsOptions(url(""), { ...PROD, DATABASE_CA_CERT: "not a cert" })).toThrow(
      /DATABASE_CA_CERT/,
    );
  });

  it("refuses a URL that is not postgres", () => {
    expect(() => dbTlsOptions("http://db.example.internal/app", PROD)).toThrow(/postgres/);
    expect(() => dbTlsOptions("not a url", PROD)).toThrow(/postgres/);
  });

  it("never puts the URL or its password in an error", () => {
    for (const bad of [url("?sslmode=disable"), `mysql://app:${SECRET}@h/db`]) {
      try {
        dbTlsOptions(bad, PROD);
        throw new Error("expected a refusal");
      } catch (e) {
        expect(String(e)).not.toContain(SECRET);
        expect(String(e)).not.toContain("db.example.internal");
      }
    }
  });
});

describe("database TLS (development and tests)", () => {
  it("leaves the URL in charge outside production (no ssl key at all)", () => {
    // `ssl: undefined` would switch TLS OFF in postgres-js, so the key must be absent.
    for (const q of ["", "?sslmode=disable", "?sslmode=require"]) {
      const o = dbTlsOptions(url(q), DEV);
      expect("ssl" in o, q).toBe(false);
    }
    expect("ssl" in dbTlsOptions(url(""), {})).toBe(false);
  });

  it("verifies against the given CA outside production too", () => {
    const o = dbTlsOptions(url("?sslmode=require"), { ...DEV, DATABASE_CA_CERT: PEM });
    expect(o.ssl).toEqual({ rejectUnauthorized: true, ca: PEM });
  });
});

describe("the app client", () => {
  it("passes the TLS options to postgres", () => {
    const src = readFileSync(fileURLToPath(new URL("./client.ts", import.meta.url)), "utf8");
    expect(src).toMatch(/dbTlsOptions\(url, process\.env\)/);
  });
});
