// Lock tripwire for the pnpm overrides that clear the webapp's high/critical advisories
// (webapp-deps-audit.yml runs `pnpm audit --prod --audit-level high`). If a lockfile change
// brings a vulnerable copy back, this fails before the audit job does.
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const lock = readFileSync(fileURLToPath(new URL("../../../pnpm-lock.yaml", import.meta.url)), "utf8");

/** Every version of `name` the lockfile resolves (package keys `  name@x.y.z:`). */
function lockedVersions(name: string): string[] {
  const re = new RegExp(`^  '?${name.replace(/[/@.]/g, (c) => `\\${c}`)}@(\\d+\\.\\d+\\.\\d+)[^:]*'?:`, "gm");
  return [...new Set([...lock.matchAll(re)].map((m) => m[1]!))];
}

function cmp(a: string, b: string): number {
  const pa = a.split(".").map(Number);
  const pb = b.split(".").map(Number);
  for (let i = 0; i < 3; i++) if (pa[i]! !== pb[i]!) return pa[i]! - pb[i]!;
  return 0;
}

describe("2026-12-09 overrides stay in force (cross-spawn, dompurify)", () => {
  it("cross-spawn resolves to >=7.1.2 (1 critical + 2 high Windows injection advisories)", () => {
    const versions = lockedVersions("cross-spawn");
    expect(versions.length).toBeGreaterThan(0);
    for (const v of versions) expect(cmp(v, "7.1.2"), v).toBeGreaterThanOrEqual(0);
  });
  it("dompurify resolves to >=3.5.0 (SAFE_FOR_TEMPLATES nested <form> bypass, high)", () => {
    const versions = lockedVersions("dompurify");
    expect(versions.length).toBeGreaterThan(0);
    for (const v of versions) expect(cmp(v, "3.5.0"), v).toBeGreaterThanOrEqual(0);
  });
});
