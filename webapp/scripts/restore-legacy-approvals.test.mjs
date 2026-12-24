import assert from "node:assert/strict";
import test from "node:test";
import {
  reviewLegacyApprovals,
  restoreLegacyApprovals,
  validateSnapshot,
} from "./restore-legacy-approvals.mjs";

function row(patch = {}, callPatch = {}) {
  const record = {
    id: "approval", workspace_id: "room", tool_call_id: "invocation",
    requested_by_sub: "operator", decided_at: null, decided_by_sub: null,
    status: "pending", risk: "review", tool: "create_task", persona_id: null,
    payload_enc: null, created_at: "2026-01-01T00:00:00.000001+00:00",
    ...patch,
  };
  const call = {
    id: "invocation", workspace_id: "room", tool: "create_task",
    persona_id: null, approval_status: "pending", ...callPatch,
  };
  return {
    linked: true, slug: "room", owner_sub: "owner", binding: "comparison",
    record: JSON.stringify(record), call: JSON.stringify(call),
  };
}

test("report discloses counts and a digest only", () => {
  const summary = validateSnapshot([row()]);
  assert.deepEqual(Object.keys(summary).sort(), ["digest", "pending", "records"]);
  assert.equal(summary.pending, 1);
  assert.equal(summary.records, 1);
  assert.match(summary.digest, /^[a-f0-9]{64}$/);
  assert.deepEqual(validateSnapshot([row()]), summary);
  for (const change of [
    row({ created_at: "2026-01-01T00:00:00.000002+00:00" }),
    row({ risk: "high" }), row({}, { args_hash: "different" }),
    { ...row(), binding: "different" }, { ...row(), owner_sub: "different" },
  ]) {
    assert.notEqual(validateSnapshot([change]).digest, summary.digest);
  }
});

test("a complete historical decision stays distinct from a pending one", () => {
  const decision = status => row({
    status, decided_at: "2026-01-03T12:00:00Z", decided_by_sub: "reviewer",
  }, { approval_status: status });
  const yes = validateSnapshot([decision("approved")]);
  const no = validateSnapshot([decision("rejected")]);
  assert.equal(yes.pending + no.pending, 0);
  assert.notEqual(yes.digest, no.digest);
});

test("stop on incomplete or ambiguous decisions and unavailable identity", () => {
  for (const bad of [
    { ...row(), linked: false }, row({ payload_enc: "unexpected" }),
    row({ tool: "other" }), row({ tool: " " }, { tool: " " }),
    row({ persona_id: "different" }), row({ workspace_id: "different" }),
    row({ tool_call_id: "different" }), row({ requested_by_sub: null }),
    row({ decided_by_sub: "unexpected" }), row({ decided_at: "unexpected" }),
    row({ status: "unknown" }, { approval_status: "unknown" }),
    row({ status: "approved" }, { approval_status: "approved" }),
  ]) assert.throws(() => validateSnapshot([bad]), /restore stopped/);
  assert.throws(() => validateSnapshot([row(), row()]), /ambiguous/);
  assert.throws(() => validateSnapshot([row(), row({ id: "other" })]), /ambiguous/);
});

test("require two distinct copies and a deliberate review token", async () => {
  const copy = {};
  await assert.rejects(reviewLegacyApprovals(copy, copy), /distinct/);
  for (const invalid of [undefined, "", "abcd", "z".repeat(64)]) {
    assert.throws(() => restoreLegacyApprovals(copy, copy, invalid), /reviewed digest required/);
  }
});
