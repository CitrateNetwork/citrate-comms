/**
 * RM-02C. For TWO offline restores of the same frozen 0003 backup only.
 * Keep the complete source untouched. In the disposable target, defer ONLY
 * agent_approvals data during restore, then run the normal 17 migrations.
 * See legacy-approvals.md for review, verification and rollback.
 */
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { sql } from "drizzle-orm";
import { readMigrationFiles } from "drizzle-orm/migrator";

const folder = fileURLToPath(new URL("../src/lib/db/migrations/", import.meta.url));
const maxRows = 10000;
class RestoreStop extends Error {}
const refuse = (reason) => { throw new RestoreStop("Legacy approval restore stopped: " + reason); };

// Driver errors may contain a query and bound records. Do not forward either.
async function guarded(source, target, digest) {
  try {
    return await restore(source, target, digest);
  } catch (error) {
    if (error instanceof RestoreStop) throw error;
    refuse("database or input error, verify the copies before retrying");
  }
}

async function query(tx, statement) {
  const result = await tx.execute(statement);
  return result.rows ?? result;
}

async function journal(tx, expected) {
  const rows = await query(tx, sql`
    SELECT hash, created_at::text AS stamp
    FROM drizzle.__drizzle_migrations ORDER BY id
  `);
  if (rows.length !== expected.length || rows.some((row, i) =>
    row.hash !== expected[i].hash || row.stamp !== String(expected[i].folderMillis))) {
    refuse("unexpected migration journal");
  }
}

// Keep microseconds in Postgres text. A JavaScript Date would round them away.
// The source has no payload. Never derive one from redacted arguments or hashes.
const reference = sql`
  (to_jsonb(c) - 'args_redacted')::text AS call, w.slug, w.owner_sub,
  encode(sha256(convert_to(jsonb_build_array(c.args_redacted, p.key, p.created_by)::text,
    'UTF8')), 'hex') AS binding`;

async function snapshot(tx, legacy) {
  const columns = await query(tx, sql`
    SELECT attname FROM pg_catalog.pg_attribute
    WHERE attrelid = 'public.agent_approvals'::regclass AND attnum > 0 AND NOT attisdropped
    ORDER BY attnum
  `);
  const names = ["id", "workspace_id", "tool_call_id", "risk", "requested_by_sub",
    "decided_by_sub", "status", "created_at", "decided_at"];
  if (!legacy) names.push("tool", "payload_enc", "persona_id");
  if (columns.length !== names.length || columns.some((r, i) => r.attname !== names[i])) {
    refuse("unexpected approval schema");
  }
  const shape = legacy
    ? sql`to_jsonb(a) || jsonb_build_object(
        'tool', c.tool, 'persona_id', c.persona_id, 'payload_enc', NULL)`
    : sql`to_jsonb(a)`;
  const rows = await query(tx, sql`
    SELECT (${shape})::text AS record,
           ${reference},
           (c.tool IS NOT NULL AND btrim(c.tool) <> ''
            AND c.approval_status = a.status
            AND (c.invoked_by_sub IS NULL OR c.invoked_by_sub = a.requested_by_sub)
            AND (c.persona_id IS NULL OR p.id IS NOT NULL)
            AND w.id IS NOT NULL) AS linked
      FROM public.agent_approvals a
      LEFT JOIN public.agent_tool_calls c
        ON c.workspace_id = a.workspace_id AND c.id = a.tool_call_id
      LEFT JOIN public.agent_personas p
        ON p.workspace_id = c.workspace_id AND p.id = c.persona_id
      LEFT JOIN public.workspaces w ON w.id = a.workspace_id
     ORDER BY a.id LIMIT ${maxRows + 1}
  `);
  if (rows.length > maxRows) refuse("requires a separately reviewed large-batch restore");
  return rows;
}

export function validateSnapshot(rows) {
  const ids = new Set();
  const calls = new Set();
  let pending = 0;
  for (const row of rows) {
    if (row.linked !== true || !row.call) refuse("unresolved workspace, actor, tool, persona or decision");
    const a = JSON.parse(row.record);
    const c = JSON.parse(row.call);
    if (!a.id || !a.workspace_id || !a.tool_call_id || !a.requested_by_sub ||
        a.workspace_id !== c.workspace_id || a.tool_call_id !== c.id ||
        a.tool !== c.tool || !a.tool?.trim() || a.persona_id !== c.persona_id ||
        a.payload_enc !== null || c.approval_status !== a.status) {
      refuse("approval identity or tool does not match");
    }
    if (ids.has(a.id) || calls.has(a.tool_call_id)) refuse("ambiguous approval or call");
    ids.add(a.id);
    calls.add(a.tool_call_id);
    if (a.status === "pending") {
      if (a.decided_at !== null || a.decided_by_sub !== null) refuse("pending decision has a decider");
      pending++;
    } else if (!["approved", "rejected"].includes(a.status) || !a.decided_at || !a.decided_by_sub) {
      refuse("incomplete decision");
    }
  }
  // Stable key order for clients with different result object representations.
  const projection = rows.map(r => [r.record, r.call, r.slug, r.owner_sub, r.binding]);
  const digest = createHash("sha256").update(JSON.stringify(projection)).digest("hex");
  return { records: rows.length, pending, digest };
}

async function restore(source, target, reviewedDigest) {
  if (source === target) refuse("two distinct offline restores required");
  const steps = readMigrationFiles({ migrationsFolder: folder });
  if (steps.length !== 17) refuse("revalidate against the new migration set");
  const rows = await source.transaction(async tx => {
    await tx.execute(sql`SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY`);
    await tx.execute(sql`SET LOCAL TIME ZONE 'UTC'`);
    await tx.execute(sql`SET LOCAL row_security = off`);
    await journal(tx, steps.slice(0, 4));
    return snapshot(tx, true);
  });
  const review = validateSnapshot(rows);
  if (!review.records) refuse("empty source, use ordinary migrations instead");
  if (reviewedDigest !== undefined && reviewedDigest !== review.digest) refuse("source changed since review");

  return target.transaction(async tx => {
    if (reviewedDigest === undefined) {
      await tx.execute(sql`SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY`);
    }
    await tx.execute(sql`SET LOCAL TIME ZONE 'UTC'`);
    await tx.execute(sql`SET LOCAL row_security = off`);
    await tx.execute(sql`SET LOCAL lock_timeout = '5s'`);
    if (reviewedDigest !== undefined) await tx.execute(sql`LOCK TABLE drizzle.__drizzle_migrations, public.workspaces,
      public.agent_personas, public.agent_tool_calls, public.agent_approvals
      IN SHARE ROW EXCLUSIVE MODE`);
    await journal(tx, steps);
    const custom = await query(tx, sql`
      SELECT 1 FROM pg_catalog.pg_trigger
        WHERE tgrelid = 'public.agent_approvals'::regclass AND NOT tgisinternal
      UNION ALL SELECT 1 FROM pg_catalog.pg_rewrite
        WHERE ev_class = 'public.agent_approvals'::regclass
      LIMIT 1
    `);
    if (custom.length) refuse("unexpected destination triggers or rules");
    const existing = await snapshot(tx, false);
    if (existing.length) {
      if (validateSnapshot(existing).digest !== review.digest) refuse("destination is not an exact replay");
      return { ...review, state: "already-restored" };
    }
    // Pass only approval metadata. The target must already contain every matching
    // workspace, persona and call from the same backup. No action is executed.
    const json = "[" + rows.map(row => row.record).join(",") + "]";
    const links = await query(tx, sql`
      SELECT ${reference}
        FROM jsonb_populate_recordset(NULL::public.agent_approvals, ${json}::jsonb) a
        JOIN public.agent_tool_calls c ON c.id = a.tool_call_id AND c.workspace_id = a.workspace_id
        JOIN public.workspaces w ON w.id = c.workspace_id
        LEFT JOIN public.agent_personas p ON p.id = c.persona_id AND p.workspace_id = c.workspace_id
       WHERE c.persona_id IS NULL OR p.id IS NOT NULL
       ORDER BY a.id
    `);
    if (links.length !== rows.length || links.some((x, i) =>
      x.call !== rows[i].call || x.binding !== rows[i].binding ||
      x.slug !== rows[i].slug || x.owner_sub !== rows[i].owner_sub)) {
      refuse("destination references differ from the backup");
    }
    if (reviewedDigest === undefined) return { ...review, state: "review-required" };
    await tx.execute(sql`
      INSERT INTO public.agent_approvals
        (id, workspace_id, tool_call_id, risk, requested_by_sub, decided_by_sub,
         status, created_at, decided_at, tool, payload_enc, persona_id)
      SELECT id, workspace_id, tool_call_id, risk, requested_by_sub, decided_by_sub,
             status, created_at, decided_at, tool, NULL, persona_id
        FROM jsonb_populate_recordset(NULL::public.agent_approvals, ${json}::jsonb)
    `);
    const after = validateSnapshot(await snapshot(tx, false));
    if (after.digest !== review.digest) refuse("readback differs from the reviewed source");
    return { ...after, state: "restored" };
  });
}

export function reviewLegacyApprovals(source, target) {
  return guarded(source, target);
}

export function restoreLegacyApprovals(source, target, reviewedDigest) {
  if (!/^[a-f0-9]{64}$/.test(reviewedDigest ?? "")) refuse("reviewed digest required");
  return guarded(source, target, reviewedDigest);
}
