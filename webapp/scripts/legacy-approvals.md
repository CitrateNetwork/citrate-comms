---
created: 2026-12-23T16:31:00-08:00
branch: codex/rm11-comms
author: Codex
status: proposed
sprint: MAINNET-980-RM11
---

# Rehearse a populated 0003 approval upgrade offline

The ordinary migration at 0004 adds a required tool to a table that can already
contain approvals. Keep the [existing preflight](check-approval-upgrade.sql)
and all historical migrations unchanged. A populated preflight must still stop
the direct upgrade. The [recovery module](restore-legacy-approvals.mjs) is
opt-in. It has no connection parameters, startup hook or deployment wiring.

## Prepare two isolated restores

1. Freeze writers and retain an immutable, tested 0003 backup, its identity,
   schema, journal and per-table row counts. Restore it in full as the
   read-only **source**. Confirm the expected legacy approvals and decisions.
2. Restore the same backup to a separate, disposable **target**. Defer only
   the data for `public.agent_approvals` during that restore. Keep its schema,
   tool calls and all other tables intact. Compare the two copies. Keep all
   workers, application clients, schedulers and integrations disconnected.
   Never clear an existing table or edit the journal.
3. On the target alone, check the empty-table prerequisite, then use the
   original Drizzle migration set through 0016. Verify the 17 journal entries
   and check all other tables against the backup, including expected schema
   transformations. Stop on unexplained changes. Recovery covers approval
   metadata only.
4. Supply two offline Drizzle PostgreSQL clients with default column names
   and query logging disabled. Limit the source to read-only access. Allow
   the target to read and lock the relevant tables and insert approval rows.
   Ensure roles can see every row. Keep parameter logs, digests and all
   backup contents private. Use the same PostgreSQL version on both restores.

## Review before writing

From an owner-controlled, offline session call
`await reviewLegacyApprovals(source, target)` from the module. This checks
both copies in read-only transactions and returns only the state, row count,
pending count and SHA-256 digest. Require `review-required`. The owner must
verify the original backup identity, every approval and call relationship,
actor and decision, the counts, and the handling of pending actions.
Record the digest with that review. It identifies the reviewed projection and
cannot authenticate a reviewer. Do not automate the transition to a write.

For each approval, the source of truth for tool and nullable persona is the
original tool call in the same workspace, linked by the original call ID.
The call must agree with the decision and any recorded caller. The target
must already have matching call data, workspace identity and persona
references. Unresolved links, duplicate calls, unknown or incomplete
decisions, unexpected history, changed records and batches above 10,000 rows
stop the operation. Keep the original and request individual owner review.

After separate approval to use the disposable target, call
`await restoreLegacyApprovals(source, target, reviewedDigest)` with the
recorded digest. The routine rechecks the records, locks the target tables,
inserts metadata in one transaction and checks the complete result before
commit. Require `restored` and matching counts and digest. An exact repeat
returns `already-restored`. A different or partial destination must stop.
Verify a further restore from the completed target snapshot. Compare the
source, both journals and the complete destination independently.

## Pending actions and rollback

0003 has no encrypted action payload. Preserve NULL in `payload_enc`, every
original status and timestamp, requester, decider, risk and ID. Never infer
an action from a hash, a runner job or redacted arguments. The existing
[inbox and decision handler](../src/lib/domain/approvals.ts) show missing
content as unreadable and stop approval with `bad_payload`. Leave those rows
pending. Any later disposition or new request requires a separate owner
decision through normal authorization. This process neither invokes an
action nor records a fresh decision.

On any failure, leave the source and backup untouched. Quarantine the target.
After a lost acknowledgement, recheck the destination against the reviewed
digest before retrying. For a clean rollback, recreate a separate isolated
restore from the original backup and verify all original counts and journal
entries. Never redirect traffic as part of this procedure. A native PostgreSQL
restore, owner disposition of pending requests and application-level
verification remain required before considering cutover.

Run the contract tests from the webapp directory with
`node --test scripts/restore-legacy-approvals.test.mjs`.
