---
created: 2026-11-30
branch: feat/v60-lq-wp10-tlc
author: Larry Klosowski
status: active
---

# Formal specs — citrate-comms

TLA+ models of the two safety-critical cores (`PLANSET/03_TLA_SPECS.md`). They formalize the
boundaries we *built* — the relay's delivery-service ordering and the audit chain — not OpenMLS's
internals (which we trust and pin, see `PLANSET/03` "what we deliberately do not formalize").

| Module | Mirrors | Key invariants |
|---|---|---|
| [`RelayCommitOrder.tla`](RelayCommitOrder.tla) | `comms-relay/src/lib.rs::{submit, offboard}` (`accepted_commit` + epoch advance + roster drop + MemberRemoved/RoleRevoked) and `comms-core/src/mls.rs` (epoch +1 per Commit; removed member loses the new secret) | `NoEpochFork`, `MonotoneEpoch`, `AppliedExists`, **`OffboardAtomic`** (WP-1.9: crypto membership and RBAC role flip together — no partial offboard), **`NoDecryptAfterOffboard`** (WP-1.9: a removed member never reaches its removal epoch), `ConvergenceOfActive` (liveness) |
| [`AuditChainIntegrity.tla`](AuditChainIntegrity.tla) | `comms-core/src/audit.rs::verify_integrity` | `GenesisZeroPrevHash`, `MonotoneSequence`, `ChainContiguity`, `RecordHashConsistent`, `NoDanglingPrevHash`, `AnchorMonotone` |

`RelayCommitOrder` was refreshed in **COMMS-S1 WP-1.9** to model the **atomic offboard** as a single Commit
that bundles the MLS Remove (crypto membership) and the superseding RoleAssertion (RBAC role). The model
keeps membership and role as separate state and proves they are always in lockstep (`OffboardAtomic`),
matching the runtime guarantee exercised by the `offboard_atomically_revokes_role_and_future_access` test.

**Deliberately NOT modeled — `ServerFrame::Notify` (E-5, advisory notification ping).** The WS transport
pushes a metadata-only `Notify { group_id, kind, group_seq }` to connected recipients when a Submit is
accepted. It is best-effort and **never ordering-relevant**: every total-order obligation modeled by
`RelayCommitOrder` attaches exclusively to `group_seq` on accepted envelopes, and a client that drops
every Notify frame observes an identical order. Adding it to the model would add states without adding
any checkable safety property, so the spec is unchanged — see the variant docs in
`crates/comms-relay/src/ws.rs` and `PLANSET/02` §3.5 duty 5.

## Status

**TLC runs in CI** (`.github/workflows/tla-models.yml`, LQ-WP10, 2026-11-30) with core's pinned
runner (`tlc_expect.py`, `tla_frame_lint.py`, tla2tools.jar v1.7.4). Before that the specs had never
been model checked, and neither one parsed. Two fixes were needed to make them run, and neither
changes what is modelled:

- `AuditChainIntegrity`: the action `Append(pl)` collided with `Sequences!Append`, so it is now
  `AppendRecord(pl)`.
- `RelayCommitOrder`: `-1` (the "no commit" marker) needs `Integers`, not `Naturals`.

Both models are bounded, so their last states have no successor: the configs set
`CHECK_DEADLOCK FALSE`. Results (TLC 2.19):

| Config | Expected | States |
|---|---|---:|
| `RelayCommitOrder` (all six invariants + `ConvergenceOfActive`) | pass | 3,029,737 |
| `RelayCommitOrder_MutRoleKept` (offboard keeps the role) | violated `OffboardAtomic` | 8 |
| `RelayCommitOrder_MutRemovedApplies` (a removed member keeps applying) | violated `NoDecryptAfterOffboard` | 206 |
| `AuditChainIntegrity` (MaxLen 6, Payloads {1, 2, 3}) | pass | 6,188 |
| `AuditChainIntegrity_MutTamperedHash` (hash leaves out the payload) | violated `RecordHashConsistent` | 2 |
| `AuditChainIntegrity_MutSeqSkip` (sequence skips) | violated `MonotoneSequence` | 2 |

`AnchorMonotone` (`anchor >= 0`) is weak: no mutant of `Anchor` can break it. A stronger
property (the anchor never decreases) would be an action property, not added here.

The same invariants are also exercised by the Rust tests:

- `NoEpochFork` ↔ `comms-relay` test `first_writer_wins_per_epoch`
- `MonotoneEpoch` ↔ `comms-core::mls` test `two_member_group_exchanges_a_message` (epoch advances by exactly 1)
- audit invariants ↔ `comms-core::audit` tests (`fresh_chain_verifies`, `tamper_with_event_is_detected`, `tamper_with_link_is_detected`)

## Running TLC

```
python3 formal/tlc_expect.py --all-specs     # every config against its EXPECT line
python3 formal/tlc_expect.py --self-test     # the runner's own tests
```

Env: `JAVA`, `TLA_JAR` (default `~/.tla/tla2tools.jar`), `TLA_JAR_SHA256` (CI pins it).
