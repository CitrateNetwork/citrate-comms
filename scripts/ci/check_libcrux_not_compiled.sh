#!/usr/bin/env bash
# check_libcrux_not_compiled.sh: keeps the lockfile-only acceptance of
# RUSTSEC-2026-0330 / RUSTSEC-2026-0331 (libcrux-kem 0.0.9) honest.
#
# libcrux-kem 0.0.9 is in Cargo.lock only through hpke-rs-libcrux 0.7.0, an
# optional hpke-rs 0.7 backend that this workspace does not enable. deny.toml
# accepts both advisories on that basis (EXPIRES 2027-02-26, issue #67). This
# check fails when that basis stops being true:
#
# 1. hpke-rs-libcrux or libcrux-kem enters the compiled graph: `cargo tree -i`
#    with --all-features --target all and normal, build and dev edges must
#    print nothing (the acceptance no longer covers it);
# 2. no libcrux-kem below 0.0.10 is left in Cargo.lock (the acceptance is
#    stale: remove the two deny.toml entries, this check, and its callers).
#
# Expiry is enforced by scripts/ci/accepted_advisories.sh from deny.toml.
#
# Usage: check_libcrux_not_compiled.sh [--self-test]
# Exit:  0 ok, 1 check failed
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

CRATES=(hpke-rs-libcrux libcrux-kem)

# inverse_tree <crate> : the compiled-graph users of <crate> (empty = not compiled).
inverse_tree() {
  cargo tree --locked -q -i "$1" --all-features --target all -e normal,build,dev
}

# old_kem_in_lock : libcrux-kem versions below 0.0.10 in Cargo.lock.
old_kem_in_lock() {
  awk '
    /^\[\[package\]\]/ { name = "" }
    /^name = / { name = $3; gsub(/"/, "", name) }
    /^version = / && name == "libcrux-kem" {
      v = $3; gsub(/"/, "", v); split(v, p, ".")
      if (p[1] + 0 == 0 && p[2] + 0 == 0 && p[3] + 0 < 10) print v
    }
  ' Cargo.lock
}

if [ "${1:-}" = "--self-test" ]; then
  # Negative control: the same query must see hpke-rs-rust-crypto, the sibling
  # hpke-rs backend that IS compiled (via openmls_rust_crypto), so an empty result
  # above means "not compiled", not "the query is blind".
  if [ -z "$(inverse_tree hpke-rs-rust-crypto)" ]; then
    echo "self-test: cargo tree -i hpke-rs-rust-crypto printed nothing; the guard query is blind" >&2
    exit 1
  fi
  echo "check_libcrux_not_compiled self-test OK (query sees hpke-rs-rust-crypto)" >&2
  exit 0
fi

rc=0
if [ -z "$(old_kem_in_lock)" ]; then
  echo "no libcrux-kem < 0.0.10 in Cargo.lock: the RUSTSEC-2026-0330/0331 acceptance is stale;" \
       "remove it from deny.toml along with this check (#67)" >&2
  rc=1
fi
for c in "${CRATES[@]}"; do
  if ! out="$(inverse_tree "$c" 2>&1)"; then
    echo "cargo tree -i $c failed:" >&2; echo "$out" >&2; rc=1; continue
  fi
  if [ -n "$out" ]; then
    echo "$c is in the compiled graph; the lockfile-only RUSTSEC-2026-0330/0331 acceptance" \
         "no longer holds:" >&2
    echo "$out" >&2
    rc=1
  fi
done
[ "$rc" -eq 0 ] && echo "libcrux-kem $(old_kem_in_lock | tr '\n' ' ')is lockfile-only (not compiled)" >&2
exit "$rc"
