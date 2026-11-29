#!/usr/bin/env bash
# check_dalek_backend.sh: keeps the acceptance of RUSTSEC-2026-0620 honest.
#
# RUSTSEC-2026-0620: curve25519-dalek's AVX-512 backend can compute a wrong
# Edwards/Ristretto scalar multiplication on an attacker-chosen point (all
# versions 1.1.0 to 5.0.0; fixed in 5.1.0). Every other backend (serial, fiat,
# simd/AVX2) is correct, and x-only X25519 is unaffected.
#
# curve25519-dalek 4.1.3 stays in this workspace through ed25519-dalek 2.2
# (openmls_rust_crypto 0.6, openmls_basic_credential 0.6, comms-release) and
# x25519-dalek 2.0 (hpke-rs-rust-crypto 0.7). It IS compiled. 4.1.3 compiles the
# AVX-512 backend only when rustc is a nightly (its build.rs sets cfg(nightly)),
# so deny.toml accepts the advisory (EXPIRES 2027-02-28, issue #67) on the basis
# that every build here uses the pinned stable toolchain and no build config
# selects a vector backend or AVX-512 target features. This check fails when
# that basis stops being true:
#
# 1. toolchain: rust-toolchain.toml `channel` is an exact stable version
#    (1.N.M), Dockerfile.builder's RUST_VERSION and every workflow `toolchain:`
#    equal it, and no tracked build file names a nightly or beta toolchain;
# 2. flags: no tracked build file (workflows, Dockerfiles, .cargo/config*,
#    rust-toolchain*, Cargo.toml, build.rs, deploy/, scripts/) sets
#    `curve25519_dalek_backend` to simd, avx512 or unstable_avx512, enables
#    avx512ifma or avx512vl, or uses target-cpu=native;
# 3. lockfile: every curve25519-dalek in Cargo.lock is either >= 5.1.0 or on
#    the 4.x line the acceptance covers (a 5.0.x copy must be bumped, not
#    accepted), and at least one 4.x copy remains (otherwise the acceptance is
#    stale: remove the deny.toml entry, this check and its callers).
#
# Expiry is enforced by scripts/ci/accepted_advisories.sh from deny.toml.
# The same rules guard citrate-core (CI-health lane); keep them in step.
#
# Usage: check_dalek_backend.sh [--self-test]
# Exit:  0 ok, 1 check failed
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SELF="scripts/ci/check_dalek_backend.sh"

# The forbidden flag shapes (extended regex).
FLAG_RE='curve25519_dalek_backend[[:space:]]*=[[:space:]]*\\?"?(simd|avx512|unstable_avx512)|avx512ifma|avx512vl|target-cpu[[:space:]]*=?[[:space:]]*\\?"?native'
NIGHTLY_RE='(\+|toolchain[[:space:]]*[:=][[:space:]]*"?|channel[[:space:]]*=[[:space:]]*"?|RUSTUP_TOOLCHAIN[[:space:]]*[:=][[:space:]]*"?)(nightly|beta)'

# tracked <root> <pathspec>... : tracked files. safe.directory is set for this
# call only, so a checkout owned by another uid (the release step's container)
# still lists; any git failure is fatal, never an empty (blind) list.
tracked() {
  local root="$1"; shift
  git -c safe.directory="$root" -C "$root" ls-files -- "$@"
}

# build_files <root> : tracked files that can carry a toolchain or rustc flags.
build_files() {
  local out
  out="$(tracked "$1" \
    '.github/workflows/*' '*Dockerfile*' '.cargo/config' '.cargo/config.toml' \
    '*/.cargo/config' '*/.cargo/config.toml' 'rust-toolchain' 'rust-toolchain.toml' \
    'Cargo.toml' '*/Cargo.toml' 'build.rs' '*/build.rs' 'deploy/*' 'scripts/*')" || return 1
  # Blind-query control: the toolchain pin is always tracked.
  grep -q -x 'rust-toolchain.toml' <<<"$out" || return 1
  grep -v -x "$SELF" <<<"$out" || true
}

# check <root> : status 1 (reasons on stderr) when any rule fails.
check() {
  local root="$1" bad=0 pin f v lines files workflows
  if ! files="$(build_files "$root")" || ! workflows="$(tracked "$root" '.github/workflows/*')"; then
    echo "dalek guard: cannot list tracked files in $root (git failed or the list is blind)" >&2
    return 1
  fi
  pin="$(sed -n 's/^[[:space:]]*channel[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$root/rust-toolchain.toml" 2>/dev/null | head -1)"
  if ! [[ "$pin" =~ ^1\.[0-9]+\.[0-9]+$ ]]; then
    echo "dalek guard: rust-toolchain.toml channel '$pin' is not an exact stable version" >&2; bad=1
  fi
  if [ -f "$root/Dockerfile.builder" ]; then
    v="$(sed -n 's/^ARG RUST_VERSION=\(.*\)$/\1/p' "$root/Dockerfile.builder" | head -1)"
    if [ "$v" != "$pin" ]; then
      echo "dalek guard: Dockerfile.builder RUST_VERSION '$v' != pinned '$pin'" >&2; bad=1
    fi
  fi
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    while IFS= read -r v; do
      if [ "$v" != "$pin" ]; then
        echo "dalek guard: $f uses toolchain '$v', not the pinned '$pin'" >&2; bad=1
      fi
    done < <(sed -n 's/^[[:space:]]*toolchain:[[:space:]]*"\{0,1\}\([^"#[:space:]]*\)"\{0,1\}.*/\1/p' "$root/$f")
  done <<<"$workflows"
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    if lines="$(grep -n -E "$FLAG_RE" "$root/$f")"; then
      echo "dalek guard: $f selects a curve25519-dalek vector/AVX-512 backend or target-cpu=native:" >&2
      echo "$lines" >&2; bad=1
    fi
    if lines="$(grep -n -E "$NIGHTLY_RE" "$root/$f")"; then
      echo "dalek guard: $f names a nightly or beta toolchain:" >&2
      echo "$lines" >&2; bad=1
    fi
  done <<<"$files"
  local four=0
  while IFS= read -r v; do
    [ -n "$v" ] || continue
    case "$v" in
      4.*) four=$((four + 1)) ;;
      *)
        if [ "$(printf '%s\n5.1.0\n' "$v" | sort -V | head -1)" != "5.1.0" ]; then
          echo "dalek guard: curve25519-dalek $v in Cargo.lock is below 5.1.0 and not on the accepted 4.x line: bump it" >&2; bad=1
        fi
        ;;
    esac
  done < <(awk '/^\[\[package\]\]/ { n = "" } /^name = / { n = $3; gsub(/"/, "", n) }
               /^version = / && n == "curve25519-dalek" { v = $3; gsub(/"/, "", v); print v }' "$root/Cargo.lock")
  if [ "$four" -eq 0 ]; then
    echo "dalek guard: no curve25519-dalek 4.x left in Cargo.lock; the RUSTSEC-2026-0620 acceptance is stale (remove it, this check and its callers)" >&2; bad=1
  fi
  return "$bad"
}

self_test() {
  local d rc=0
  d="$(mktemp -d)"
  trap 'rm -rf "$d"' RETURN
  git -C "$d" init -q
  mkdir -p "$d/.github/workflows"
  printf '[toolchain]\nchannel = "1.96.0"\n' >"$d/rust-toolchain.toml"
  printf 'FROM x\nARG RUST_VERSION=1.96.0\n' >"$d/Dockerfile.builder"
  printf 'jobs:\n  t:\n    steps:\n      - with:\n          toolchain: "1.96.0"\n' >"$d/.github/workflows/ci.yml"
  printf '[[package]]\nname = "curve25519-dalek"\nversion = "4.1.3"\n\n[[package]]\nname = "curve25519-dalek"\nversion = "5.1.0"\n' >"$d/Cargo.lock"
  git -C "$d" add -A
  if ! check "$d" 2>/dev/null; then echo "self-test: the clean fixture failed"; rc=1; fi
  local case
  for case in \
    'env:\n  RUSTFLAGS: --cfg curve25519_dalek_backend="simd"' \
    'env:\n  RUSTFLAGS: --cfg curve25519_dalek_backend=\\"avx512\\"' \
    'env:\n  RUSTFLAGS: -C target-cpu=native' \
    'env:\n  RUSTFLAGS: -C target-feature=+avx512ifma,+avx512vl' \
    'run: cargo +nightly build' \
    'jobs:\n  n:\n    steps:\n      - with:\n          toolchain: nightly' \
    'jobs:\n  n:\n    steps:\n      - with:\n          toolchain: "1.95.0"'; do
    printf "$case\n" >"$d/.github/workflows/bad.yml"
    git -C "$d" add -A
    if check "$d" 2>/dev/null; then echo "self-test: accepted a bad workflow: $case"; rc=1; fi
    git -C "$d" rm -q --cached .github/workflows/bad.yml; rm "$d/.github/workflows/bad.yml"
  done
  mkdir -p "$d/.cargo"
  printf '[build]\nrustflags = ["-C", "target-cpu=native"]\n' >"$d/.cargo/config.toml"
  git -C "$d" add -A
  if check "$d" 2>/dev/null; then echo "self-test: accepted target-cpu=native in .cargo/config.toml"; rc=1; fi
  git -C "$d" rm -q --cached .cargo/config.toml; rm "$d/.cargo/config.toml"
  printf '[toolchain]\nchannel = "nightly-2026-11-01"\n' >"$d/rust-toolchain.toml"
  if check "$d" 2>/dev/null; then echo "self-test: accepted a nightly channel"; rc=1; fi
  printf '[toolchain]\nchannel = "1.96.0"\n' >"$d/rust-toolchain.toml"
  printf '[[package]]\nname = "curve25519-dalek"\nversion = "4.1.3"\n\n[[package]]\nname = "curve25519-dalek"\nversion = "5.0.0"\n' >"$d/Cargo.lock"
  if check "$d" 2>/dev/null; then echo "self-test: accepted curve25519-dalek 5.0.0"; rc=1; fi
  printf '[[package]]\nname = "curve25519-dalek"\nversion = "5.1.0"\n' >"$d/Cargo.lock"
  if check "$d" 2>/dev/null; then echo "self-test: a stale acceptance (no 4.x left) passed"; rc=1; fi
  printf '[[package]]\nname = "curve25519-dalek"\nversion = "4.1.3"\n' >"$d/Cargo.lock"
  if ! check "$d" 2>/dev/null; then echo "self-test: the restored clean fixture failed"; rc=1; fi
  rm -rf "$d/.git"
  if check "$d" 2>/dev/null; then echo "self-test: passed with no git listing (blind)"; rc=1; fi
  [ "$rc" -eq 0 ] && echo "check_dalek_backend self-test OK" >&2
  return "$rc"
}

if [ "${1:-}" = "--self-test" ]; then
  self_test
  exit $?
fi
check "$ROOT"
echo "dalek guard: pinned stable toolchain, no vector/AVX-512 backend flags, curve25519-dalek 4.x (accepted) or >= 5.1.0 only"
