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
#    avx512ifma or avx512vl, uses target-cpu=native, sets RUSTC_BOOTSTRAP (any
#    value), or forces cfg(nightly) (`--cfg nightly` in any RUSTFLAGS form,
#    `rustc-cfg=nightly` from a build.rs): on a stable rustc those two together
#    still compile the 4.1.3 AVX-512 code;
#    The scan covers all of .github/, Dockerfiles and compose files, every
#    TOML, .cargo/config, build.rs, shell scripts anywhere, Makefiles,
#    justfiles, env files, deploy/ and scripts/, both line by line and after
#    normalizing quotes, list syntax, line breaks and \x1f/\037/\u001f
#    separators, so multi-line and encoded forms are caught; rustup
#    default/override set/run/install of nightly or beta is refused; a tracked
#    legacy `rust-toolchain` file fails (rustup prefers it); a scanned file
#    that is not valid UTF-8 fails (it cannot be read as text);
# 3. lockfile: every curve25519-dalek in Cargo.lock is either >= 5.1.0 or on
#    the 4.x line the acceptance covers (a 5.0.x copy must be bumped, not
#    accepted), and at least one 4.x copy remains (otherwise the acceptance is
#    stale: remove the deny.toml entry, this check and its callers).
#
# Expiry is enforced by scripts/ci/accepted_advisories.sh from deny.toml (the
# one place the date lives). A file scan cannot see org or repo Actions
# variables or the runner's environment; the acceptance also relies on none of
# them setting RUSTC_BOOTSTRAP, RUSTFLAGS, RUSTC or a toolchain (checked by
# hand 2026-11-29: the repo defines no Actions variables), and the semantic
# build check (check_dalek_build.py) covers whatever the CI env really does.
# The same rules guard citrate-core (CI-health lane); keep them in step.
#
# Usage: check_dalek_backend.sh [--self-test]
# Exit:  0 ok, 1 check failed
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SELF="scripts/ci/check_dalek_backend.sh"

# The refused build settings, one "label<TAB>extended regex" per line (the
# same list as citrate-core scripts/check-dalek-avx512.py, REFUSED). Matched
# case-insensitively, so AVX512IFMA, Rustc_Bootstrap etc. are refused too.
# RUSTC_BOOTSTRAP and a forced nightly cfg are refused because on a stable
# rustc `RUSTFLAGS="--cfg nightly"` plus RUSTC_BOOTSTRAP=1 builds 4.1.3 with
# the AVX-512 code compiled in (shown by the citrate-core CI-health lane on
# stable 1.98.1, 2026-11-29); RUSTFLAGS, CARGO_ENCODED_RUSTFLAGS,
# CARGO_BUILD_RUSTFLAGS, [build]/[target] rustflags and build.rs rustc-cfg all
# carry the same text, so one scan covers every form.
Q="[\"']"
REFUSED_WHAT=(
  "RUSTC_BOOTSTRAP"
  "--cfg nightly"
  "cfg(nightly) from build.rs"
  "curve25519_dalek_backend = simd/avx512"
  "an AVX-512 target feature"
  "target-cpu=native"
  "a nightly or beta toolchain or image"
  "rustup selecting a nightly or beta toolchain"
  "a rustc override (RUSTC, a rustc wrapper, [build] rustc)"
)
REFUSED_RE=(
  "RUSTC_BOOTSTRAP"
  "--cfg([[:space:]]+|=|${Q}[[:space:]]*,[[:space:]]*${Q}|\\\\x1f)[[:space:]]*${Q}?nightly([^[:alnum:]_]|\$)"
  "rustc-cfg=${Q}?nightly([^[:alnum:]_]|\$)"
  "curve25519_dalek_backend[[:space:]]*=[[:space:]]*\\\\?${Q}?(simd|avx512|unstable_avx512)"
  "avx512(ifma|vl)"
  "target-cpu[[:space:]]*=[[:space:]]*\\\\?${Q}?native"
  "\\+([0-9.]+-)?(nightly|beta)([^[:alnum:]_]|\$)|rust-toolchain@(nightly|beta)|toolchain[[:space:]]*[:=][[:space:]]*${Q}?([0-9.]+-)?(nightly|beta)|RUSTUP_TOOLCHAIN[[:space:]]*[:=][[:space:]]*${Q}?([0-9.]+-)?(nightly|beta)|channel[[:space:]]*=[[:space:]]*${Q}([0-9.]+-)?(nightly|beta)|[[:alnum:]_./-]*rust[[:alnum:]_./-]*:([0-9.]+-)?(nightly|beta)"
  "rustup[[:space:]]+(default|override|run|toolchain|install|set)([[:space:]]|$)[^#]*(nightly|beta)"
  "(^|[^[:alnum:]_])(RUSTC|RUSTC_WRAPPER|RUSTC_WORKSPACE_WRAPPER|CARGO_BUILD_RUSTC|CARGO_BUILD_RUSTC_WRAPPER|CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER)[[:space:]]*[:=]|^[[:space:]]*rustc(-wrapper|-workspace-wrapper)?[[:space:]]*="
)

# The same settings after normalize(): lower case, quotes, commas, brackets,
# '=', backslashes, YAML list dashes, line breaks and the \x1f / \037 / \u001f
# separators (escaped or raw) all become single spaces, so a flag split across
# lines, a TOML or YAML list, a heredoc or an encoded RUSTFLAGS reads as one
# "--cfg nightly". Plain ERE over the normalized text.
NORM_WHAT=(
  "--cfg nightly (any form)"
  "curve25519_dalek_backend = simd/avx512 (any form)"
  "target-cpu=native (any form)"
  "rustup selecting a nightly or beta toolchain (any form)"
)
NORM_RE=(
  "(^| )--cfg nightly( |$)"
  "curve25519_dalek_backend (simd|avx512|unstable_avx512)"
  "target-cpu native"
  "rustup (default|override set|run|toolchain install|install)( -[^ ]+( [^- ][^ ]*)?)* ([0-9.]+-)?(nightly|beta)"
)

# normalize <file> : the file as one line of space-separated tokens (see above).
normalize() {
  LC_ALL=C tr 'A-Z' 'a-z' <"$1" \
    | LC_ALL=C sed -e 's/\\\\x1f/ /g' -e 's/\\x1f/ /g' -e 's/\\037/ /g' -e 's/\\u001f/ /g' \
    | LC_ALL=C tr '\n\r\t\037"'"'"',[]=\\' '          ' \
    | LC_ALL=C sed -e 's/ - / /g' -e 's/ - / /g' -e 's/^- //' \
    | LC_ALL=C tr -s ' '
}

# utf8_ok <file> : the file is valid UTF-8. A file this check cannot read as
# text fails (it could hide a flag). The decoder is calibrated on a known-bad
# sample first, so a tool that silently accepts invalid bytes is never used.
UTF8_TOOL=""
pick_utf8_tool() {
  local bad
  bad="$(mktemp)"; printf 'x\377\376y\n' >"$bad"
  if command -v python3 >/dev/null 2>&1 \
      && ! python3 -c 'import sys; open(sys.argv[1],"rb").read().decode("utf-8")' "$bad" 2>/dev/null; then
    UTF8_TOOL=python3
  elif command -v perl >/dev/null 2>&1 \
      && ! perl -MEncode -e 'local $/; open my $f, "<:raw", $ARGV[0] or exit 2; my $d = <$f>; Encode::decode("UTF-8", $d, Encode::FB_CROAK); exit 0' "$bad" 2>/dev/null; then
    UTF8_TOOL=perl
  elif [ "$(LC_ALL=C.UTF-8 grep -c -a -x -v '.*' "$bad" 2>/dev/null)" = "1" ]; then
    UTF8_TOOL=grep
  fi
  rm -f "$bad"
  [ -n "$UTF8_TOOL" ]
}
utf8_ok() {
  case "$UTF8_TOOL" in
    python3) python3 -c 'import sys; open(sys.argv[1],"rb").read().decode("utf-8")' "$1" 2>/dev/null ;;
    perl) perl -MEncode -e 'local $/; open my $f, "<:raw", $ARGV[0] or exit 2; my $d = <$f>; Encode::decode("UTF-8", $d, Encode::FB_CROAK); exit 0' "$1" 2>/dev/null ;;
    grep) [ "$(LC_ALL=C.UTF-8 grep -c -a -x -v '.*' "$1")" = "0" ] ;;
    *) return 1 ;;
  esac
}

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
  # Every tracked file that can set a toolchain, an env var or rustc flags:
  # all of .github/ (workflows, composite actions), Dockerfiles and compose
  # files, every TOML (Cargo.toml, .cargo/config.toml, rust-toolchain.toml),
  # .cargo/config, legacy rust-toolchain, build.rs, shell scripts anywhere,
  # Makefiles and justfiles, env files, deploy/ and scripts/. Not scanned:
  # this script, check_dalek_build.py (its self-test builds the refused
  # settings on purpose, in its own target dir), deny.toml (its comments name
  # the refused settings) and docs.
  out="$(tracked "$1" \
    '.github/*' '*Dockerfile*' '*.dockerfile' '*docker-compose*' '*compose.y*ml' \
    '*.toml' '.cargo/config' '*/.cargo/config' 'rust-toolchain' '*/rust-toolchain' \
    'build.rs' '*/build.rs' '*.sh' '*.bash' 'Makefile' '*/Makefile' '*.mk' \
    'justfile' '*/justfile' 'Justfile' '*/Justfile' '.env*' '*/.env*' '*.env' \
    'deploy/*' 'scripts/*')" || return 1
  # Blind-query control: the toolchain pin is always tracked.
  grep -q -x 'rust-toolchain.toml' <<<"$out" || return 1
  grep -v -x -e "$SELF" -e 'scripts/ci/check_dalek_build.py' -e 'deny.toml' <<<"$out" | grep -v -E '\.md$' || true
}

# check <root> : status 1 (reasons on stderr) when any rule fails.
check() {
  local root="$1" bad=0 pin f v lines files workflows
  if ! files="$(build_files "$root")" || ! workflows="$(tracked "$root" '.github/workflows/*')"; then
    echo "dalek guard: cannot list tracked files in $root (git failed or the list is blind)" >&2
    return 1
  fi
  if ! pick_utf8_tool; then
    echo "dalek guard: no UTF-8 decoder that rejects invalid bytes (python3, perl or GNU grep)" >&2
    return 1
  fi
  if lines="$(grep -E '(^|/)rust-toolchain$' <<<"$files")"; then
    echo "dalek guard: legacy rust-toolchain file(s) tracked (rustup prefers it over rust-toolchain.toml): $lines" >&2; bad=1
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
    if ! utf8_ok "$root/$f"; then
      echo "dalek guard: $f is not valid UTF-8 text, so it cannot be scanned (RUSTSEC-2026-0620)" >&2; bad=1
      continue
    fi
    local i norm
    for i in "${!REFUSED_RE[@]}"; do
      if lines="$(grep -n -a -i -E -- "${REFUSED_RE[$i]}" "$root/$f")"; then
        echo "dalek guard: $f: ${REFUSED_WHAT[$i]} can compile the curve25519-dalek 4.x AVX-512 backend (RUSTSEC-2026-0620):" >&2
        echo "$lines" >&2; bad=1
      fi
    done
    norm="$(normalize "$root/$f")"
    # A build.rs can emit any cfg with a formatted string; none here has any
    # reason to name nightly, so the bare word is refused in build scripts.
    case "$f" in
      build.rs | */build.rs)
        if grep -q -a -E '(^|[^[:alnum:]_])nightly([^[:alnum:]_]|$)' <<<"$norm"; then
          echo "dalek guard: $f: a build script names nightly (it could emit cfg(nightly)) (RUSTSEC-2026-0620)" >&2
          bad=1
        fi
        ;;
    esac
    for i in "${!NORM_RE[@]}"; do
      if grep -q -a -E -- "${NORM_RE[$i]}" <<<"$norm"; then
        echo "dalek guard: $f: ${NORM_WHAT[$i]} can compile the curve25519-dalek 4.x AVX-512 backend (RUSTSEC-2026-0620)" >&2
        bad=1
      fi
    done
  done <<<"$files"
  local four=0
  while IFS= read -r v; do
    [ -n "$v" ] || continue
    case "$v" in
      4.*) four=$((four + 1)) ;;
      *)
        # Outside 4.x only a plain release X.Y.Z >= 5.1.0 passes: sort -V
        # ranks 5.1.0-rc.1 after 5.1.0, but semver puts it before the fix.
        if ! [[ "$v" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] \
            || [ "$(printf '%s\n5.1.0\n' "$v" | sort -V | head -1)" != "5.1.0" ]; then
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
    'jobs:\n  n:\n    steps:\n      - with:\n          toolchain: "1.95.0"' \
    'env:\n  RUSTC_BOOTSTRAP: 1' \
    'run: RUSTC_BOOTSTRAP=1 cargo build' \
    'env:\n  RUSTFLAGS: --cfg nightly' \
    'env:\n  CARGO_BUILD_RUSTFLAGS: --cfg=nightly' \
    'env:\n  CARGO_ENCODED_RUSTFLAGS: "--cfg\\x1fnightly"' \
    'env:\n  RUSTFLAGS: -C target-feature=+AVX512IFMA' \
    '- uses: dtolnay/rust-toolchain@nightly'; do
    printf '%b\n' "$case" >"$d/.github/workflows/bad.yml"
    git -C "$d" add -A
    if check "$d" 2>/dev/null; then echo "self-test: accepted a bad workflow: $case"; rc=1; fi
    git -C "$d" rm -q --cached .github/workflows/bad.yml; rm "$d/.github/workflows/bad.yml"
  done
  mkdir -p "$d/.cargo" "$d/crates/x" "$d/scripts" "$d/deploy"
  for case in \
    '.cargo/config.toml|[build]\nrustflags = ["-C", "target-cpu=native"]' \
    '.cargo/config.toml|[target.x86_64-unknown-linux-gnu]\nrustflags = ["--cfg", "nightly"]' \
    '.cargo/config.toml|[env]\nRUSTC_BOOTSTRAP = "1"' \
    'crates/x/build.rs|fn main() { println!("cargo:rustc-cfg=nightly"); }' \
    'scripts/build.sh|export RUSTFLAGS="--cfg nightly"' \
    'deploy/Dockerfile.relay|ENV RUSTC_BOOTSTRAP=1' \
    'Dockerfile.x|ENV RUSTFLAGS="-C target-cpu=native"' \
    'rust-toolchain|nightly' \
    '.cargo/config.toml|[build]\nrustflags = [\n  "--cfg",\n  "nightly",\n]' \
    '.github/workflows/y.yml|env:\n  RUSTFLAGS: >-\n    --cfg\n    nightly' \
    '.github/workflows/y.yml|steps:\n  - run: |\n      cat > .cargo/config.toml <<EOF\n      [build]\n      rustflags = ["--cfg",\n        "nightly"]\n      EOF' \
    'scripts/enc.sh|export CARGO_ENCODED_RUSTFLAGS="$(printf -- '"'"'--cfg\\037nightly'"'"')"' \
    '.github/workflows/y.yml|env:\n  CARGO_ENCODED_RUSTFLAGS: "--cfg\\u001fnightly"' \
    'scripts/r.sh|rustup default nightly' \
    'scripts/r.sh|rustup override set beta' \
    'scripts/r.sh|rustup run nightly cargo build' \
    '.github/actions/setup/action.yml|runs:\n  steps:\n    - run: echo RUSTC_BOOTSTRAP=1 >> $GITHUB_ENV' \
    'Makefile|build:\n\tRUSTFLAGS="-C target-cpu=native" cargo build' \
    'justfile|build:\n    RUSTC_BOOTSTRAP=1 cargo build' \
    'tools/build.sh|RUSTFLAGS="--cfg nightly" cargo build' \
    '.github/cfg.json|{"RUSTFLAGS": "--cfg curve25519_dalek_backend=\\\\\\"simd\\\\\\""}' \
    'scripts/cpu.sh|RUSTFLAGS=-Ctarget-cpu=\\\n  native cargo build' \
    'scripts/r2.sh|rustup default \\\n  nightly' \
    'scripts/rc.sh|RUSTC=/opt/nightly/bin/rustc cargo build' \
    '.github/workflows/y.yml|env:\n  RUSTC: /opt/nightly/bin/rustc' \
    '.github/workflows/y.yml|env:\n  CARGO_BUILD_RUSTC_WRAPPER: /opt/w' \
    '.cargo/config.toml|[build]\nrustc = "/opt/nightly/bin/rustc"' \
    'scripts/p.sh|cargo +1.97.0-nightly build' \
    '.github/workflows/y.yml|env:\n  RUSTUP_TOOLCHAIN: 1.97.0-nightly' \
    'scripts/o.sh|rustup override set 1.97.0-nightly' \
    'scripts/o.sh|rustup default 1.97.0-nightly' \
    'scripts/o.sh|rustup override set --path . nightly' \
    'scripts/o2.sh|rustup override set --path . \\\n  1.97.0-nightly' \
    'Dockerfile.n|FROM rustlang/rust:nightly-slim' \
    '.github/workflows/y.yml|jobs:\n  a:\n    container: rust:1.97.0-nightly' \
    '.env.build|RUSTC_BOOTSTRAP=1' \
    'crates/x/build.rs|fn main() {\n    println!(\n        "cargo:rustc-cfg={}",\n        "nightly"\n    );\n}'; do
    f="${case%%|*}"
    mkdir -p "$(dirname "$d/$f")"
    printf '%b\n' "${case#*|}" >"$d/$f"
    git -C "$d" add -A
    if check "$d" 2>/dev/null; then echo "self-test: accepted $case"; rc=1; fi
    git -C "$d" rm -q --cached "$f"; rm "$d/$f"
  done
  mkdir -p "$d/scripts"; printf 'x=1 \377\376\n' >"$d/scripts/bin.sh"; git -C "$d" add -A
  if check "$d" 2>/dev/null; then echo "self-test: accepted a non-UTF-8 build file"; rc=1; fi
  git -C "$d" rm -q --cached scripts/bin.sh; rm "$d/scripts/bin.sh"
  printf '[toolchain]\nchannel = "nightly-2026-11-01"\n' >"$d/rust-toolchain.toml"
  if check "$d" 2>/dev/null; then echo "self-test: accepted a nightly channel"; rc=1; fi
  printf '[toolchain]\nchannel = "1.96.0"\n' >"$d/rust-toolchain.toml"
  printf '[[package]]\nname = "curve25519-dalek"\nversion = "4.1.3"\n\n[[package]]\nname = "curve25519-dalek"\nversion = "5.0.0"\n' >"$d/Cargo.lock"
  if check "$d" 2>/dev/null; then echo "self-test: accepted curve25519-dalek 5.0.0"; rc=1; fi
  printf '[[package]]\nname = "curve25519-dalek"\nversion = "4.1.3"\n\n[[package]]\nname = "curve25519-dalek"\nversion = "5.1.0-rc.1"\n' >"$d/Cargo.lock"
  if check "$d" 2>/dev/null; then echo "self-test: accepted curve25519-dalek 5.1.0-rc.1"; rc=1; fi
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
