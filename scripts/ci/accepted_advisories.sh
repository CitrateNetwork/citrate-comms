#!/usr/bin/env bash
# accepted_advisories.sh: the ONE accepted-advisory list for every Rust audit in
# this repo, read from deny.toml `[advisories] ignore`.
#
# cargo deny (scripts/ci/audit.sh, every PR) reads that list natively. The
# release workflow's blocking `cargo audit` step cannot, so it runs this script,
# which turns the same entries into `cargo audit --ignore` flags. There is no
# second list to keep in sync.
#
# An entry is either a bare "RUSTSEC-..." string or a table
#   { id = "RUSTSEC-...", reason = "... EXPIRES YYYY-MM-DD ..." }
# on ONE line. An entry whose reason carries `EXPIRES YYYY-MM-DD` is time-boxed:
# it applies through that date (inclusive) and every mode below fails after it,
# so the decision is made again instead of renewed by reflex. A malformed EXPIRES
# date fails closed.
#
# Usage: accepted_advisories.sh --check           # expiry check only (audit.sh)
#        accepted_advisories.sh --list            # check, then print the ids
#        accepted_advisories.sh --cargo-audit [ARG]...
#                                                 # check, then cargo audit
#                                                 #   --ignore <each id> ARG...
#        accepted_advisories.sh --self-test
# Env:   ACCEPTED_ADVISORIES_DENY_TOML (default: repo deny.toml)
#        ACCEPTED_ADVISORIES_TODAY     (default: today, UTC, YYYY-MM-DD)
# Exit:  0 ok, 1 expired/malformed/empty list or cargo audit failure, 2 usage
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

# entries <deny.toml> : one "ID<TAB>EXPIRES-or-empty" line per ignore entry, or
# "MALFORMED<TAB>line" for anything that is not exactly one of the two shapes
#   "RUSTSEC-NNNN-NNNN",
#   { id = "RUSTSEC-NNNN-NNNN", reason = "..." },
# The id is taken from that position only, never from elsewhere on the line.
entries() {
  awk '
    function bad(l) { print "MALFORMED\t" l }
    /^\[/ { in_adv = ($0 ~ /^\[advisories\][[:space:]]*$/); in_ign = 0; next }
    in_adv && /^[[:space:]]*ignore[[:space:]]*=/ {
      if ($0 ~ /^[[:space:]]*ignore[[:space:]]*=[[:space:]]*\[[[:space:]]*$/) in_ign = 1
      else bad($0)
      next
    }
    in_ign && /^[[:space:]]*\][[:space:]]*$/ { in_ign = 0; next }
    in_ign {
      line = $0
      sub(/\r$/, "", line)
      sub(/^[[:space:]]+/, "", line)
      sub(/[[:space:]]+$/, "", line)
      if (line ~ /^#/ || line == "") next
      rid = "\"RUSTSEC-[0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9]\""
      if (line ~ ("^" rid ",?$")) {
        print substr(line, 2, 17) "\t"; next
      }
      if (line !~ ("^\\{[[:space:]]*id[[:space:]]*=[[:space:]]*" rid "[[:space:]]*,.*\\},?$")) {
        bad(line); next
      }
      match(line, rid); id = substr(line, RSTART + 1, 17)
      # Every spelling of "expires" must be the exact `EXPIRES YYYY-MM-DD` form,
      # and there may be only one; anything else fails closed.
      n_any = gsub(/[Ee][Xx][Pp][Ii][Rr][Ee][Ss]/, "&", line)
      n_ok = gsub(/EXPIRES [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]/, "&", line)
      if (n_any == 0) { print id "\t"; next }
      if (n_any != 1 || n_ok != 1) { bad(line); next }
      match(line, /EXPIRES [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]/)
      print id "\t" substr(line, RSTART + 8, 10)
    }
  ' "$1"
}

# check <deny.toml> <today> : print the ids; status 1 (with reasons on stderr)
# when any entry is expired, malformed, or the list is empty.
check() {
  local deny="$1" today="$2" id exp bad=0 n=0
  [[ "$today" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || { echo "bad today '$today'" >&2; return 1; }
  while IFS=$'\t' read -r id exp; do
    n=$((n + 1))
    if [ "$id" = MALFORMED ]; then
      echo "accepted advisory: unparseable ignore entry: $exp" >&2; bad=1; continue
    fi
    if [ -n "$exp" ]; then
      if ! [[ "$exp" =~ ^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])$ ]]; then
        echo "accepted advisory $id: malformed EXPIRES '$exp' (want YYYY-MM-DD)" >&2; bad=1; continue
      fi
      if [[ "$today" > "$exp" ]]; then
        echo "accepted advisory $id expired on $exp: decide again" >&2; bad=1; continue
      fi
    fi
    echo "$id"
  done < <(entries "$deny")
  if [ "$n" -eq 0 ]; then
    echo "accepted advisory list in $deny is empty or unparseable" >&2; bad=1
  fi
  return "$bad"
}

self_test() {
  local d rc=0 out
  d="$(mktemp -d)"
  trap 'rm -rf "$d"' RETURN
  cat >"$d/deny.toml" <<'EOF'
[advisories]
ignore = [
    # comment
    "RUSTSEC-2026-0194",
    { id = "RUSTSEC-2026-0387", reason = "timing; EXPIRES 2027-01-31 (owner-approved)" },
]
[bans]
deny = [ { crate = "x", reason = "RUSTSEC-2099-0001 not an ignore" } ]
EOF
  if ! out="$(check "$d/deny.toml" 2027-01-31)" \
      || [ "$out" != $'RUSTSEC-2026-0194\nRUSTSEC-2026-0387' ]; then
    echo "self-test: in-window list not read as exactly two ids: '$out'"; rc=1
  fi
  if check "$d/deny.toml" 2027-02-01 >/dev/null 2>&1; then
    echo "self-test: an expired entry was accepted"; rc=1
  fi
  sed 's/EXPIRES 2027-01-31/EXPIRES 2027-1-31/' "$d/deny.toml" >"$d/bad.toml"
  if check "$d/bad.toml" 2026-11-28 >/dev/null 2>&1; then
    echo "self-test: a malformed EXPIRES was accepted"; rc=1
  fi
  printf '[advisories]\nignore = [\n    { id = "X" },\n]\n' >"$d/junk.toml"
  if check "$d/junk.toml" 2026-11-28 >/dev/null 2>&1; then
    echo "self-test: an entry without a RUSTSEC id was accepted"; rc=1
  fi
  # Shapes that could make cargo audit ignore an id cargo deny does not, or read a
  # time-boxed entry as permanent: each must fail closed.
  local case
  for case in \
    '{ reason = "see RUSTSEC-2020-0001", id = "RUSTSEC-2026-0387" },' \
    '{ id = "RUSTSEC-2026-0387",' \
    '"RUSTSEC-2026-0387", "RUSTSEC-2020-0001",' \
    '{ id = "RUSTSEC-2026-0387", reason = "expires 2020-01-01" },' \
    '{ id = "RUSTSEC-2026-0387", reason = "EXPIRES 2027-01-31, EXPIRES 2020-01-01" },' \
    '{ id = "RUSTSEC-2026-0387", reason = "EXPIRES 2099-99-99" },' \
    '{ crate = "foo" },'; do
    printf '[advisories]\nignore = [\n    %s\n]\n' "$case" >"$d/shape.toml"
    if check "$d/shape.toml" 2026-11-28 >/dev/null 2>&1; then
      echo "self-test: accepted a malformed entry: $case"; rc=1
    fi
  done
  printf '[advisories]\nignore = [ "RUSTSEC-2026-0387" ]\n' >"$d/inline.toml"
  if check "$d/inline.toml" 2026-11-28 >/dev/null 2>&1; then
    echo "self-test: an inline ignore array was accepted"; rc=1
  fi
  printf '[advisories]\nignore = []\n' >"$d/empty.toml"
  if check "$d/empty.toml" 2026-11-28 >/dev/null 2>&1; then
    echo "self-test: an empty list was accepted"; rc=1
  fi
  # The real list must parse and be in force today.
  if ! out="$(check "$DENY" "$TODAY" 2>&1)"; then
    echo "self-test: the repo deny.toml list fails today: $out"; rc=1
  fi
  [ "$rc" -eq 0 ] && echo "accepted_advisories self-test OK"
  return "$rc"
}

DENY="${ACCEPTED_ADVISORIES_DENY_TOML:-$ROOT/deny.toml}"
TODAY="${ACCEPTED_ADVISORIES_TODAY:-$(date -u +%Y-%m-%d)}"

mode="${1:-}"
[ $# -gt 0 ] && shift
case "$mode" in
  --check) check "$DENY" "$TODAY" >/dev/null && echo "accepted advisories: in force on $TODAY" ;;
  --list) check "$DENY" "$TODAY" ;;
  --cargo-audit)
    ids="$(check "$DENY" "$TODAY")"
    args=()
    while IFS= read -r id; do args+=(--ignore "$id"); done <<<"$ids"
    echo "cargo audit, accepted (deny.toml): ${ids//$'\n'/ }" >&2
    cargo audit "${args[@]}" "$@"
    ;;
  --self-test) self_test >&2 ;;
  *) echo "usage: $0 --check | --list | --cargo-audit [ARG]... | --self-test" >&2; exit 2 ;;
esac
