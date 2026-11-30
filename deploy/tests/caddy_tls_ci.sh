#!/usr/bin/env bash
# L9-WP08: start Caddy with the COMMITTED deploy/Caddyfile on loopback and run tls_probe.sh
# against it, so a change to the relay's TLS block is tested before any deploy.
#
#   CADDY=<caddy binary> [OPENSSL=<openssl 3.5+>] deploy/tests/caddy_tls_ci.sh
#
# The rendering changes only what a loopback test cannot use: the site address becomes
# localhost:<port>, the certificate comes from Caddy's internal CA (`issuer internal`, added inside
# the committed tls block, so its protocols and curves lines are the ones under test; Caddy uses
# the internal CA for localhost anyway when there is no tls block), the access
# log goes to a scratch dir, and the admin API is off. Nothing else in the file is touched.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
caddyfile="$here/../Caddyfile"
caddy_bin=${CADDY:-caddy}
port=${PORT:-18443}
work=$(mktemp -d)
pid=""
cleanup() { [ -n "$pid" ] && kill "$pid" 2>/dev/null; rm -rf "$work"; }
trap cleanup EXIT

{
  printf '{\n\tadmin off\n\tskip_install_trust\n\tstorage file_system %s/data\n}\n\n' "$work"
  sed -e "s|^comms\.example\.com[[:space:]]*{|localhost:$port {|" \
      -e "s|^\([[:space:]]*\)tls[[:space:]]*{|\1tls {\n\1\tissuer internal|" \
      -e "s|/var/log/caddy/comms.log|$work/comms.log|" \
      "$caddyfile"
} >"$work/Caddyfile"

"$caddy_bin" validate --config "$work/Caddyfile" --adapter caddyfile >/dev/null 2>"$work/validate.log" || {
  cat "$work/validate.log" >&2
  exit 1
}
"$caddy_bin" run --config "$work/Caddyfile" --adapter caddyfile >"$work/caddy.log" 2>&1 &
pid=$!

for _ in $(seq 1 50); do
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then break; fi
  sleep 0.2
done

"$here/tls_probe.sh" 127.0.0.1 "$port" localhost || {
  echo "--- caddy log" >&2
  tail -n 40 "$work/caddy.log" >&2
  exit 1
}
