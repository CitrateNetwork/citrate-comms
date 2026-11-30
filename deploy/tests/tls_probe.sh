#!/usr/bin/env bash
# L9-WP08 (federation crypto profile P-TLS): probe a TLS endpoint for hybrid post-quantum key
# exchange and the TLS 1.3 floor.
#
#   deploy/tests/tls_probe.sh <host> [port] [sni]
#
# Checks, each with OpenSSL 3.5+ s_client (the first release with X25519MLKEM768):
#   1. a client offering ONLY X25519MLKEM768 completes a TLS 1.3 handshake and that group is used;
#   2. a client offering X25519MLKEM768 then X25519 gets X25519MLKEM768 (the hybrid group wins);
#   3. a client offering X25519 FIRST, then X25519MLKEM768, still gets X25519MLKEM768: the server's
#      preference decides (it asks for the hybrid key share with a HelloRetryRequest);
#   4. a client offering only X25519 still connects (the transition fallback);
#   5. a TLS 1.2-only client is refused.
# Prints one line per check and the selected groups, so the output is the probe record for the
# WP01 inventory row. Exit 0 when all five hold, 1 when any fails, 2 when the probe cannot run.
# Certificates are not verified here: this probes key exchange and protocol version only.
set -euo pipefail

host=${1:?usage: tls_probe.sh <host> [port] [sni]}
port=${2:-443}
sni=${3:-$host}
openssl_bin=${OPENSSL:-openssl}

ver=$("$openssl_bin" version 2>/dev/null || true)
case "$ver" in
  "OpenSSL 3."[5-9]* | "OpenSSL 3."[1-9][0-9]* | "OpenSSL "[4-9]*) ;;
  *)
    echo "tls_probe: needs OpenSSL 3.5 or newer for X25519MLKEM768 (found: ${ver:-none})" >&2
    exit 2
    ;;
esac

# One handshake; prints s_client's summary lines. Never sends application data.
handshake() {
  "$openssl_bin" s_client -connect "$host:$port" -servername "$sni" -brief "$@" </dev/null 2>&1 || true
}

# The negotiated group from a handshake summary ("" when the handshake failed).
group_of() {
  sed -nE 's/^(Negotiated TLS1\.3 group|Peer Temp Key|Server Temp Key): ([A-Za-z0-9_]+).*/\2/p' | head -n1
}

protocol_of() {
  sed -nE 's/^Protocol version: (TLSv[0-9.]+).*/\1/p' | head -n1
}

fail=0
check() { # name, detail, then the test command
  local name=$1 detail=$2
  shift 2
  if "$@"; then echo "PASS $name ($detail)"; else echo "FAIL $name ($detail)"; fail=1; fi
}

out=$(handshake -tls1_3 -groups X25519MLKEM768)
g=$(printf '%s\n' "$out" | group_of); p=$(printf '%s\n' "$out" | protocol_of)
check "pq-only client" "group=${g:-none} protocol=${p:-none}" test "$g" = X25519MLKEM768 -a "$p" = TLSv1.3

out=$(handshake -tls1_3 -groups X25519MLKEM768:X25519)
g=$(printf '%s\n' "$out" | group_of)
check "hybrid preferred" "selected=${g:-none}" test "$g" = X25519MLKEM768

out=$(handshake -tls1_3 -groups X25519:X25519MLKEM768)
g=$(printf '%s\n' "$out" | group_of)
check "server prefers hybrid" "client offers X25519 first, selected=${g:-none}" test "$g" = X25519MLKEM768

out=$(handshake -tls1_3 -groups X25519)
g=$(printf '%s\n' "$out" | group_of); p=$(printf '%s\n' "$out" | protocol_of)
check "classical fallback" "group=${g:-none} protocol=${p:-none}" test "$g" = X25519 -a "$p" = TLSv1.3

out=$(handshake -tls1_2)
p=$(printf '%s\n' "$out" | protocol_of)
check "tls1.2 refused" "protocol=${p:-none}" test -z "$p"

exit "$fail"
