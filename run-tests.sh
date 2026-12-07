#!/bin/sh
# run-tests.sh — build a throwaway app with [allow-native] aura-tls and run
# the TLS tests against a local Python TLS echo server.
#   AURA          aura binary (default: aura on PATH)
#   AURA_TLS_EXT  native part (default: native/libaura_tls_ext.so)
# Build it first with native/build.sh (AURA_INCLUDE set).
set -u
AURA=${AURA:-aura}
OPENSSL=${OPENSSL:-openssl}
ROOT=$(cd "$(dirname "$0")" && pwd)
# Some dev boxes put a conda openssl first on PATH with a missing default
# config; the generated certs are the same, so point it at the system file.
if [ -z "${OPENSSL_CONF:-}" ] && [ -f /etc/ssl/openssl.cnf ]; then
  OPENSSL_CONF=/etc/ssl/openssl.cnf
  export OPENSSL_CONF
fi
export AURA_TLS_EXT="${AURA_TLS_EXT:-$ROOT/native/libaura_tls_ext.so}"
TMP=$(mktemp -d "${TMPDIR:-/tmp}/aura-tls.XXXXXX")
APP="$TMP/app"
SRV=
cleanup() {
  [ -n "$SRV" ] && kill "$SRV" 2>/dev/null
  rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

if [ ! -f "$AURA_TLS_EXT" ]; then
  echo "FAIL native part missing: $AURA_TLS_EXT (run native/build.sh with AURA_INCLUDE)"
  exit 1
fi

# CA + server cert for localhost (SAN DNS only: the 127.0.0.1 mismatch test)
"$OPENSSL" req -x509 -newkey rsa:2048 -nodes -keyout "$TMP/ca.key" -out "$TMP/ca.crt" \
  -subj "/CN=aura-tls test CA" -days 2 >/dev/null 2>&1 || { echo "FAIL openssl ca"; exit 1; }
"$OPENSSL" req -newkey rsa:2048 -nodes -keyout "$TMP/server.key" -out "$TMP/server.csr" \
  -subj "/CN=localhost" >/dev/null 2>&1 || { echo "FAIL openssl csr"; exit 1; }
printf 'subjectAltName=DNS:localhost\n' > "$TMP/san.cnf"
"$OPENSSL" x509 -req -in "$TMP/server.csr" -CA "$TMP/ca.crt" -CAkey "$TMP/ca.key" \
  -CAcreateserial -out "$TMP/server.crt" -days 2 -extfile "$TMP/san.cnf" \
  >/dev/null 2>&1 || { echo "FAIL openssl cert"; exit 1; }

python3 "$ROOT/tests/tls_echo_server.py" --cert "$TMP/server.crt" --key "$TMP/server.key" \
  > "$TMP/server.log" 2>&1 &
SRV=$!
PORT=
i=0
while [ $i -lt 100 ]; do
  if [ -f "$TMP/server.log" ]; then
    PORT=$(sed -n 's/^PORT //p' "$TMP/server.log" | head -1)
  fi
  [ -n "$PORT" ] && break
  sleep 0.1
  i=$((i + 1))
done
if [ -z "$PORT" ]; then
  echo "FAIL TLS echo server did not start"
  cat "$TMP/server.log"
  exit 1
fi

mkdir -p "$APP"
printf '[package]\nname = "tlstest"\nversion = "0.0.0"\n\n[allow-native]\naura-tls = true\n' > "$APP/aura.toml"
cp "$ROOT"/tests/*.aura "$APP/"
cd "$APP" || exit 1
"$AURA" add aura-tls --path "$ROOT" >/dev/null 2>&1 || { echo "FAIL aura add --path"; exit 1; }

fail=0
# capabilities: loading the native part without a grant is refused
out=$("$AURA" run tls_test.aura 2>&1)
case "$out" in
  *"effect-denied"*) echo "ok   denied without --grant network,ffi" ;;
  *) echo "FAIL denied without grants"; printf '%s\n' "$out" | head -5; fail=1 ;;
esac

out=$(AURA_TLS_TEST_PORT="$PORT" AURA_TLS_CA="$TMP/ca.crt" \
      "$AURA" run --grant network,ffi tls_test.aura 2>&1)
printf '%s\n' "$out" | grep -v '^aura: \(preset\|project\)='
case "$out" in *"ALL PASSED"*) ;; *) echo "FAIL tls_test.aura"; fail=1 ;; esac

exit $fail
