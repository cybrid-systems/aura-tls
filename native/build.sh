#!/bin/sh
# build.sh — compile native/ext.c into native/libaura_tls_ext.so.
# Env: AURA_INCLUDE (dir with aura_ext.h), AURA_LIB (default
# $AURA_INCLUDE/../lib), CC (default cc), OPENSSL_PREFIX (default /usr).
set -eu
cd "$(dirname "$0")"
: "${AURA_INCLUDE:?set AURA_INCLUDE to the aura include dir (aura_ext.h)}"
AURA_LIB=${AURA_LIB:-$AURA_INCLUDE/../lib}
prefix=${OPENSSL_PREFIX:-/usr}
${CC:-cc} -std=c11 -Wall -Wextra -O2 -shared -fPIC \
  -I "$AURA_INCLUDE" -I "$AURA_LIB" -isystem "$prefix/include" ext.c \
  -L "$prefix/lib/x86_64-linux-gnu" -L "$prefix/lib/aarch64-linux-gnu" -L "$prefix/lib" \
  -lssl -lcrypto -o libaura_tls_ext.so
echo native/libaura_tls_ext.so
