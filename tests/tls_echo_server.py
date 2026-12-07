#!/usr/bin/env python3
"""TLS echo server for aura-tls tests.

Prints "PORT <n>" once listening, then echoes decrypted bytes until the peer
closes. One connection at a time; the test opens them sequentially.
"""
import argparse
import socket
import ssl
import sys

p = argparse.ArgumentParser()
p.add_argument("--cert", required=True)
p.add_argument("--key", required=True)
p.add_argument("--host", default="127.0.0.1")
p.add_argument("--port", type=int, default=0)
a = p.parse_args()

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(a.cert, a.key)
ctx.minimum_version = ssl.TLSVersion.TLSv1_2

ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
ls.bind((a.host, a.port))
ls.listen(8)
print("PORT", ls.getsockname()[1], flush=True)

while True:
    try:
        raw, _ = ls.accept()
    except KeyboardInterrupt:
        break
    try:
        conn = ctx.wrap_socket(raw, server_side=True)
    except ssl.SSLError as e:
        print("handshake failed:", e, file=sys.stderr, flush=True)
        raw.close()
        continue
    try:
        while True:
            data = conn.recv(65536)
            if not data:
                break
            conn.sendall(data)
    except (ssl.SSLError, OSError) as e:
        print("session error:", e, file=sys.stderr, flush=True)
    finally:
        try:
            conn.close()
        except OSError:
            pass
