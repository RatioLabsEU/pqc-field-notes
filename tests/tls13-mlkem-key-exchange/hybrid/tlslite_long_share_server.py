#!/usr/bin/env python3
"""Hybrid key exchange tests · FULL TLS 1.3 server (tlslite-ng) whose hybrid share in the ServerHello carries one
extra 0x00 byte AT THE END (correct ciphertext and ECDHE share, plus one byte). It checks whether a client that does
not abort at the ServerHello goes on to complete the handshake with that malformed share.
RFC 10024 §4.2: "the client MUST check if the ciphertext length matches the selected group and abort
with an illegal_parameter alert if it fails".

Usage: python tlslite_long_share_server.py <port> <cert.pem> <key.pem> [--group G] [--times N] [--normal]
  --normal: without the extra byte (control)

Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""
import socket
import sys

from tlslite.api import TLSConnection, HandshakeSettings, X509CertChain, parsePEMKey
from tlslite import keyexchange

port = int(sys.argv[1])
normal = "--normal" in sys.argv
times = int(sys.argv[sys.argv.index("--times") + 1]) if "--times" in sys.argv else 1

if not normal:
    _orig = keyexchange.KEMKeyExchange.encapsulate_key

    def _with_extra_byte(self, public):
        secret, share = _orig(self, public)
        return secret, bytearray(share) + bytearray(b"\x00")
    keyexchange.KEMKeyExchange.encapsulate_key = _with_extra_byte

chain = X509CertChain()
chain.parsePemList(open(sys.argv[2]).read())
key = parsePEMKey(open(sys.argv[3]).read(), private=True)
settings = HandshakeSettings()
settings.minVersion = (3, 4)
settings.maxVersion = (3, 4)
group = sys.argv[sys.argv.index("--group") + 1] if "--group" in sys.argv else "x25519mlkem768"
settings.eccCurves = [group]          # only that group: if the client does not bring its key_share, HelloRetryRequest
settings.keyShares = [group]

srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(4)
srv.settimeout(60)
print("READY %s" % ("normal" if normal else "server share with one extra byte at the end"), flush=True)
for i in range(times):
    try:
        s, _ = srv.accept()
    except socket.timeout:
        print("[%d] no client" % (i + 1), flush=True)
        break
    s.settimeout(10)
    c = TLSConnection(s)
    try:
        c.handshakeServer(certChain=chain, privateKey=key, settings=settings)
        print("[%d] RESULT: handshake COMPLETE (the client accepted the ServerHello, verified our Finished and sent its own)" % (i + 1), flush=True)
        try:
            data = c.read(max=200)
            print("[%d] application data from the client: %r" % (i + 1, bytes(data)[:60]), flush=True)
            c.write(b"HTTP/1.0 200 OK\r\n\r\nhello\r\n")
        except Exception as e:
            print("[%d] after the handshake: %r" % (i + 1, e), flush=True)
    except Exception as e:
        print("[%d] RESULT: the handshake does not complete: %r" % (i + 1, e), flush=True)
    finally:
        try:
            c.close()
        except Exception:
            pass
