#!/usr/bin/env python3
"""py_driver.py · AsyncSSH 2.24.1 or Paramiko 5.1.0 as the client or server under test.

  python py_driver.py asyncssh|paramiko client <port> <method>
  python py_driver.py asyncssh|paramiko server <port> <method> [<connections>]

127.0.0.1 only. Normal use of each API. Prints "RESULT_ASYNCSSH ..." / "RESULT_PARAMIKO ..." per connection.

Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""
import asyncio
import logging
import socket
import sys

lib, mode, port, method = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
count = int(sys.argv[5]) if len(sys.argv) > 5 else 1
logging.basicConfig(level=logging.DEBUG, format="%(name)s %(levelname)s %(message)s", stream=sys.stdout)


def p(*a):
    print(*a, flush=True)


# ---------------- AsyncSSH ----------------
if lib == "asyncssh":
    import asyncssh
    asyncssh.set_debug_level(2)
    DONE = []

    async def client():
        try:
            c = await asyncssh.connect("127.0.0.1", port, known_hosts=None, kex_algs=[method], username="nobody",
                                       password="x", server_host_key_algs=["ssh-ed25519", "ecdsa-sha2-nistp256"],
                                       login_timeout=15, connect_timeout=15, preferred_auth="password")
            p("RESULT_ASYNCSSH client: connected")
            c.close()
        except Exception as e:
            p("RESULT_ASYNCSSH client: error: %s: %s" % (type(e).__name__, e))

    class Srv(asyncssh.SSHServer):
        def connection_lost(self, exc):
            p("RESULT_ASYNCSSH server: connection %d lost: %s: %s" % (len(DONE) + 1, type(exc).__name__, exc))
            DONE.append(1)

    async def server():
        key = asyncssh.generate_private_key("ssh-ed25519")
        srv = await asyncssh.create_server(Srv, "127.0.0.1", port, server_host_keys=[key], kex_algs=[method],
                                           login_timeout=20)
        p("READY")
        for _ in range(600):           # at most 60 s; the script stops it earlier
            if len(DONE) >= count:
                break
            await asyncio.sleep(0.1)
        srv.close()

    asyncio.run(client() if mode == "client" else server())

# ---------------- Paramiko ----------------
else:
    import paramiko

    def prepare(t):
        t.get_security_options().kex = [method]

    if mode == "client":
        s = socket.create_connection(("127.0.0.1", port), timeout=15)
        t = paramiko.Transport(s)
        prepare(t)
        try:
            t.start_client(timeout=15)
            p("RESULT_PARAMIKO client: connected")
        except Exception as e:
            p("RESULT_PARAMIKO client: error: %s: %s" % (type(e).__name__, e))
        t.close()
    else:
        key = paramiko.ECDSAKey.generate()
        ls = socket.socket()
        ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ls.bind(("127.0.0.1", port))
        ls.listen(4)
        ls.settimeout(60)
        p("READY")
        for i in range(count):
            cs, _ = ls.accept()
            t = paramiko.Transport(cs)
            t.add_server_key(key)
            prepare(t)
            try:
                t.start_server(server=paramiko.ServerInterface())
                p("RESULT_PARAMIKO server: connection %d: negotiation complete" % (i + 1))
            except Exception as e:
                p("RESULT_PARAMIKO server: connection %d: error: %s: %s" % (i + 1, type(e).__name__, e))
            t.close()
