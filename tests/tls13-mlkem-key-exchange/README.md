# ML-KEM key exchange in TLS 1.3: hybrid and pure groups

Defined cases for the ML-KEM key exchange in TLS 1.3, each with the response the standard requires: the hybrid groups of RFC 10024 (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) and the pure groups of `draft-ietf-tls-mlkem-11` (`MLKEM512`, `MLKEM768`, `MLKEM1024`). Every implementation is built from its published sources and tested as a server and as a client, inside a network namespace that contains only 127.0.0.1. This is not fuzzing and not a search for crashes.

| Directory | What it does | Implementations |
|---|---|---|
| [`hybrid`](hybrid/) | Hybrid groups. Servers: the ML-KEM tests of tlsfuzzer and our own ClientHello cases (`server_cases.py`), two rounds. Clients: a test server that answers with a defective ServerHello (`bad_server.py`), and a full handshake with one extra byte in the server share | OpenSSL 3.5.9 and master, BoringSSL, wolfSSL, GnuTLS, Go, rustls, NSS, Botan |
| [`recheck`](recheck/) | Independent re-check, with a hand-written TLS 1.3 peer on pyca/cryptography, of the alert sent by the OpenSSL and BoringSSL clients, of the 0x06/0x07 point in OpenSSL, and of the OpenSSL client with pure ML-KEM | OpenSSL master, 3.6.5 and 3.5.9, BoringSSL |
| [`pure`](pure/) | Pure ML-KEM groups, servers and clients, with the same hand-written peer extended (`tls13_peer.py`) | OpenSSL master, 3.6.5 and 3.5.9, BoringSSL, wolfSSL, Go, rustls, NSS, Botan |

Each directory has its own `build.sh`, `run.sh` and README with the requirements, the commits we tested and the output to expect. The logs of the published run, of 29 November 2026, are in [`results/hybrid`](results/hybrid/), [`results/recheck`](results/recheck/) and [`results/pure`](results/pure/). The builds of `pure` (in `/tmp/tls13-pure`) and its `tls13_peer.py` are reused by [`../tls13-hybrid-older-releases`](../tls13-hybrid-older-releases/).

The results are described in [`advisories/2026-tls13-mlkem-key-exchange-conformance`](../../advisories/2026-tls13-mlkem-key-exchange-conformance/).

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
