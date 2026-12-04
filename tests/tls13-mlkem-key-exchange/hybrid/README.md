# Hybrid ML-KEM key exchange in TLS 1.3: server and client tests

Conformance tests of the TLS 1.3 hybrid groups `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` against open-source servers and clients that we build from source. Only defined cases, each with the response the standard requires. This is not fuzzing and not a search for crashes: tlsfuzzer is used here as a conformance suite.

Standards (text downloaded on 25 November 2026):

- RFC 10024, *Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3*, August 2026 (formerly draft-ietf-tls-ecdhe-mlkem-05). https://www.rfc-editor.org/rfc/rfc10024.txt
- RFC 9954, *Hybrid Key Exchange in TLS 1.3*, July 2026 (formerly draft-ietf-tls-hybrid-design). https://www.rfc-editor.org/rfc/rfc9954.txt
- RFC 9846, *The Transport Layer Security (TLS) Protocol Version 1.3*, July 2026 (the revision of RFC 8446 that RFC 10024 refers to). https://www.rfc-editor.org/rfc/rfc9846.txt
- FIPS 203, §7.2 (encapsulation key check). https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf

## Where and how it runs

Linux x86_64. Everything lives in `$WORK` (default `/tmp/tls13-hybrid`): `--depth 1` clones, builds, the Python virtual environment, the Go and Cargo caches, certificates and logs. Nothing is written to `~`.

**Network isolation.** `run.sh` and `clients.sh` re-run themselves under `unshare -rn`: a network namespace of their own in which only the `lo` interface exists. Test servers and clients live inside it; nothing leaves the machine and nothing from outside reaches the servers, even though some of them (bssl, selfserv, botan) listen on every interface.

```sh
# 1. build (the tools first, then the certificates, then the implementations)
bash build.sh tools certs openssl-3.5 openssl-master boringssl wolfssl go rustls nss botan gnutls
# 2. server side: tlsfuzzer (2 full rounds) + our own cases (2 rounds) + handshake with a 0x06/0x07 point
bash run.sh openssl-3.5 openssl-master boringssl wolfssl go rustls nss botan gnutls
# 3. client side: bad_server.py against the client of each implementation (2 repetitions)
bash clients.sh openssl-3.5 openssl-master boringssl wolfssl go rustls nss botan gnutls
# 4. what was installed and downloaded, then the summary
bash install_log.sh
$WORK/venv/bin/python table.py $WORK/logs openssl-3.5 openssl-master boringssl wolfssl go rustls nss botan gnutls
```

Logs: `$WORK/logs/<impl>.log` (header with date, machine, version and commit of the implementation, of tlsfuzzer and of tlslite-ng; then tlsfuzzer, our own cases, the hybrid-point handshake and the client side) and `$WORK/logs/<impl>.jsonl` (every run of every case of ours: bytes sent, answer, category).

The build script clones the default branch of each project on the day it runs (and the named OpenSSL release tag); it does not pin commits. The commits of the published logs ([`../results/hybrid/`](../results/hybrid/)) are listed below, and each build writes the commit it used to `$WORK/inst/<impl>/VERSION`, which is copied into the log header.

## Files

| File | What it does |
|---|---|
| `common.sh` | Variables (`$WORK`, `$SRC`, `$INST`, caches), fixed ports, `clone_repo`, `wait_port` |
| `build.sh` | Builds each implementation and writes `$INST/<impl>/VERSION` (version, commit, options) |
| `servers.sh` | The exact command that starts each server; the groups enabled in each one |
| `run.sh` | Server side: tlsfuzzer `test-tls13-mlkem.py -n 0` and `test-no-mlkem-in-old-tls.py`, two rounds each; `server_cases.py`, two rounds; `hybrid_point_handshake.py` and `valid_handshake.py`, twice each. With `ONLY_HANDSHAKES=1` it only appends the last one to the log |
| `server_cases.py` | Our own cases against a server: a case = one or two ClientHello messages built byte by byte and the required answer, with the citation |
| `raw_tls.py` | Building ClientHello/ServerHello, the hybrid shares (kyber-py, tlslite-ng, python-ecdsa) and reading the answer |
| `hybrid_point_handshake.py` | Full handshake with tlsfuzzer using a P-256/P-384 point in 0x06/0x07 encoding (checks the Finished) |
| `valid_handshake.py` | Control: full and valid handshake with tlsfuzzer, direct and after HelloRetryRequest, ending at the first application data record |
| `install_log.sh` | Writes `install.log`: clones, tarballs with their sha256, pip packages, crates |
| `bad_server.py` | Client side: TLS server that answers with a defective ServerHello and records the client's reaction |
| `tlslite_long_share_server.py` | Client side: complete TLS 1.3 server (tlslite-ng) whose hybrid share carries one extra 0x00 byte at the end; with `--normal`, without it (control) |
| `clients.sh` | Runs `bad_server.py` and `tlslite_long_share_server.py` against the client of each implementation. With `ONLY_FULL=1` only the latter |
| `table.py` | Summarises the logs |
| `go_tls/main.go` | Minimal server and client on Go's `crypto/tls` |
| `rustls_tls/` | Minimal server and client on rustls 0.23.46 with aws-lc-rs |

## How each server is built and started

Self-signed RSA-2048 certificate (`CN=localhost`) generated in `$WORK/certs` (`build.sh certs`). Ports: OpenSSL 3.5 4431, OpenSSL master 4432, BoringSSL 4433, wolfSSL 4434, GnuTLS 4435, Go 4436, rustls 4437, NSS 4438, Botan 4439.

| Impl. | Build (`build.sh`) | Server (`servers.sh`) | Hybrids enabled |
|---|---|---|---|
| OpenSSL 3.5.9 and master | `Configure no-shared no-docs no-tests`, `make build_programs` | `openssl s_server -accept 127.0.0.1:P -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:X25519:secp256r1:secp384r1 -www` | all three |
| BoringSSL main | cmake Release, target `bssl` | `bssl server -accept P -curves X25519MLKEM768:X25519:P-256:P-384 -loop -www` | X25519MLKEM768 only (it has no NIST-curve hybrids) |
| wolfSSL master | `configure --enable-tls13 --enable-mlkem --enable-curve25519 ...` | `examples/server/server -p P -v d -d -i -x -g` (from its tree; without `--pqc` it accepts all three) | all three |
| Go 1.27.3 | `go_tls/main.go` | `go_tls -mode server -addr 127.0.0.1:P` with `CurvePreferences` = the three + classical | all three |
| rustls 0.23.46 + aws-lc-rs | `rustls_tls/` | `rustls_tls server 127.0.0.1:P ...` with `kx_groups` = the two it has + classical | X25519MLKEM768, SecP256r1MLKEM768 (it has no SecP384r1MLKEM1024) |
| NSS master (3.135) | `build.sh -o` with NSPR 4.41; only the targets `selfserv tstclnt certutil pk12util softokn3 freeblpriv3` | `selfserv -p P -d sql:$WORK/nssdb -n server -V tls1.2:tls1.3 -I x25519mlkem768,secp256r1mlkem768,secp384r1mlkem1024,x25519,P256,P384` | all three |
| Botan master (3.15.0, unreleased) | `configure.py --build-targets=static,cli` | `botan tls_server cert key --port=P --policy=$WORK/botan_policy.txt` (policy: `x25519/ML-KEM-768 secp256r1/ML-KEM-768 secp384r1/ML-KEM-1024 x25519 secp256r1 secp384r1`) | all three |
| GnuTLS 3.8.14 + leancrypto 1.9.1 + nettle 3.10.2 | release tarballs | `gnutls-serv --http -a -p P --priority NORMAL:+GROUP-X25519-MLKEM768:+GROUP-SECP256R1-MLKEM768:+GROUP-SECP384R1-MLKEM1024` | all three |

The GnuTLS tarball is fetched from `$GNUTLS_MIRROR` (default `https://www.gnupg.org/ftp/gcrypt/gnutls`), the official GnuTLS release area; set the variable to use another one. Compare the sha256 that `build.sh` writes to `$WORK/downloads/sha256.txt` with the ones we recorded:

```
7e2d258071f5db9620aa7ff34259331d004f7beafa3eb18560cfaf60acfbf02a  gnutls-3.8.14.tar.xz
c3fe73e0e164d69e8c88c64b1649513f8e4f41c2f541614a9c4298f6368aa194  leancrypto-1.9.1.tar.gz
fe9ff51cb1f2abb5e65a6b8c10a92da0ab5ab6eaf26e7fc2b675c45f1fb519b5  nettle-3.10.2.tar.gz
c562b8ddfe93704b7dc077be013f01448fdc6c124b1821c0f10471a71cb2e9e6  nspr-4.41.tar.gz
```

Build and start-up notes that matter when reading the results:

- **NSS**: `selfserv` sends `cookie` in the HelloRetryRequest; `test-tls13-mlkem.py` is run with `--cookie` (without it tlsfuzzer does not echo it and NSS answers `missing_extension`, which is correct).
- **Botan**: `tls_server` is an echo server and returns the request `GET / HTTP/1.0\r\n\r\n` in two records. tlsfuzzer expects one and marks `sanity`, `basic connection` and `basic connection with HRR` as failures (and those of `test-no-mlkem-in-old-tls.py`) with "Unexpected message from peer: ApplicationData(len=2)", after having verified Certificate, CertificateVerify and Finished. That is why `valid_handshake.py` exists: it ends at the first data record, and with it the handshakes complete.
- **GnuTLS**: `gnutls-serv` asks for a client certificate unless it is given `-a`; tlsfuzzer does not expect that.
- **wolfSSL**: the example server is started from its source tree (it looks for `./certs`); without `--pqc` it accepts the three hybrids.

## Build pitfalls

- **NSS** in the run of 29 November 2026. Built with only the targets `selfserv tstclnt certutil pk12util`, NSS loaded the system softoken, and the control failed with `SEC_ERROR_NO_TOKEN`. `softokn3` and `freeblpriv3` are loaded with dlopen, so they are not built unless they are requested. `build.sh` now asks its ninja wrapper for them as well (`selfserv tstclnt certutil pk12util softokn3 freeblpriv3`). All the NSS cases were then run again in full with that build: `nss.log` and `nss.jsonl` in [`../results/hybrid/`](../results/hybrid/) are from that repetition.

## Our own cases (`server_cases.py`)

For each hybrid group enabled:

| Id | ClientHello | Requires |
|---|---|---|
| `e.control` | valid client share | ServerHello for the group, server share of 1120 / 1153 / 1665 B |
| `a.coef0=3329`, `a.coef0=4095`, `a.coef(256k-1)=3329` | ek with one coefficient ≥ q (checked before sending that it fails the FIPS 203 §7.2 check) | `illegal_parameter` (RFC 10024 §4.2, MUST) |
| `b.+1`, `b.-1`, `b.ecdhe_only`, `b.mlkem_only` | client share one byte too long or too short, only the ECDHE half, only the ML-KEM half | abort; `illegal_parameter` through the FIPS 203 §7.2 "Type check" and RFC 10024 §4.2 (see the categories) |
| `b.swapped` | the two halves in swapped order, correct length | `illegal_parameter` |
| `c.x25519 ...` | 9 u values that give an all-zero secret (checked before sending) | `illegal_parameter` (RFC 10024 §4.3, MUST) |
| `c.y+1`, `c.x=p`, `c.0,0`, `c.zeros` | P-256/P-384 point off the curve, coordinate out of range, (0,0), all zeros | `illegal_parameter` (RFC 10024 §4.2, MUST) |
| `c.hybrid_form` | valid point with prefix 0x06/0x07 | the standard fixes the 0x04 form but does not say MUST reject another |
| `d.repeated key_share`, `d.repeated supported_groups` | group repeated | MAY abort with `illegal_parameter` (RFC 9846 §4.3.8 and §4.3.7) |
| `d.consistent HRR` | group only in supported_groups, empty key_share; then a correct 2nd ClientHello | HelloRetryRequest (RFC 9846 §4.2.1, MUST) and ServerHello |
| `d.preferred without key_share` | hybrid preferred without key_share and x25519 with key_share | free: ServerHello x25519 or HRR to the hybrid |
| `d.HRR then 2nd CH for another group` | after the HRR, a key_share for another group | the standard does not fix what the server does |
| `d.HRR then 2nd CH with coef` / `with bad ecdhe` / `too long` | after the HRR, a 2nd ClientHello with an ek out of range, an invalid ECDHE share or one extra byte | `illegal_parameter` |
| `x.*` | comparison with classical groups: valid secp256r1, secp256r1 with 0x06/0x07, x25519 with u=0 | — |

Each case is run twice (rounds) with fresh keys; a result only counts if it is the same in both.

## Categories

- `CONFORMS`.
- `MUST`: the implementation accepts what the standard says to reject (it answers ServerHello and goes on with encrypted records), or it does not send the mandatory HelloRetryRequest.
- `MUST_ALERT`: it aborts, but with an alert other than the one the standard fixes (also `close_notify`, which is an alert). RFC 9846 §6.2: "abort the handshake with an X alert" means "MUST send alert X if it sends any alert".
- `SHOULD`: it aborts without sending any alert; or, where the standard does not fix the alert (classical x25519, point form), with one that is not an error alert (`close_notify`). RFC 9846 §6.2: "SHOULD send an appropriate fatal alert".
- `FREE`: the standard leaves the choice (MAY, or it does not say what to do); what each one does is recorded. Also `decode_error` in the length cases: the standard leads to `illegal_parameter`, but RFC 9846 §6 reserves `decode_error` for messages that cannot be parsed, and a wrong length can be read that way.
- `NOT_APPLICABLE`: group not enabled in that implementation.
- `OUR_SIDE`: the case could not be sent (error in our client, or server down). It says nothing about the implementation.
- `REVIEW`: unexpected answer; looked at by hand.

## Client side (`bad_server.py`, `clients.sh`)

The test server answers the ClientHello with a ServerHello whose hybrid share has one defect: ML-KEM ciphertext one byte short (`ct_short`) or one byte too long (`ct_long`), only the ECDHE share (`ecdhe_only`), invalid ECDHE share (`ecdhe_invalid`: X25519 u=0 or a point off the curve) or a valid point in 0x06/0x07 encoding (`ecdhe_06`). It requires `illegal_parameter` (RFC 10024 §4.2: "the client MUST check if the ciphertext length matches the selected group and abort with an illegal_parameter alert if it fails"). The `control` case sends a valid share: if the client does not abort within 3 s it is sent an encrypted padding record, and if it tries to decrypt it (`bad_record_mac` or an encrypted record) it has accepted the ServerHello. That checks that the set-up works.

The clients are `openssl s_client`, `bssl client`, wolfSSL's `examples/client/client`, NSS `tstclnt`, `botan tls_client`, `gnutls-cli` and our own programs for Go and rustls.

In addition, `tlslite_long_share_server.py` runs the full handshake (with Finished) with a server share that has one extra byte at the end: it shows whether a client that does not abort at the ServerHello goes on to accept the handshake. It could not be used with wolfSSL: tlslite-ng rejects its ClientHello because it offers secp224r1 (0x0015) with TLS 1.3 only.

## Versions tested (29 November 2026)

We first ran these tests on 25 November 2026; the logs in [`../results/hybrid/`](../results/hybrid/) are from a complete second run on 29 November 2026, with the scripts as published here. Where a development branch has moved, the commit of the first run is given too.

| Implementation | Version |
|---|---|
| OpenSSL | 3.5.9, tag `openssl-3.5.9` at `45e844fa2a14`; master at `2c112b259312` (4.2.0-dev; first run: `d94024ffc7e7`) |
| BoringSSL | main at `a003590712db` (first run: `6808336722d5`) |
| wolfSSL | master at `8d2d1d57fa46` (`version.h` says 5.9.4; it is later than that release; first run: `cf9d95a74c70`) |
| GnuTLS | 3.8.14 release tarball, with leancrypto 1.9.1 and nettle 3.10.2 |
| Go | 1.27.3 (`crypto/tls`) |
| rustls | 0.23.46 with aws-lc-rs 1.19.0, rustc 1.100.0 |
| NSS | master at `5eae8b16c663` (3.135), NSPR 4.41 |
| Botan | master at `3ee5a99b7be8` (3.15.0, unreleased; first run: `7b9671d4a13e`) |
| tlsfuzzer / tlslite-ng | `51aad6e9ae42` / `7e95ea1a86c0` (0.9.0b2); Python 3.14.2, ecdsa 0.19.2, kyber-py 1.2.0 |

Host tools: gcc 13.3.0, cmake 3.28.3, and the system OpenSSL 3.0.13 only to generate the certificates. A 2-core x86_64 machine.

## Expected output

What the run of 29 November 2026 gave (`table.py`; its output is `summary_table.txt` in [`../results/hybrid/`](../results/hybrid/)):

- **tlsfuzzer `test-tls13-mlkem.py`**, identical in both rounds: wolfSSL, Go, NSS and GnuTLS 2583 of 2583; BoringSSL 777 of 777; rustls 1552 of 1552. OpenSSL 3.5.9 and master 2581 of 2583: the two failures are `invalid ECDH point format: hybrid` in `secp256r1mlkem768` and `secp384r1mlkem1024` (see `c.hybrid_form`). Botan 2575 of 2583: the 8 failures are `sanity`, `basic connection` and `basic connection with HRR`, the echo-server effect described above. `test-no-mlkem-in-old-tls.py`: 12 of 12 everywhere except Botan (5 of 12, same effect).
- **Our own cases**: every case required by the standard is `ok` in every implementation. The only `SHOULD` cells are wolfSSL's in two classical controls (`x.secp256r1 hybrid form`, `x.x25519 u=0`), where it closes without an alert. Among the `free` cases: OpenSSL accepts `c.hybrid_form` and the others reject it with `illegal_parameter`; `d.repeated key_share` is rejected with `illegal_parameter` by BoringSSL, wolfSSL, rustls and Botan and accepted by OpenSSL, Go, NSS and GnuTLS; for `d.preferred without key_share` OpenSSL and wolfSSL choose x25519 (and so does NSS in `SecP384r1MLKEM1024`) and the others send a HelloRetryRequest for the hybrid; after `d.HRR then 2nd CH for another group` all abort with `illegal_parameter` except GnuTLS (`handshake_failure`).
- **Client side, `bad_server.py`**: wolfSSL, Go, rustls, NSS, Botan and GnuTLS answer every defective case, `ecdhe_06` included, with `illegal_parameter`. OpenSSL (3.5.9 and master) and BoringSSL abort `ct_short`, `ct_long`, `ecdhe_only` and `ecdhe_invalid` with `internal_error`; OpenSSL accepts `ecdhe_06`. In `control` every client accepts the ServerHello.
- **Client side, `tlslite_long_share_server.py`**: every client completes the normal handshake and aborts the one with the extra byte. One exception in the published logs: in one of the two repetitions of the normal handshake with `SecP384r1MLKEM1024`, the GnuTLS client did not connect to the test server, so that repetition shows no handshake; the other repetition completed, as both did in the first run. The aborts are `illegal_parameter` (OpenSSL and BoringSSL: `internal_error`); wolfSSL: not applicable (see above).

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
