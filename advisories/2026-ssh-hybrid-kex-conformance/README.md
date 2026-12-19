# SSH hybrid post-quantum key exchange (RFC 10042): conformance of ten implementations

**Update, 19 December 2026.** Dropbear 2026.95 (9 December 2026) validates the ML-KEM key before encapsulating, and Erlang/OTP 29.2 (9 December 2026) has the fix described in point 2. Both were read in the releases and not run again. The results below are those of the versions in the table.

## Summary

We tested the hybrid key exchange of RFC 10042 in ten SSH implementations, as client and as server, with a hand-written test peer that sends one defect at a time. These are conformance tests with defined cases, not fuzzing: each case has the response that the standard fixes.

**Only one implementation does not abort in some case: the Dropbear server accepts an ML-KEM key that is out of range.** RFC 10042 requires the server to run the encapsulation key check of FIPS 203 §7.2, and Dropbear does not. We found no security effect.

All the other implementations abort on every defect. What differs is **how** they abort: only wolfSSH always sends what the standard requires, a DISCONNECT with reason 3 (`SSH_DISCONNECT_KEY_EXCHANGE_FAILED`). Erlang/OTP 29.1.3 sends reason 2 when the hybrid message has the wrong length; this is already fixed upstream. The others close without a DISCONNECT, or send another reason, and they do the same with the classical methods.

## The standard

- **RFC 10042** (August 2026, Informational): `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`. It is the publication of `draft-ietf-sshm-mlkem-hybrid-kex-10`. We read it in full.
- **Errata to RFC 10042:** erratum 9159 (technical, verified on 12 October 2026) corrects §2.1: where it says "the client MUST abort" after the server's checks, it should say "the server MUST abort". Erratum 9160 is editorial.
- **RFC 9941** (April 2026): `sntrup761x25519-sha512`, for comparison. No errata.
- RFC 8731 §3 (X25519), RFC 5656 §4 (ECDH), RFC 4253 §11.1 (disconnect reason codes), FIPS 203 §7.2.

### What is required and can be tested from outside

| | Who | What | Text | On failure |
|---|---|---|---|---|
| S1 | Server | Length of C_INIT | RFC 10042 §2.1: "the server MUST check that the length of the C_INIT is the sum of the expected length of each public key in the negotiated method, C_PK1 and C_PK2" | S3 |
| S2 | Server | Encapsulation key (FIPS 203 §7.2) | "It also MUST perform the encapsulation key checks defined in Section 7.2 of [FIPS203]" | S3 |
| S3 | Server | Abort | "If any of these checks fail, the client [errata 9159: server] MUST abort using a disconnect message (SSH_MSG_DISCONNECT) with a SSH_DISCONNECT_KEY_EXCHANGE_FAILED as the reason" | reason 3 |
| C1 | Client | Length of S_REPLY, before decapsulating | "the client MUST check that the length of the S_REPLY is the sum of the expected length of the traditional public key, S_PK1, and the ML-KEM ciphertext, S_CT2" | C2 |
| C2 | Client | Abort | "The client MUST abort using a disconnect message (SSH_MSG_DISCONNECT) with a SSH_DISCONNECT_KEY_EXCHANGE_FAILED as the reason if the check fails or decapsulation fails for any other reason" | reason 3 |
| E1 | Both | Classical part | "both the client and server MUST process the ECDH and X25519 public keys (C_PK1 and S_PK1) as described in Section 4 of [RFC5656] and Section 3 of [RFC8731], respectively, including validity and length checks and SSH disconnect messages if the checks fail" | DISCONNECT |
| E2 | Both | Valid NIST point | RFC 5656 §4: "All elliptic curve public keys MUST be validated after they are received" and "If a key fails validation, the key exchange MUST fail" | (E1) |
| E3 | Both | X25519 all-zero value, and length | RFC 8731 §3: "MUST check whether the computed Diffie-Hellman shared secret is the all-zero value and abort if so"; "Clients and servers MUST also abort if the length of the received public keys are not the expected lengths" | "An abort for these purposes is defined as a disconnect (SSH_MSG_DISCONNECT) of the session and SHOULD use the SSH_DISCONNECT_KEY_EXCHANGE_FAILED reason" |
| N1 | Both | sntrup761: lengths | RFC 9941 §3: "Clients and servers MUST abort if the length of the received public keys Q_C or Q_S are not the expected lengths" | DISCONNECT; reason 3 as a SHOULD |

FIPS 203 §7.2 (encapsulation key): (1) type check, length 384k+32; (2) modulus check, `ByteEncode12(ByteDecode12(ek[0:384k])) = ek[0:384k]`, that is, no coefficient ≥ 3329. FIPS 203 adds that ML-KEM.Encaps "shall not be run" with a key that has not been checked.

## What we tested

### The test peer

`ssh_peer.py`, written by hand: version exchange, KEXINIT, messages 30/31, the exchange hash H, the Ed25519/ECDSA host key signature and NEWKEYS. It does not encrypt: what can be observed is whether the other side sends NEWKEYS, sends DISCONNECT (the raw packet is kept) or closes. ML-KEM, X25519, P-256/P-384 and the signatures come from pyca/cryptography 50.0.2; sntrup761 from liboqs 0.16.0. The peer honours the "guessed" packet that Dropbear sends (RFC 4253 §7).

**Validation of the peer.** The normal case completes the exchange up to NEWKEYS with all ten implementations, in both roles (libssh2 has only a client) and in every method each one supports. The other side's signature verifies with our H. `mlkem1024nistp384-sha384` interoperates with libssh, AsyncSSH, wolfSSH and libssh2. Positive control: wolfSSH and Erlang/OTP send `DISCONNECT` with reason 3, and the peer reads it correctly.

Everything ran on Linux 6.8.0-1070-azure x86_64 (a GitHub Codespace), with each server and each client inside a network namespace of its own in which only `127.0.0.1` exists (`unshare -rn`, `ip link set lo up`). The host keys were generated for the test; the system's `sshd` and `~/.ssh` were not touched. Nothing connected to other machines except to download source code and standards. We first ran these tests on 26 November 2026; the logs in [`tests/ssh-hybrid-kex/results`](../../tests/ssh-hybrid-kex/results/) are from a complete second run on 29 November 2026, with the scripts as published here. Every result was the same.

### Cases

The same cases for every implementation.

| Role of the peer | Defect | What is sent |
|---|---|---|
| Server (tests the client) | `pq_short` / `pq_long` | ciphertext 1 byte short / 1 byte long (0x00 between the two halves) |
| | `trailing` | correct S_REPLY + 0x00 at the end |
| | `cl_zero` / `cl_offcurve` | X25519 all zero / P-256 or P-384 point with Y changed, off the curve |
| Client (tests the server) | `pq_short` / `pq_long` / `trailing` | the same in C_INIT |
| | `coef3329` / `coef4095` | coefficient 0 of the ML-KEM key = 3329 / 4095 (the script checks that the key fails FIPS 203 §7.2) |
| | `cl_zero` / `cl_offcurve` | as above |
| Both | `normal` | control: the same script with no defect |
| Both | `cl_short`, `cl_long`, `cl_zero`, `cl_offcurve` | the same defect in `curve25519-sha256`, `ecdh-sha2-nistp256` (and `-nistp384`): is it specific to the hybrid? |
| Both | `cl_compressed` | a valid point in compressed form (not fixed by the standard; only recorded) |

With `trailing` and `cl_zero`, the test server signs the H that a client which does not check would compute: if such a client accepted it, it would reach NEWKEYS.

**Volume:** 1,058 conversations in the main run (529 cases × 2 repetitions), 109 in the complementary runs without the disconnect call (`NO_DISCONNECT=1`, one repetition: libssh with OpenSSL 3.5.8 on both sides, and libssh2 as client) and 18 in the Dropbear corroboration. No result changed between repetitions, except FIN or RST in two closes without a message (of no significance).

### Implementations

| Implementation | Version and commit | Hybrid methods it supports | How it was driven |
|---|---|---|---|
| OpenSSH portable | 10.6p2, `d449e662b6b8` (system OpenSSL 3.0.13; ML-KEM from its copy of libcrux) | mlkem768x25519, mlkem768nistp256, sntrup761 | `sshd -D -e` without privileges, `ssh -vvv` |
| libssh | 0.12.2, `07430deb9b97`; two builds: OpenSSL 3.5.8 and OpenSSL 3.0.13 (libcrux) | the three RFC 10042 methods + sntrup761 (mlkem1024 only with OpenSSL ≥ 3.5) | our own program on the API |
| Dropbear | 2026.94, `28216cd9af82`; main branch `b9d5c3f1d069` (28 November 2026; first run: `99baf1828c13`, 11 November 2026) | mlkem768x25519, sntrup761 | `dropbear -F`, `dbclient` |
| Go x/crypto/ssh | v0.59.0, `6c966a7517bf`; Go 1.27.3 | mlkem768x25519 | our own program |
| russh | 0.65.4, `4977b1afba88` (ml-kem 0.3.4, aws-lc-rs 1.19.0) | mlkem768x25519 | our own program |
| AsyncSSH | 2.24.1, `5dbdf1849458` (PyPI package) | the three RFC 10042 methods + sntrup761 (with liboqs) | our own program |
| Paramiko | 5.1.0, `0e9ccb91e0f9` (PyPI package) | mlkem768x25519 | our own program |
| wolfSSH | 1.6.0, `8221e4ee48c9`; wolfSSL 5.9.4, `3c5eead44904` | the three RFC 10042 methods | its example programs `echoserver` and `client` |
| Erlang/OTP ssh | 29.1.3, `7b8fb15471db` (OpenSSL 3.5.8) | mlkem768x25519 | our own program (escript) |
| libssh2 | 1.11.1 has none; we tested the main branch, `dd1546700d0e` (18 November 2026), client only | the three RFC 10042 methods | our own program |
| Tectia | not tested (not free software) | | |

The file and line references in this note were read at the commits of the first run. They are the commits above, except for Dropbear's main branch, which was at `99baf1828c13`.

## Result

**Only one implementation does not abort in some case: the Dropbear server accepts an ML-KEM key that is out of range.** All the others abort on every defect. What differs is **how** they abort: only wolfSSH always sends what the standard requires.

| Implementation | As server | As client |
|---|---|---|
| OpenSSH 10.6p2 | Always aborts; **closes without DISCONNECT** | The same |
| libssh 0.12.2 | Always aborts; the library **sends no DISCONNECT**; if the application calls `ssh_disconnect()`, reason 11 "Bye Bye" | The same |
| Dropbear 2026.94 and main branch | **Does not abort with `coef3329` or `coef4095`: it replies and sends NEWKEYS.** Everything else: closes without DISCONNECT | Aborts; closes without DISCONNECT |
| Go x/crypto v0.59.0 | Aborts; closes without DISCONNECT | The same |
| russh 0.65.4 | Aborts; closes without DISCONNECT | The same |
| AsyncSSH 2.24.1 | Aborts with DISCONNECT reason 2 (PROTOCOL_ERROR) | The same |
| Paramiko 5.1.0 | Aborts; closes without DISCONNECT | The same |
| wolfSSH 1.6.0 | **Conforms in every case:** DISCONNECT reason 3 | **Conforms in every case** |
| Erlang/OTP 29.1.3 | Reason 3, except for **a wrong length of the hybrid message: reason 2** | The same |
| libssh2 (main branch) | — (it has no server) | Aborts; the library sends no DISCONNECT; the application, reason 11 |

With `curve25519-sha256` and `ecdh-sha2-nistp256`, each implementation behaves as it does with the hybrid methods. The only exception is Erlang/OTP (point 2). With `sntrup761x25519-sha512`, OpenSSH, libssh, Dropbear and AsyncSSH behave as with `mlkem768x25519-sha256`.

`table.py` prints the full table, case by case, from the logs.

## Details

### 1. Dropbear server: the encapsulation key is not checked (S2 and S3). Confirmed

The Dropbear server does not perform the encapsulation key check of FIPS 203 §7.2, which RFC 10042 makes mandatory.

- **What happens.** Given a C_INIT of the correct length in which coefficient 0 of the ML-KEM key is 3329 or 4095, the server sends `KEX_HYBRID_REPLY` (an S_REPLY of 1,120 bytes) and `NEWKEYS`. It should abort with DISCONNECT reason 3.
- **Repetitions.** For each of the two values (3329 and 4095): two in the main run (2026.94) and three more per version in the corroboration run (2026.94 and the main branch at `b9d5c3f1d069`; first run: `99baf1828c13`). In total 16 of 16: 10 with 2026.94 and 6 with the main branch. The normal control case: 3 of 3 per version.
- **Captures.** What the peer receives: `00 00 04 fc 08 1f 00 00 00 33 00 00 00 0b 73 73 68 2d 65 64 32 35 35 31 39 …` (REPLY, type 0x1f) and `00 00 00 0c 0a 15 …` (NEWKEYS). What Dropbear's child process writes (`strace`, `writev`): the same bytes. The signature does not verify with our H because the server encapsulated to a different key. Logs: `dropbear_server.log` and `dropbear_corroboration.log`.
- **It is not the test peer.** OpenSSH, libssh, Go, russh, AsyncSSH, Paramiko, wolfSSH and Erlang/OTP reject the same C_INIT. Go says "mlkem: invalid polynomial encoding".
- **Code** (2026.94 and the main branch at `99baf1828c13`, identical). `src/mlkem768.c:76-97`, `crypto_kem_mlkem768_enc()`: it copies the key and calls `libcrux_ml_kem_mlkem768_portable_encapsulate()` without first calling `libcrux_ml_kem_mlkem768_portable_validate_public_key()`. That function is in the header it includes (`src/libcrux_mlkem768_sha3.h:12246` onwards), but nothing uses it. In addition, `src/kex-pqhybrid.c:93-96` does not look at the return value of `kem_enc`.
- **Origin.** The code comes from OpenSSH. OpenSSH has validated the key since its first version with ML-KEM: 9.9p1, `kexmlkem768x25519.c:122-127`; today, `libcrux-mlkem-mldsa.c:89-91`. The adaptation to Dropbear (proposed in PR 342, January 2025) left that check out.
- **Specific to the hybrid:** yes. The check only exists for ML-KEM.
- **Security effect: no security effect found.** The malformed key is supplied by the client itself. If a man in the middle changed it, H would change and the signature would fail at the client. It is a conformance gap.

Because this is a conformance gap with no security impact, we did not send a report before publishing; this note is the record.

### 2. Erlang/OTP 29.1.3: reason 2 instead of 3 when the hybrid message has the wrong length (S3 and C2). Confirmed; already fixed upstream

- **What happens.** With `pq_short`, `pq_long` or `trailing`, in both roles, it sends `00 00 00 24 08 01 00 00 00 02 … "Protocol error"`. With the out-of-range key or the all-zero X25519 value, reason 3. With wrong lengths in `curve25519-sha256`, also reason 3. 2 of 2 in each case.
- **Code.** The length check is in the decoder: `lib/ssh/src/ssh_message.erl:574-591` throws `mlkem_init_invalid_size` or `mlkem_reply_invalid_size`. `ssh_connection_handler.erl:1485-1500` turns any decoding failure into `SSH_DISCONNECT_PROTOCOL_ERROR`.
- **Specific to the hybrid:** yes.
- **Already fixed upstream.** Pull request 11752 of `erlang/otp` ("ssh: support RFC 10042 ML-KEM hybrid key exchanges fully", merged into `maint` on 18 November 2026) changes exactly this: these errors become `KEY_EXCHANGE_FAILED`. It also adds the two NIST methods, with compressed and uncompressed points. It is not in 29.1.3. We checked this by reading the patch; we did not run the `maint` branch.

### 3. Aborting without DISCONNECT, or with another reason (S3, C2, E1). General, not specific to the hybrid

- **They close the TCP connection without sending anything:** OpenSSH, Dropbear, Go, russh and Paramiko, in both roles and with every defect.
  - OpenSSH: `packet.c:2066-2125`, `sshpkt_vfatal()` calls `logdie` without `ssh_packet_disconnect`. In the log: "ssh_dispatch_run_fatal: … incorrect signature / invalid format / invalid elliptic curve value / unexpected internal error".
  - Go: it only sends `disconnectMsg` during authentication (`server.go:684` and `:697`). If the key exchange fails, it closes the connection (`handshake.go:392`).
  - russh: it defines `KeyExchangeFailed = 3` (`lib_inner.rs:307`), but does not use it in the key exchange.
  - Paramiko: `transport.py` only processes the `MSG_DISCONNECT` it receives; it never sends one.
  - Dropbear: `dropbear_exit("Bad sntrup")`, also for ML-KEM.
- **The library sends nothing, and the application sends reason 11:** libssh and libssh2.
  - libssh does not use `SSH2_DISCONNECT_KEY_EXCHANGE_FAILED` anywhere. `ssh_disconnect()` always sends `BY_APPLICATION` (`src/client.c:812-843`). Without that call (`NO_DISCONNECT=1` in our driver), it closes without a message. An application on libssh cannot send reason 3.
  - libssh2: the same with `libssh2_session_disconnect()`.
- **Reason 2:** AsyncSSH raises `ProtocolError` (`asyncssh/kex_dh.py:499-522`), with texts such as "Invalid PQ client public key". It has `KeyExchangeFailed`, but does not use it here.
- **Not specific to the hybrid:** they all do the same with `curve25519-sha256` and `ecdh-sha2-nistp256`, where RFC 8731 §3 also defines aborting as disconnecting (with the reason as a SHOULD).
- **Effect:** no security effect. They all abort before NEWKEYS. What fails is the diagnostic that the other side receives.

### 4. wolfSSH: conforms

wolfSSH 1.6.0 conforms in every case, as server and as client: every defect gets a DISCONNECT with reason 3.

## What the standard does not fix

- **Compressed points:** §2.3.1 and §2.3.2 say "point compression may be used". There is no MUST to accept them or to reject them, and it clashes with the "expected length" check of C1 and S1 (33 or 65 bytes on P-256).
- **The text of the description** in the DISCONNECT.
- **Decapsulation failure with a ciphertext of the correct length:** ML-KEM does not fail (implicit rejection). It cannot be observed from outside.
- The internal order of the checks can only be seen by reading the code.

### Not counted

- **Compressed points (P-256/P-384).**
  - Accepted by libssh, AsyncSSH and libssh2, and by russh, Paramiko and Erlang/OTP in the classical method.
  - Rejected by OpenSSH and wolfSSH, and by Dropbear and Go in the classical method.
  - The standard allows them ("may be used"), but does not require accepting them. An interoperability risk, not a conformance failure. OTP's pull request 11752 accepts them.
  - **Not fixed by the standard; not counted.**
- **Exact length before decapsulating, in the NIST methods.** OpenSSH (`kexmlkem768ecdh.c:131` and `:248`, `<=` instead of `!=`), libssh (`hybrid_mlkem.c:447-457`) and AsyncSSH (`kex_dh.py:493-494`) take "the rest" as the point. They decapsulate before knowing whether anything is missing or left over, and the point fails afterwards. From outside this cannot be seen: they abort all the same. With compression allowed, the "expected length" of S_PK1 is not unique. **Doubtful reading; not counted.**

## Limits

- **sntrup761:** our peer uses liboqs 0.16.0, whose sntrup761 has been OpenSSH's code since 0.16. Dropbear and libssh (copies) and AsyncSSH (liboqs) use the same code. For sntrup761 the peer is not independent; only the lengths and X25519 count.
- AsyncSSH and Paramiko share pyca/cryptography's ML-KEM with the peer. The defects are built by hand, and the FIPS 203 check is done by the script on its own.
- **Some methods are not supported** (recorded, not tested): Go, russh, Paramiko and Erlang/OTP 29.1.3 have only mlkem768x25519. OpenSSH has no mlkem1024nistp384. Dropbear has no NIST methods. libssh with OpenSSL 3.0 has no mlkem1024. libssh2 1.11.1 has none.
- When the implementation under test is the client, with `pq_short`, `pq_long` and `cl_offcurve`, a client that did not check would also abort, when the signature fails. That it does check is seen in the code, not from outside. `trailing` and `cl_zero` do tell the two apart.
- **Example programs and our own programs:** wolfSSH was tested with its example programs; libssh, Go, russh, AsyncSSH, Paramiko, OTP and libssh2 with our own programs, which use the API in the normal way.
- **Third-party software:** OpenSSL 3.5.8 is the one installed under `/opt/conda` on the test machine. AsyncSSH, Paramiko and pyca/cryptography are the PyPI packages of the versions given.
- Not tested: the second key exchange (rekey), strict-KEX, pure ML-KEM, the other cryptographic backends of libssh, and OTP's `maint` branch.

## How to reproduce

[`tests/ssh-hybrid-kex`](../../tests/ssh-hybrid-kex/) has the scripts and a README with the requirements and the expected output. In this order: `bash sources.sh`, `bash build.sh venv openssh libssh-ossl libssh-native dropbear liboqs libssh-prog keys go russh wolfssh otp dropbear-main libssh2` and `bash run.sh <impl>` (variables `REPS`, `SIDE`, `METHODS`, `DEFECTS`, `SUFFIX`). Then `bash repro_dropbear.sh` and `python3 table.py <log>`. `run.sh` and `repro_dropbear.sh` put themselves into a network namespace of their own.

Maintainers of any of these projects are welcome to write to us at info@ratiolabs.eu.

## Method

The research strategy and the test code were designed and written with AI assistance, and the tests were run with AI tooling (Claude Fable 5.2, by Anthropic), under the direction of RatioLabs.

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
