# ML-KEM key exchange in TLS 1.3: hybrid and pure groups in eight implementations

## Summary

We tested how TLS 1.3 servers and clients handle malformed ML-KEM key shares, in the three hybrid groups of RFC 10024 and in the pure ML-KEM groups of `draft-ietf-tls-mlkem-11`. Every case is defined in advance, with the response that the standard requires. This is not fuzzing and not a search for crashes.

As servers, all eight implementations conform: they abort on every malformed client share with the required `illegal_parameter` alert. As clients, six of them conform. The OpenSSL and BoringSSL clients abort too, every time, but they send `internal_error` where the standard requires `illegal_parameter`. The connection never goes on; only the alert code is wrong, and we found no security effect. These are conformance findings.

Where the standard leaves the choice to the implementation (the 0x06/0x07 point encoding, a repeated key share, the group chosen when the preferred one has no key share), we record what each implementation does and count none of it.

## What was tested

### The standards

**RFC 10024** (August 2026, Standards Track) defines `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`. The requirements that can be tested from outside:

| Who | RFC 10024 | Text |
|---|---|---|
| Server | §4.2 | "For all groups, the server MUST perform the encapsulation key check described in Section 7.2 of [NIST-FIPS-203] on the client's encapsulation key and abort with an illegal_parameter alert if it fails." |
| Client | §4.2 | "For all groups, the client MUST check if the ciphertext length matches the selected group and abort with an illegal_parameter alert if it fails." |
| Both | §4.2 | "For all groups, both client and server MUST process the ECDHE part as described in Section 4.3.8.2 of [RFC9846], including all validity checks, and abort with an illegal_parameter alert if it fails." |
| Both | §4.3 | "both client and server MUST calculate the ECDHE part of the shared secret as described in Section 7.4.2 of [RFC9846], including the all-zero shared secret check for X25519, and abort the connection with an illegal_parameter alert if it fails." |

**`draft-ietf-tls-mlkem-11`** (17 September 2026) defines `MLKEM512` (0x0200), `MLKEM768` (0x0201) and `MLKEM1024` (0x0202). It is an Internet-Draft with intended status Informational, so its MUSTs are those of the draft. Its §4.2 says:

| Who | Text |
|---|---|
| Server | "For all parameter sets, the server MUST perform the encapsulation key check described in Section 7.2 of [FIPS203] on the client's encapsulation key, and abort with an illegal_parameter alert if it fails." |
| Client | "For all parameter sets, the client MUST check if the ciphertext length matches the selected parameter set, and abort with an illegal_parameter alert if it fails." |
| Both | "If ML-KEM decapsulation fails for any other reason, the connection MUST be aborted with an internal_error alert." |

The FIPS 203 §7.2 check has two parts: the encapsulation key has exactly 384k+32 bytes, and no coefficient is 3329 or more. An encapsulation key one byte short or long therefore fails it, just as one with a coefficient of 3329 or 4095 does. The last sentence of the table, the one that asks for `internal_error`, does not apply to any of our cases: ML-KEM has implicit rejection, so a ciphertext of the right length always yields a secret, which then fails at the Finished. RFC 10024 has a sentence that starts in the same way ("If ML-KEM decapsulation fails for any other reason"), and it does not cover a wrong length or an invalid ECDHE share either.

The alert rules are those of RFC 9846 §6.2: "The phrases "terminate the connection with an X alert" and "abort the handshake with an X alert" mean that the implementation MUST send alert X if it sends any alert." Sending an alert is a SHOULD: on an error the implementation "SHOULD send an appropriate fatal alert and MUST close the connection". So closing without an alert conforms, and sending another alert does not.

### Implementations

We built each of them locally from its published sources. For Go we used the official 1.27.3 release. We first ran these tests on 25 and 26 November 2026; the logs in [`tests/tls13-mlkem-key-exchange/results`](../../tests/tls13-mlkem-key-exchange/results/) are from a complete second run on 29 November 2026, with the scripts as published here. The table gives the commits of that run, and, where a development branch has moved, the commit of the first run. Every result was the same, except that in one repetition of one control the GnuTLS client did not connect to the test server (`SecP384r1MLKEM1024`, full handshake against the tlslite-ng server); the other repetition completed.

| Implementation | Hybrid groups | Pure ML-KEM groups |
|---|---|---|
| OpenSSL | 3.5.9 (`45e844fa2a14`) and master (`2c112b259312`; first run: `d94024ffc7e7`); for the re-check of the client, the same master (first run: `bcec9790eb3c`), 3.6.5 (`c8bd5a571085`) and 3.5.9 | master `2c112b259312` (first run: `bcec9790eb3c`), 3.6.5 and 3.5.9: 512, 768, 1024 |
| BoringSSL | main `a003590712db` (first run: `6808336722d5`): `X25519MLKEM768` only | the same: 1024 only |
| wolfSSL | development branch `8d2d1d57fa46` (first run: `cf9d95a74c70`; its `version.h` says 5.9.4, but it is later than that release) | the same commit (first run: `a1c56138d9d0`), built with `--enable-tls-mlkem-standalone`: 512, 768, 1024 |
| GnuTLS | 3.8.14 release tarball, with leancrypto 1.9.1 and nettle 3.10.2 | none (see below) |
| Go | 1.27.3, `crypto/tls` | 1.27.3: 1024 only |
| rustls | 0.23.46 with aws-lc-rs 1.19.0: `X25519MLKEM768`, `SecP256r1MLKEM768` | the same: 768, 1024 |
| NSS | development branch `5eae8b16c663` (3.135), NSPR 4.41 | the same: 1024 only, enabled with the policy `allow=mlkem1024` |
| Botan | development branch `3ee5a99b7be8` (first run: `7b9671d4a13e`; 3.15.0, unreleased) | the same: 512, 768, 1024 |

BoringSSL has no NIST-curve hybrids, and rustls 0.23.46 has no `SecP384r1MLKEM1024`.

The file and line references in this note were read at the commits of the first run.

### Cases

- **Servers, hybrid groups.** The ML-KEM tests of tlsfuzzer (`test-tls13-mlkem.py`, up to 2,583 conversations per server, and `test-no-mlkem-in-old-tls.py`) and 73 cases of our own, two rounds each: encapsulation keys with one coefficient of 3329 or 4095, shares one byte short or long, only one half of the share, the halves swapped, X25519 values that give an all-zero secret, P-256/P-384 points off the curve or out of range, and the same defects in a second ClientHello after a HelloRetryRequest.
- **Clients, hybrid groups.** A test server that answers with a defective ServerHello (ciphertext one byte short or long, only the ECDHE share, an invalid ECDHE share, a 0x06/0x07 point), two repetitions per case, and a complete handshake with one extra byte at the end of the server's share.
- **Independent re-check** of the OpenSSL and BoringSSL clients, with a TLS 1.3 peer written by hand on pyca/cryptography, which shares no code with the first scripts. Each alert was captured twice: the bytes the peer received and the bytes the process under test wrote (`strace`).
- **Pure ML-KEM**, with the same hand-written peer, extended: as servers, encapsulation keys one byte short or long and with coefficient 0, or the last coefficient, set to 3329 or 4095; as clients, ciphertexts one byte short or long, or with 16 random bytes added. Two repetitions each.
- **Classical controls** (X25519, P-256, P-384) with the same defects, on both sides, to see whether a behaviour belongs to the ML-KEM path.

In every implementation the normal case completes the handshake with the same script that then sends the defect. All runs took place inside a network namespace that contains only 127.0.0.1.

Results for further implementations are held until their maintainers have finished handling our reports.

## Result

### Conformant

As servers, OpenSSL, BoringSSL, wolfSSL, GnuTLS, Go, rustls, NSS and Botan meet every requirement above, in every group they support, hybrid and pure.

As clients, wolfSSL, GnuTLS, Go, rustls, NSS and Botan meet every requirement above, in every group they support, hybrid and pure (GnuTLS has no pure groups).

The wolfSSL result is for its development branch. The latest release, wolfSSL 5.9.4, aborts as a server on an ML-KEM share of the wrong length, or with a coefficient out of range, but it sends no alert: it misses a SHOULD, not a MUST. Commit `82b2f2409` ("Send illegal_parameter alert for malformed ML-KEM key shares", 9 October 2026) corrected that on the development branch, and no release of the C library has it yet. The details are in [`2026-tls13-hybrid-older-releases`](../2026-tls13-hybrid-older-releases/).

### 1. OpenSSL client: `internal_error` instead of `illegal_parameter`

In each of these cases the OpenSSL client aborts with `15 03 03 00 02 02 50`, which is `internal_error`:

- in the hybrid groups: a ciphertext one byte short or long, a server share with one extra byte at the end, a server share with only the ECDHE part, an X25519 share that gives an all-zero secret, and a P-256/P-384 point off the curve;
- in the pure groups `MLKEM768` and `MLKEM1024`: a ciphertext one byte short or long.

We saw the same in master (`2c112b259312`; first run: `bcec9790eb3c`), 3.6.5 and 3.5.9. The older releases, from 3.5.0 to 4.0.3, behave in the same way, and so do the three releases of 1 December 2026 (3.5.10, 4.0.4 and 4.1.1), which we ran on 3 December.

This happens only on the hybrid and pure ML-KEM paths. With the same defects in a classical group, the client sends `15 03 03 00 02 02 2f` (`illegal_parameter`); in 3.5.0 the all-zero X25519 control also gave `internal_error`, fixed in 3.5.1 (see the note on older releases). As a server, OpenSSL conforms. The client always aborts, so the difference is only the alert code.

The code, in master at `bcec9790eb3c`. The provider does detect the error: `providers/implementations/kem/mlx_kem.c:324-328` reports "wrong decapsulation input ciphertext size: 1121". The problem is in the SSL layer:

- `ssl/statem/extensions_clnt.c:2483-2490` passes the share to `ssl_decapsulate` without checking it;
- in `ssl/s3_lib.c`, lines 5579-5583 and 5591-5593 turn any failure into `SSLfatal(s, SSL_AD_INTERNAL_ERROR, …)`;
- the classical path sets `illegal_parameter` (`ssl/t1_lib.c:5111-5114` with `extensions_clnt.c:2471`, and `ssl/s3_lib.c:5533-5537`).

In 3.5.9, `ssl_decapsulate` is at `s3_lib.c:5461` and is called at `extensions_clnt.c:2031`. In 3.6.5 it is at `s3_lib.c:5531` and is called at `extensions_clnt.c:2025`.

The server side of this was already in OpenSSL's tracker:

- [Issue 25781](https://github.com/openssl/openssl/issues/25781), "Malformed hybrid ML-KEM key shares are not handled correctly", was opened in October 2024 by Alicja Kario, the author of tlsfuzzer.
- [PR 27627](https://github.com/openssl/openssl/pull/27627) and [PR 27597](https://github.com/openssl/openssl/pull/27597), both merged, make the server send `illegal_parameter`. That is consistent with what we saw.
- [PR 33413](https://github.com/openssl/openssl/pull/33413) is open. It notes in passing that `ssl_decapsulate()` turns any failure into `internal_error` and that the client path "is unchanged".

We added the client cases to issue 25781 as a comment on 26 November 2026.

### 2. BoringSSL client: the same alert, with every group

The BoringSSL client aborts with `internal_error` in these cases:

- in `X25519MLKEM768`, its only hybrid group, with each of the OpenSSL client's defects that applies to that group;
- in `MLKEM1024`, with a ciphertext of 1,567 or 1,569 bytes, or of 1,568 bytes followed by 16 more.

`strace` shows the change_cipher_spec record and the alert written together: `\x14\x03\x03\x00\x01\x01\x15\x03\x03\x00\x02\x02\x50`.

It does the same with the classical groups: X25519 shares of 31 or 33 bytes, an all-zero X25519 share, and P-256 points off the curve or of the wrong length. So the behaviour is general; it is not specific to ML-KEM.

The code, at main `6808336722d5`:

- each `Decap` sets `SSL_AD_ILLEGAL_PARAMETER`. That is `ssl/ssl_key_share.cc:274` for the hybrid, `95` for EC, `171` for X25519, and line 336 inside `MLKEM1024KeyShare::Decap` (`326-341`);
- `ssl_ext_key_share_parse_serverhello` then overwrites it at `ssl/extensions.cc:2552-2553`: `*out_alert = SSL_AD_INTERNAL_ERROR;`.

BoringSSL's own test runner cannot see this. When BoringSSL is a TLS 1.3 client, the runner cannot read the alert in plaintext and only expects "bad record MAC" (`ssl/test/runner/curve_tests.go:90-96`). Here too the client always aborts, and only the alert code differs.

### Pure ML-KEM: what each implementation supports

We checked this in the code and confirmed it with a complete handshake:

| Implementation | Pure groups | How they are enabled |
|---|---|---|
| OpenSSL | 512, 768, 1024 | `-groups MLKEM512:MLKEM768:MLKEM1024` |
| BoringSSL | 1024 | `-curves MLKEM1024` |
| wolfSSL | 512, 768, 1024 | only when built with `--enable-tls-mlkem-standalone` ("default: disabled", `configure.ac:2361-2364`); then `--pqc ML_KEM_x` |
| Go | 1024 (`tls.MLKEM1024`) | `CurvePreferences` |
| rustls | 768, 1024 | `kx_group::MLKEM768`, `MLKEM1024` |
| NSS | 1024 | `-I MLKEM1024` plus the policy `allow=mlkem1024`: it ships disabled for TLS ("applications must opt in", `lib/util/secoid.c`) |
| Botan | 512, 768, 1024 | policy `key_exchange_groups = ML-KEM-…` |

Three libraries have no pure ML-KEM in TLS. We read their code and did not run them:

- **GnuTLS** 3.8.14 and master (`2cb4201bf7f1`): `lib/algorithms/groups.c` has MLKEM768 and MLKEM1024 only as parts of the hybrids, without a `tls_id`.
- **LibreSSL** 4.4.1: only `X25519MLKEM768` (`ssl/t1_lib.c:312`).
- **mbedTLS** development branch (`0e2cc5fdac71`): no ML-KEM in `library/` or `include/`.

In the pure groups, every server conforms: OpenSSL (master, 3.6.5 and 3.5.9), BoringSSL, wolfSSL, Go, rustls, NSS and Botan. Among the clients, wolfSSL, Go, rustls, NSS and Botan conform. BoringSSL sends `internal_error` (point 2), and so does OpenSSL (point 1).

## Not fixed by the standard; not counted

- **A valid P-256/P-384 point with the prefix 0x06/0x07 in the NIST-curve hybrids.** OpenSSL master, 3.6.5 and 3.5.9 accept it, as server and as client, and complete the handshake. With the classical groups they reject it with `illegal_parameter`. wolfSSL, GnuTLS, Go, rustls, NSS and Botan reject it with `illegal_parameter`.
  - RFC 10024 §4.1 and §4.2 describe the uncompressed form ("the serialized value of the uncompressed ECDHE point representation"), but without a BCP 14 keyword.
  - The checks of RFC 9846 §4.3.8.2 that §4.2 refers to are: not the point at infinity, coordinates in range, on the curve. A valid point in this form passes them.
  - tlsfuzzer counts it as a failure: these are the two failures in OpenSSL's 2,583 conversations.
  - The matter is already in OpenSSL's tracker, in issue 25781 and in [PR 33413](https://github.com/openssl/openssl/pull/33413) (open), which rejects this form on both sides.
- **Two key shares for the same group.** RFC 9846 §4.3.8 says that servers "MAY check for violations of these rules and abort the handshake with an "illegal_parameter" alert". BoringSSL, wolfSSL, rustls and Botan abort with `illegal_parameter`. OpenSSL, GnuTLS, Go and NSS accept. A repeated entry in `supported_groups` is accepted by all.
- **A hybrid preferred in `supported_groups` without a key share, next to X25519 with one.** OpenSSL and wolfSSL choose X25519. BoringSSL, GnuTLS, Go, rustls and Botan send a HelloRetryRequest for the hybrid. NSS does so in `X25519MLKEM768` and `SecP256r1MLKEM768`, and chooses X25519 in `SecP384r1MLKEM1024`.
- **After a HelloRetryRequest, a second ClientHello with a share for another group.** RFC 9846 tells the client not to do this, and it does not say what the server should do. All the servers abort with `illegal_parameter`, except GnuTLS, which sends `handshake_failure`.
- **The wolfSSL server with classical groups.** With an X25519 share of 31 or 33 bytes, an all-zero X25519 share, or a P-256 point off the curve, it sends ServerHello and change_cipher_spec, then closes without an alert. It does abort, so only a SHOULD of RFC 9846 §6.2 is missing. The ML-KEM groups are not affected: there it aborts before the ServerHello with `illegal_parameter`.
- **Botan and tlsfuzzer.** Botan fails 8 of the 2,583 conversations (`sanity`, `basic connection` and `basic connection with HRR`). Its `tls_server` is an echo server and returns the request in two records, where tlsfuzzer expects one. This happens after Certificate, CertificateVerify and Finished have been verified, and a check that stops at the first data record completes those handshakes. It says nothing about conformance.

## How to reproduce

| Directory | Covers |
|---|---|
| [`tests/tls13-mlkem-key-exchange/hybrid`](../../tests/tls13-mlkem-key-exchange/hybrid/) | The hybrid groups, servers and clients: tlsfuzzer, our server cases, the defective test server |
| [`tests/tls13-mlkem-key-exchange/recheck`](../../tests/tls13-mlkem-key-exchange/recheck/) | The independent re-check of the OpenSSL and BoringSSL clients, the 0x06/0x07 point, and the OpenSSL client with pure ML-KEM |
| [`tests/tls13-mlkem-key-exchange/pure`](../../tests/tls13-mlkem-key-exchange/pure/) | The pure ML-KEM groups, servers and clients |

Each directory has a `build.sh` that downloads and builds the implementations under `/tmp`, and a `run.sh` that runs the cases inside a network namespace of its own. Its README gives the requirements, the commands, the commits we tested and the output to expect. The build scripts clone the default branch of each project on the day they run, so a later run builds later code unless those commits are checked out.

## Limits

- Pure ML-KEM is specified by an Internet-Draft (-11, Informational). If its §4.2 changes, so does the reading.
- Two MUSTs could not be tested with defined cases from outside: the one on reusing randomness, and the one that asks for `internal_error` when decapsulation fails for another reason.
- We used the example programs of each project (`s_server`/`s_client`, `bssl`, the wolfSSL examples, `selfserv`/`tstclnt`, `botan tls_*`, `gnutls-serv`/`gnutls-cli`) and minimal programs of our own for Go and rustls. We tested no real applications.
- wolfSSL's pure groups were tested only with `--enable-tls-mlkem-standalone`, and NSS's only with the `allow=mlkem1024` policy. We did not check what each implementation offers by default.
- MLKEM512 was tested only where it exists (OpenSSL, wolfSSL, Botan).
- Only TLS 1.3 over TCP was tested; no DTLS.
- The GnuTLS tarball's signature was not verified; we recorded its sha256.
- Our hand-written peers verify the Finished, but not the server's certificate or CertificateVerify.

## Method

The research strategy and the test code were designed and written with AI assistance, and the tests were run with AI tooling (Claude Fable 5.2, by Anthropic), under the direction of RatioLabs. Findings reported by automated runs were re-checked separately before being recorded here.

Maintainers of any of these projects are welcome to write to us at info@ratiolabs.eu.

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
