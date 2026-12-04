# Hybrid ML-KEM in TLS 1.3: the releases that are actually installed

## Summary

[`2026-tls13-mlkem-key-exchange-conformance`](../2026-tls13-mlkem-key-exchange-conformance/) tested the current code of each TLS library. Here we ran the same cases against the releases that are installed: the first ones that shipped `X25519MLKEM768`, and those packaged by the distributions in support on 26 November 2026. Every case is defined in advance, with the response that RFC 10024 requires. This is not fuzzing and not a search for crashes; nothing crashed.

Most of these releases behave exactly as the current versions do. The exceptions are in OpenSSL 3.5.0 and in wolfSSL before the latest code, and all of them have since been fixed:

- **OpenSSL 3.5.0**, as a server, sends `internal_error` instead of `illegal_parameter` when the X25519 half of the client's share is all zeros. Fixed in 3.5.1. No distribution in our list ships 3.5.0.
- **wolfSSL 5.8.0 to 5.9.0** do not check that the ECDHE point is on the curve, on either side, and go on with the handshake. Fixed in 5.9.1.
- **wolfSSL 5.8.x**, as a server, does not check the coefficients of the client's ML-KEM key. Fixed in 5.9.0.
- **wolfSSL up to 5.9.4**, the latest release, aborts without an alert on a malformed ML-KEM share. The SHOULD is missing; the MUST is met. Fixed only on the development branch.

In every version from 3.5.0 to 4.0.3, the OpenSSL client sends `internal_error`, as the current one does.

**Added on 3 December 2026.** OpenSSL released 3.5.10, 4.0.4 and 4.1.1 on 1 December 2026 (`938b2b47eb2a`, `17b1bb350226`, `e6d19b7ea820`). We ran the same cases against the three on 3 December, with the scripts as published: as a server each conforms in the 12 hybrid cases, and as a client each sends `internal_error` in the 12 hybrid cases, as the earlier versions do. Logs: `srv_openssl-<version>.log` and `cli_openssl-<version>.log` in [`tests/tls13-hybrid-older-releases/results`](../../tests/tls13-hybrid-older-releases/results/).

## What was tested

### The standard

RFC 10024 defines `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`; RFC 9846 §6.2 sets the rules for alerts. The requirements that can be tested from outside are quoted in the [previous note](../2026-tls13-mlkem-key-exchange-conformance/):

- the server checks the client's encapsulation key (FIPS 203 §7.2: exact length, every coefficient below 3329);
- the client checks the ciphertext length;
- both validate the ECDHE part and reject an all-zero X25519 secret;
- each failure is answered with `illegal_parameter`.

RFC 9846 §6.2: "abort with an X alert" means "MUST send alert X if it sends any alert"; sending an alert at all is a SHOULD. A P-256/P-384 point in the 0x06/0x07 form was also sent, as data only: RFC 10024 has no unambiguous MUST against it.

### What the distributions ship (26 November 2026)

| Distribution | OpenSSL | GnuTLS | NSS | wolfSSL | Go |
|---|---|---|---|---|---|
| Debian 13 (trixie) | 3.5.9-1~deb13u1 (released with 3.5.1-1; 3.5.0 was only in testing before the release) | 3.8.9-3+deb13u4, built without leancrypto, so without hybrids | 3.110 | 5.7.2 (without code point 0x11EC) | golang-1.24 1.24.4; in backports 1.25.12, 1.26.11 and 1.27 |
| Ubuntu 24.04 | 3.0.13 (no ML-KEM) | 3.8.3 (no ML-KEM) | 3.98 (only the xyber768d00 draft, out of scope) | 5.6.6 (no ML-KEM) | 1.22 by default (no hybrid); in universe golang-1.24 1.24.13, 1.25.14 and 1.26.8 |
| Ubuntu 26.04 | 3.5.5-1ubuntu3.7 | 3.8.12, built without leancrypto, so without hybrids | 3.120 | 5.9.1 (`--enable-distro`; ML-KEM is enabled by default in 5.9.1) | 1.26 (1.26.0 at release; 1.26.8 today); also 1.24.13 and 1.25.14 |
| RHEL/Alma 10.3 | 3.5.9 | 3.8.10 with leancrypto 1.5.0 bundled | 3.124 | — | 1.27.3 / 1.27.4 |
| RHEL/Alma 10.0 · 10.1 · 10.2 | 3.2.2 (no ML-KEM of its own) · 3.5.1 · 3.5.5 → 3.5.8 | 3.8.9 with leancrypto 1.3.0 · 3.8.10 · 3.8.10 | 3.101 → 3.112 · 3.112 · 3.112 → 3.124 | — | 1.23 / 1.24.4–1.24.6 · 1.25.3–1.25.9 · 1.26.2–1.26.10 |
| Fedora 43 · 44 · 45 | 3.5.9 · 3.5.9 · 4.0.3 | 3.8.13 · 3.8.14 · 3.8.14, with leancrypto 1.6.0 bundled | 3.134 · 3.133 · 3.131 | not listed in mdapi | 1.26.11 · 1.26.11 · 1.27.1 |

Sources:

- Debian: `qa.debian.org/madison.php` and `snapshot.debian.org`, plus `debian/rules` on `sources.debian.org`.
- Ubuntu: `ubuntu-archive-team.ubuntu.com/madison.cgi`.
- Fedora: `mdapi.fedoraproject.org`, plus the Fedora `.spec` files.
- Alma 10, a rebuild of RHEL 10: the listings of `repo.almalinux.org` and `vault.almalinux.org`, plus the CentOS Stream 10 `.spec` files.
- wolfSSL: its `configure.ac`.

### Releases tested

We built these from the upstream tag or release tarball. Go is the official binary, with its sha256 checked against `go.dev/dl`.

| Library | Version (date) | Commit or file | Why |
|---|---|---|---|
| OpenSSL | 3.5.0 (08-04-2025) | `636dfadc70ce` | first with ML-KEM; LTS |
| OpenSSL | 3.5.1 (01-07-2025) | `aea7aaf2abb0` | first after the May 2025 fixes; Debian 13 at release, RHEL 10.1 |
| OpenSSL | 3.5.5 (27-01-2026) | `67b5686b4419` | Ubuntu 26.04, RHEL 10.2 |
| OpenSSL | 4.0.3 (29-09-2026) | `af1775b60dfa` | Fedora 45 |
| Go | 1.24.0, 1.24.4, 1.24.13, 1.25.3, 1.26.0 | official binaries | 1.24.0 first with `X25519MLKEM768`; 1.24.4 Debian 13 and RHEL 10.0; 1.24.13 Ubuntu (universe); 1.25.3 RHEL 10.1; 1.26.0 Ubuntu 26.04 and first with the NIST-curve hybrids |
| GnuTLS | 3.8.9 + leancrypto 1.3.0 + nettle 3.10.1 | tarball, sha256 `69e113d802d1…` | first with leancrypto and with `SecP384r1MLKEM1024`; RHEL 10.0 |
| GnuTLS | 3.8.10 + leancrypto 1.5.0 | tarball, sha256 `db7fab7cce79…` | RHEL 10.1 to 10.3 |
| GnuTLS | 3.8.13 + leancrypto 1.6.0 | tarball, sha256 `ffed8ec1bf09…` | Fedora 43 |
| NSS | 3.105 (NSPR 4.35), 3.110 and 3.112 (NSPR 4.36), 3.120 (NSPR 4.38.2) | `fe50129c71e0`, `e0109c37c9ce`, `1e1bcffeb9e0`, `cea810c3cabd` | 3.105 first with `mlkem768x25519`; 3.110 Debian 13; 3.112 RHEL 10.0/10.1; 3.120 Ubuntu 26.04 and first with the three hybrids |
| rustls | 0.23.22 + aws-lc-rs 1.12.2 | crates.io; aws-lc-rs pinned to the latest release at that date (21-01-2025) | first with `X25519MLKEM768` in the core and supported by default (30-01-2025); preferred by default since 0.23.27 |
| wolfSSL | 5.8.0, 5.9.0, 5.9.1, 5.9.4 | `b077c81eb635`, `922d04b3568c`, `1d363f3adceb`, `3c5eead44904` | 5.8.0 first with code point 0x11EC (24-04-2025); 5.9.0 and 5.9.1 to date the fixes; 5.9.1 Ubuntu 26.04; 5.9.4 latest release |

We tested the three hybrids wherever they exist: OpenSSL, GnuTLS, NSS from 3.120, Go from 1.26, and wolfSSL. Elsewhere only `X25519MLKEM768` exists, and that is what we tested: NSS up to 3.112 (`lib/ssl/sslt.h`), Go 1.24 and 1.25, and rustls 0.23.22.

### Cases

The cases are those of the previous note, sent by the same hand-written TLS 1.3 peer, unchanged. Each one was run twice.

- **Servers, for each hybrid group:**
  - the normal handshake (the control);
  - a client share one byte short or one byte long;
  - coefficient 0 set to 3329;
  - an all-zero X25519 half, in `X25519MLKEM768`, or a point off the curve, in the NIST-curve hybrids;
  - the 0x06/0x07 point.
- **Clients, for each hybrid group:**
  - the normal handshake;
  - a ciphertext one byte short or one byte long;
  - the correct share plus one byte at the end;
  - an all-zero X25519 half or a point off the curve;
  - the 0x06/0x07 point.
- **Classical controls, on both sides:** X25519 normal, one byte short or long, and all zeros; P-256 normal and off the curve (and one byte short or long on the client side).

Every alert was captured twice: what the peer received, and what the process under test wrote (`strace`).

Each older release was compared, case by case, with the current version of the same library, run with the same script:

- OpenSSL 3.5.9;
- Go 1.27.3;
- NSS 3.135 (development branch `5eae8b16c663`);
- wolfSSL development branch `8d2d1d57fa46` (first run: `a1c56138d9d0`);
- rustls 0.23.46.

GnuTLS has no reference build: 3.8.9 already conforms in every case, as 3.8.14 did in the previous note.

In all: **2,326 connections**.

- By version: 1,870 with the older releases, including the second rounds of OpenSSL 3.5.0 and wolfSSL 5.8.0 on both sides and of the wolfSSL 5.9.4 server, and 456 with the current references.
- By group: 1,530 with a hybrid group, and 796 classical controls. 160 of the hybrid connections carry the 0x06/0x07 point, which is data only.

Each normal case completed the handshake with the same script that then sent the defect, except in the wolfSSL 5.8.0 client (detail 5).

We first ran these tests on 26 November 2026; the logs in [`tests/tls13-hybrid-older-releases/results`](../../tests/tls13-hybrid-older-releases/results/) are from a complete second run on 29 November 2026, with the scripts as published here. Every result was the same, except where the random effect of detail 5 fell. The logs of OpenSSL 3.5.10, 4.0.4 and 4.1.1 are from 3 December 2026.

Results for further implementations are held until their maintainers have finished handling our reports.

## Result

| Library and version | Distributions that ship it today | Server | Client | Same as the current version? |
|---|---|---|---|---|
| OpenSSL 3.5.0 | none of those in support | **all-zero X25519 in `X25519MLKEM768` → `internal_error`**; the rest conforms | `internal_error` in the 12 hybrid cases (as today) | **No**: the server with all-zero X25519 (and the classical all-zero X25519 control, on both sides) |
| OpenSSL 3.5.1 · 3.5.5 · 4.0.3 | Debian 13 (at release) and RHEL 10.1 · Ubuntu 26.04 and RHEL 10.2 · Fedora 45 | conforms | `internal_error` (as today) | Yes, in all 48 cases |
| Go 1.24.0 · 1.24.4 · 1.24.13 · 1.25.3 | Debian 13, RHEL 10.0, Ubuntu (universe), RHEL 10.1 | conforms (`X25519MLKEM768`) | conforms | Yes |
| Go 1.26.0 | Ubuntu 26.04 (at release) | conforms (the three hybrids) | conforms | Yes |
| GnuTLS 3.8.9 · 3.8.10 | RHEL 10.0 · RHEL 10.1–10.3 | conforms | conforms | Yes (as 3.8.14) |
| GnuTLS 3.8.13 | Fedora 43 | conforms | conforms | Yes |
| NSS 3.105 · 3.110 · 3.112 | — · Debian 13 · RHEL 10.0/10.1 | conforms | conforms | Yes |
| NSS 3.120 | Ubuntu 26.04 | conforms (the three hybrids) | conforms | Yes |
| rustls 0.23.22 | (distributed as a crate) | conforms | conforms | Yes |
| wolfSSL 5.8.0 | none (Debian 13 has 5.7.2, without 0x11EC) | **does not abort** with a coefficient ≥ 3329 or with a point off the curve (it sends its whole flight); with ±1 byte it closes **without an alert** | **does not abort** with a point off the curve (it derives another secret and goes on) | **No** |
| wolfSSL 5.9.0 | — | coefficient and ±1 byte: closes **without an alert**; point off the curve: **does not abort** | point off the curve: **does not abort** | **No** |
| wolfSSL 5.9.1 · 5.9.4 | Ubuntu 26.04 · (Debian sid has 5.9.2) | coefficient and ±1 byte: closes **without an alert**; the rest conforms | conforms | **No**, only the alert |

The 0x06/0x07 point is accepted by every OpenSSL release tested, on both sides, as by the current one. All the other libraries reject it with `illegal_parameter`.

Second runs:

- The differences were repeated in a second full round: OpenSSL 3.5.0 on both sides, wolfSSL 5.8.0 on both sides and the wolfSSL 5.9.4 server. The second round gave the same results, except for the random effect described in detail 5.
- The wolfSSL behaviours also appear across consecutive releases.

## Details

### 1. OpenSSL 3.5.0 server: `internal_error` for an all-zero X25519 half. Fixed in 3.5.1

- **What happens.** With `X25519MLKEM768` and the client's X25519 half set to 32 zero bytes, the server aborts with `15 03 03 00 02 02 50` (`internal_error`).
  - The peer receives it, and the process writes it: `write(4, "\x15\x03\x03\x00\x02\x02\x50", 7)`.
  - On `stderr`: `ossl_ecx_compute_key:failed during derivation:crypto/ec/ecx_key.c:146` and `ssl_encapsulate:internal error:ssl/s3_lib.c:5144`.
  - Two rounds of two.
- **In 3.5.1, 3.5.5, 4.0.3 and 3.5.9:** `02 2f` (`illegal_parameter`), with the same script.
- **The classical control does the same in 3.5.0.** An all-zero X25519 share in the `x25519` group also gives `internal_error`, both in the server (`ssl_derive`, `s3_lib.c:5039`) and in the client. It is not specific to the hybrid path; it was fixed at the same time.
- **The fix came in two PRs:**
  - [PR 27627](https://github.com/openssl/openssl/pull/27627), "s3_lib.c: Use illegal_parameter for failing encapsulation in ml_kem": commit `51e1bd46ca` on the 3.5 branch (`e66097fc66` on master), 16-05-2025. After `EVP_PKEY_encapsulate` it replaces `SSLfatal(s, SSL_AD_INTERNAL_ERROR, …)` with `SSLfatal(s, SSL_AD_ILLEGAL_PARAMETER, SSL_R_BAD_KEY_SHARE)`.
  - For the classical path, [PR 27597](https://github.com/openssl/openssl/pull/27597), "Handle weak x keys as illegal_parameter alert": `cc34706304` on 3.5 (`5da4ea10be` on master), 15-05-2025, in `ssl_derive`.
  - The first release with both is 3.5.1 (01-07-2025); they are also in 3.0.17, 3.2.5, 3.3.4 and 3.4.2 (checked with `git tag --contains`).
- **Who ships it.** No distribution in our list. Debian 13 was released with 3.5.1 (3.5.0 only passed through testing), RHEL 10.1 with 3.5.1, and Ubuntu 26.04 with 3.5.5.
- **Effect.** The server always aborts; only the alert code differs.

### 2. wolfSSL 5.8.0 to 5.9.0: no check that the ECDHE point is on the curve. Fixed in 5.9.1

- **Server.** With `SecP256r1MLKEM768` or `SecP384r1MLKEM1024` and the client's point off the curve, the server sends ServerHello and its whole encrypted flight: EncryptedExtensions, Certificate, CertificateVerify and Finished. It fails only later, when the client closes (`SSL_accept error -308`). The same in 5.8.0 (two rounds) and 5.9.0.
- **Client.** With the server's point off the curve, the client derives a secret from it. It cannot decrypt our flight (`wolfSSL_connect error -180, AES-GCM Authentication check fail`), and it sends a record encrypted with its own keys (`17 03 03 00 13 …`) that the peer cannot decrypt. The classical P-256 control does the same, so this is not specific to the hybrid path.
- **In 5.9.1, 5.9.4 and the development branch,** both sides send `illegal_parameter`: the server before the ServerHello, the client when it reads it.
- **The fix** is commit `0fb2d2ec1`, "ecc: fix invalid-curve attack via missing on-curve validation" (30-03-2026).
  - Its message explains two things: the check was only compiled with `USE_ECC_B_PARAM`, which a default build does not define, and "TLS is affected in default builds".
  - The first release with it is 5.9.1 (08-04-2026). 5.9.0 (18-03-2026) does not have it; we confirmed that by running it.
- **Who ships it.** No distribution in our list ships these releases with hybrids: Ubuntu 26.04 has 5.9.1. Debian 13 (5.7.2) has no hybrids. We did not test its classical control, and its `--enable-distro` build turns on other options that may change this.
- **Effect.** The project itself describes the missing check as an invalid-curve attack. We did not look for any effect.

### 3. wolfSSL 5.8.x server: no check of the ML-KEM key coefficients. Fixed in 5.9.0

- **What happens.** With coefficient 0 of the client's encapsulation key set to 3329, the 5.8.0 server encapsulates anyway and sends ServerHello and its whole flight. The same in the three groups, over two rounds.
- **From 5.9.0 on** the server aborts before the ServerHello. Up to 5.9.4 it sends no alert (detail 4).
- **The fix** is commit `2a08fbe3e`, "MLKEM: check public key when decoding: Check that the public key values are less than Q" (07-01-2026, PR 9621).
  - The first release with it is 5.9.0 (18-03-2026); we confirmed that by running 5.9.0.
  - We did not test 5.8.2 or 5.8.4. Their history suggests they do not have the fix either.
- **Who ships it.** No distribution in our list.

### 4. wolfSSL up to 5.9.4 server: abort without an alert on a malformed ML-KEM share. Fixed only on the development branch

- **What happens.** The server closes the connection without sending anything: the peer receives FIN and `strace` shows no alert. This happens with:
  - a client share one byte short or one byte long, in the three groups;
  - from 5.9.0 on, a coefficient ≥ 3329.

  On `stderr`: `SSL_accept error -173, Bad function argument` for the length, and `SSL_accept error -134, Setting Cert Public Key error` for the coefficient. The same in 5.8.0, 5.9.0, 5.9.1 and 5.9.4 (5.9.4 over two rounds).
- **On the development branch** (`8d2d1d57fa46`; first run: `a1c56138d9d0`) the server sends `15 03 03 00 02 02 2f`. So does the previous note, which used the same commit (first run: `cf9d95a74c70`).
- **The fix** is commit `82b2f2409`, "Send illegal_parameter alert for malformed ML-KEM key shares" (09-10-2026). No release of the C library has it; only a tag of the Rust wrapper contains it.
- **Reading of the standard.** The server aborts, which is what the MUST requires; what is missing is the alert. Under RFC 9846 §6.2, sending an alert is a SHOULD, and if one is sent it must be `illegal_parameter`. This is not a failure of a MUST.
- **Who ships it.** Ubuntu 26.04 (5.9.1, built with ML-KEM enabled by default) and Debian sid (5.9.2, outside our list).
- **What this changes in the previous note.** The previous note's "wolfSSL conforms" holds for the development branch, not for the latest release.

### 5. wolfSSL 5.8.0 client: sometimes sends an ML-KEM key that a conforming peer rejects. Data only, not explored

- **What happens.** In 4 of 68 hybrid handshakes, over two rounds (5 of 68 in the first run), the peer could not load the encapsulation key that the 5.8.0 client sent, although the key had the right length. The error was `ValueError('An ML-KEM-768 public key is 1184 bytes long')`; in the first run, also its equivalent for 1568 bytes. In both runs, one of them was a control case.
- **In 5.9.0, 5.9.1, 5.9.4 and the development branch** it happened in 0 of 34 handshakes each.
- **A likely cause.** We did not explore it: the key was not captured and the case was not repeated further. It matches commit `b272f784e`, "ML-KEM to bytes C: not reducing all values. Call to mlkem_csubq_c was only called on first array" (13-11-2025), first released in 5.8.4. Without that reduction an encoded coefficient can be ≥ 3329, and a server that performs the FIPS 203 §7.2 check must then reject the key.
- **This is a hypothesis** from the history; we have not checked it with bytes.
- **Who ships it.** No distribution in our list ships 5.8.0 or 5.8.2.

## OpenSSL issue 25781: did the server go on with the connection?

[Issue 25781](https://github.com/openssl/openssl/issues/25781) (23 October 2024) said that, with malformed hybrid shares, the server "doesn't abort the connection or aborts it with wrong alerts". Running 3.5.0, the first release with ML-KEM of its own, gave a mixed answer.

**For the cases with a fixed response, it does abort.** With a share one byte short or long, a coefficient out of range, a point off the curve, or an all-zero X25519 half, 3.5.0 always aborts before the ServerHello. Only the all-zero X25519 case gets the wrong alert (detail 1).

That report came before OpenSSL had its own ML-KEM: it followed an issue in oqs-provider. In February 2025, with ML-KEM already on the development branch, its author counted in the same issue 3 failures out of 2,583 tests, against 11 out of 24 at the start.

**For the 0x06/0x07 point, the report holds.** 3.5.0 accepts it and completes the handshake, as 3.5.1, 3.5.5, 4.0.3 and 3.5.9 do. That is what remains open in the issue (a comment of October 2025), and it is what [PR 33413](https://github.com/openssl/openssl/pull/33413) addresses. The standard does not forbid it with an unambiguous MUST.

## How to reproduce

[`tests/tls13-hybrid-older-releases`](../../tests/tls13-hybrid-older-releases/) has a `build.sh` that downloads and builds each release under `/tmp`, a `run.sh` that runs the cases inside a network namespace of its own, and a `table.py` that prints the case-by-case table and compares two implementations. It uses the peer and the reference builds of [`tests/tls13-mlkem-key-exchange/pure`](../../tests/tls13-mlkem-key-exchange/pure/). Its README lists the commands and the sha256 of every tarball and binary.

## Limits

- **The distributions' own builds.** We tested the upstream source with a minimal configuration. We applied none of the distributions' patches and used none of their build options:
  - for RHEL and Fedora, OpenSSL carries about 60 patches; one, `0053-Allow-hybrid-MLKEM-in-FIPS-mode.patch`, concerns the hybrids in FIPS mode only. Going by their names, none touches `key_share` parsing or the alerts;
  - for RHEL, GnuTLS 3.8.10 carries 40 patches. Among them, `gnutls-3.8.10-1841-hybrid-kx-zeroize.patch` erases the shared secret, the same fix that 3.8.13 has; `gnutls-3.8.10-fips-mlkem-unapproved.patch` concerns FIPS mode only. We tested the tarball with the same leancrypto, 1.5.0;
  - for RHEL, Go carries the golang-fips patches, which use OpenSSL in FIPS mode. We tested the official go.dev binaries, that is, the path without FIPS;
  - for Debian, OpenSSL carries six packaging patches, none about TLS. We could not read Ubuntu's patch list (Launchpad returned 403);
  - Debian and Ubuntu build wolfSSL with `--enable-distro`. We built it with `--enable-tls13 --enable-curve25519 --enable-ecc --enable-mlkem`. This is the most delicate point (detail 2): with other build options, the on-curve check may have existed before 5.9.1.
- **Intermediate releases not tested**, dated only from the history:
  - OpenSSL 3.5.2 to 3.5.4 and 3.5.6 to 3.5.8;
  - wolfSSL 5.8.2 and 5.8.4;
  - NSS 3.124;
  - Go 1.25.x other than 1.25.3, and 1.26.x other than 1.26.0;
  - GnuTLS 3.8.11 and 3.8.12.
- **GnuTLS 3.8.8** already had `X25519MLKEM768` and `SecP256r1MLKEM768` as experimental groups, but on liboqs. We did not test it, and no distribution in support ships it.
- **rustls.**
  - We tested only 0.23.22. 0.23.27, the first release that prefers the hybrid by default, was not tested; its key-exchange code is the same module.
  - `SecP256r1MLKEM768` (from 0.23.28) was not tested in older releases.
- **Missing hybrids.** Go 1.24 and 1.25 have no NIST-curve hybrids; nor does NSS up to 3.112.
- **Not tested.** BoringSSL has no releases. Ubuntu 24.04 has nothing with hybrids in its default packages, apart from Go in universe.
- **The peer.** It verifies the Finished, but not the certificate or CertificateVerify of the other end.
- **Transport.** Only TLS 1.3 over TCP; no DTLS.

## Method

The research strategy and the test code were designed and written with AI assistance, and the tests were run with AI tooling (Claude Fable 5.2, by Anthropic), under the direction of RatioLabs. Findings reported by automated runs were re-checked separately before being recorded here.

Maintainers of any of these projects are welcome to write to us at info@ratiolabs.eu.

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
