# SSH hybrid post-quantum key exchange (RFC 10042): conformance cases

Runs defined conformance cases against ten SSH implementations, as client and as server, with a hand-written test peer, `ssh_peer.py`, that sends one defect at a time. This is not fuzzing: each case has the response that the standard fixes. The methods are the three of RFC 10042 (`mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`), and, for comparison, `sntrup761x25519-sha512` (RFC 9941), `curve25519-sha256` and `ecdh-sha2-nistp256` / `-nistp384`. The results are described in [`advisories/2026-ssh-hybrid-kex-conformance`](../../advisories/2026-ssh-hybrid-kex-conformance/).

The test peer only does what comes before encryption: version exchange, KEXINIT, messages 30/31, the exchange hash H, the host key signature (Ed25519 or ECDSA) and NEWKEYS. It encrypts nothing: what is observed is whether the other side sends NEWKEYS, sends DISCONNECT (the raw packet is kept in the log) or closes the connection. ML-KEM, X25519, P-256/P-384 and the signatures come from pyca/cryptography 50.0.2; sntrup761 from liboqs 0.16.0. It honours a "guessed" first key exchange packet (RFC 4253 §7), which Dropbear sends. `python3 ssh_peer.py selftest` runs our client against our server in the normal case for every method; it checks the script, not the standards.

## Cases

The same cases for every implementation. "Client under test" means that `ssh_peer.py` is the server, and the other way round.

| Side under test | Defect | What `ssh_peer.py` sends |
|---|---|---|
| Client | `pq_short` / `pq_long` | ciphertext 1 byte short / 1 byte long (0x00 between the two halves) |
| | `trailing` | correct S_REPLY + 0x00 at the end |
| | `cl_zero` / `cl_offcurve` | X25519 all zero / P-256 or P-384 point with Y changed, off the curve |
| Server | `pq_short` / `pq_long` / `trailing` | the same in C_INIT (encapsulation key 1 byte short, 0x00 between the two halves, 0x00 at the end) |
| | `coef3329` / `coef4095` | coefficient 0 of the ML-KEM encapsulation key = 3329 / 4095 (the script checks that the key fails the check of FIPS 203 §7.2) |
| | `cl_zero` / `cl_offcurve` | as above |
| Both | `normal` | control: the same script with no defect |
| Both | `cl_short`, `cl_long`, `cl_zero`, `cl_offcurve` | the same defect in `curve25519-sha256`, `ecdh-sha2-nistp256` (and `-nistp384`): is it specific to the hybrid? |
| Both | `cl_compressed` | a valid point in compressed form (not fixed by the standard; only recorded) |

With `trailing` and `cl_zero`, the test server signs the H that a client which does not check would compute: if such a client accepted it, it would reach NEWKEYS.

Which defects run for each method is set by `defects()` in `run.sh`: `coef*` only with ML-KEM and only on the server side, `cl_zero` only with X25519, `cl_offcurve` and `cl_compressed` only with the NIST curves.

## Implementations

| `run.sh` argument | Implementation | Version | Driven by | Methods run |
|---|---|---|---|---|
| `openssh` | OpenSSH portable | 10.6p2 (`V_10_6_P2`) | `sshd -D -e` without privileges, `ssh -vvv` | mlkem768x25519, mlkem768nistp256, sntrup761x25519, curve25519, ecdh-nistp256 |
| `libssh-ossl` | libssh, built with OpenSSL 3.5.8 | 0.12.2 | `libssh_driver.c` | the three RFC 10042 methods, sntrup761x25519, curve25519, ecdh-nistp256, ecdh-nistp384 |
| `libssh-native` | libssh, built with the system OpenSSL 3.0.13 (ML-KEM from its copy of libcrux) | 0.12.2 | `libssh_driver.c` | the same without ecdh-nistp384; it has no mlkem1024nistp384 |
| `dropbear` | Dropbear | 2026.94 | `dropbear -F`, `dbclient` | mlkem768x25519, sntrup761x25519, curve25519, ecdh-nistp256 |
| `go` | Go `golang.org/x/crypto/ssh` | v0.59.0, Go 1.27.3 | `go_ssh/` | mlkem768x25519, curve25519, ecdh-nistp256 |
| `russh` | russh | 0.65.4 | `russh_ssh/` | the same |
| `asyncssh` | AsyncSSH (PyPI package) | 2.24.1 | `py_driver.py` | as `libssh-ossl` |
| `paramiko` | Paramiko (PyPI package) | 5.1.0 | `py_driver.py` | mlkem768x25519, `curve25519-sha256@libssh.org` (the only name it uses), ecdh-nistp256 |
| `wolfssh` | wolfSSH with wolfSSL 5.9.4 | 1.6.0 | example programs `echoserver` and `client` | the three RFC 10042 methods, curve25519, ecdh-nistp256, ecdh-nistp384 |
| `otp` | Erlang/OTP `ssh`, with OpenSSL 3.5.8 | 29.1.3 | `otp_driver.escript` | mlkem768x25519, curve25519, ecdh-nistp256 |
| `libssh2` | libssh2, main branch (1.11.1 has no hybrid method), client only | main branch | `libssh2_driver.c` | as `wolfssh` |

`repro_dropbear.sh` also runs Dropbear's main branch (built by the `dropbear-main` step).

The drivers (`libssh_driver.c`, `libssh2_driver.c`, `go_ssh/`, `russh_ssh/`, `py_driver.py`, `otp_driver.escript`) use each API in the normal way and print one `RESULT_<LIBRARY>` line per connection. The libssh and libssh2 drivers call the library's disconnect function when the handshake fails, as their examples do; with `NO_DISCONNECT=1` in the environment they do not, which shows whether the library sends anything by itself.

## Files

| File | What it does |
|---|---|
| `sources.sh` | downloads the source code at the pinned tags into `/tmp/d_ssh/src` and counts the files in which each hybrid method name appears; runs nothing that it downloads |
| `build.sh` | builds the steps named on the command line under `/tmp/d_ssh`; each step writes `/tmp/d_ssh/inst/<name>/VERSION` with the version and commit |
| `run.sh` | runs the cases for the implementations named; logs in `/tmp/d_ssh/logs/<impl>_<side><suffix>.log` |
| `repro_dropbear.sh` | the Dropbear corroboration: 2026.94 and the main branch, `normal`, `coef3329` and `coef4095` as server, three repetitions each, with `strace` of what the Dropbear process writes to the socket; log in `/tmp/d_ssh/logs/dropbear_corroboration.log` |
| `ssh_peer.py` | the test peer, as server (`server`) or client (`client`) |
| `table.py` | summarises the logs of `run.sh`: one row per implementation, side, method and defect, with the result of each repetition and the reading against the standard |

## Requirements

Linux x86_64 with unprivileged user namespaces (`unshare -rn`), `ip`, `ss`, `pgrep`, `strace` (for `repro_dropbear.sh`), git, gcc, make, cmake, autoconf, automake and libtool, python3 with venv, Go 1.27 and Rust (`cargo` and `rustc` in `~/.cargo/bin`), and network access for `sources.sh` and `build.sh`. The build expects OpenSSL 3.5.8 under `/opt/conda` (libssh-ossl, libssh2, Erlang/OTP) and the system's OpenSSL 3.0.13 under `/usr` (libssh-native).

Everything goes under `/tmp/d_ssh`. Nothing is installed system-wide, the system's `sshd` and `~/.ssh` are not touched, and the host keys are generated for the test (step `keys`).

`run.sh` and `repro_dropbear.sh` put themselves into a network namespace of their own in which only `lo` exists, and every server and client listens on or connects to 127.0.0.1 only. `build.sh` and `sources.sh` run outside it, because they download.

`build.sh` builds the Go, Rust and C drivers from `/tmp/d_ssh/scripts`, so this directory has to be copied there first. The steps `dropbear-main` and `libssh2` clone the current head of each main branch (`--depth 1`) and record its commit in `VERSION`; the commits in the published logs are Dropbear `b9d5c3f1d069` (first run: `99baf1828c13`) and libssh2 `dd1546700d0e`.

## Run

```sh
bash sources.sh
mkdir -p /tmp/d_ssh/scripts && cp -r . /tmp/d_ssh/scripts && cd /tmp/d_ssh/scripts
bash build.sh venv openssh libssh-ossl libssh-native dropbear liboqs libssh-prog keys go russh wolfssh otp dropbear-main libssh2
bash run.sh openssh libssh-ossl libssh-native dropbear go russh asyncssh paramiko wolfssh otp libssh2
bash repro_dropbear.sh
python3 table.py /tmp/d_ssh/logs/*_client.log /tmp/d_ssh/logs/*_server.log
```

`run.sh` takes these variables:

| Variable | Default | Meaning |
|---|---|---|
| `SIDE` | `both` | side under test: `client`, `server` or `both` |
| `REPS` | `2` | repetitions of each case |
| `METHODS` | per implementation | restrict to these methods |
| `DEFECTS` | per method and side | restrict to these defects |
| `SUFFIX` | empty | appended to the log name |
| `PEER_PORT`, `IMPL_PORT` | `6501`, `6601` | port of our test server, port of the server under test |
| `NO_DISCONNECT` | unset | passed to the libssh and libssh2 drivers (see above) |

For example, the libssh and libssh2 drivers without their disconnect call, one repetition:

```sh
NO_DISCONNECT=1 REPS=1 SUFFIX=_no_disconnect bash run.sh libssh-ossl libssh2
```

## Expected output

Each conversation ends with a line `RESULT: ...` from `ssh_peer.py`: `ACCEPTS_NEWKEYS` or `SENDS_REPLY and NEWKEYS (...)` (the other side went on), `DISCONNECT reason=N (...) «description»`, `CLOSES_WITHOUT_MESSAGE (FIN|RST, ...)`, `NO_RESPONSE`, `NOT_NEGOTIATED` or `OWN_ERROR`. `table.py` shortens these to `ACCEPTS`, `DISC N «...»`, `CLOSES(FIN|RST)` and so on, and adds a reading: `control ok`, `conforms` (DISCONNECT with reason 3), `aborts; reason other than 3`, `aborts without DISCONNECT`, `DOES NOT ABORT`, `not fixed (compression: MAY)` for `cl_compressed`, or `—` when the method was not negotiated.

Every `normal` row should read `control ok`. In our run, the readings were:

| Implementation | Reading, as client and as server |
|---|---|
| `openssh` | `aborts without DISCONNECT` in every defect; `cl_compressed` is also closed |
| `libssh-ossl`, `libssh-native` | `aborts; reason other than 3`: `DISC 11 «Bye Bye»`, sent by the driver's call to `ssh_disconnect()`; `cl_compressed` accepted. `libssh-native` as client shows `—` for `mlkem1024nistp384-sha384`; as server, the driver refuses the method and those cases do not appear |
| `dropbear` | as server, **`DOES NOT ABORT` with `coef3329` and `coef4095`** (`ACCEPTS(signature does not verify)`); every other defect, on both sides, `aborts without DISCONNECT`; `cl_compressed` is closed |
| `go` | `aborts without DISCONNECT`; `cl_compressed` is closed |
| `russh`, `paramiko` | `aborts without DISCONNECT`; `cl_compressed` accepted |
| `asyncssh` | `aborts; reason other than 3` (`DISC 2`); `cl_compressed` accepted |
| `wolfssh` | `conforms` in every defect; `cl_compressed` is also refused with `DISC 3` |
| `otp` | `conforms`, except `pq_short`, `pq_long` and `trailing` in `mlkem768x25519-sha256`: `aborts; reason other than 3` (`DISC 2 «Protocol error»`); `cl_compressed` accepted |
| `libssh2` | client only: `aborts; reason other than 3` (`DISC 11 «Normal Shutdown»`, sent by the driver's call to `libssh2_session_disconnect()`); `cl_compressed` accepted |

With `NO_DISCONNECT=1`, the libssh and libssh2 rows read `aborts without DISCONNECT`.

`repro_dropbear.sh` prints the number of `RESULT` lines (18). For both versions, `normal` gives `SENDS_REPLY and NEWKEYS (signature verified ...)` and `coef3329` and `coef4095` give `SENDS_REPLY and NEWKEYS (the signature does not verify with our H ...)`; the `dropbear strace|` lines show the same packets as the peer receives.

In our run the main run (`REPS=2`) had 529 cases, 1,058 conversations. No result changed between repetitions, except FIN or RST in two closes without a message.

## Results

See [`results/`](results/). We first ran these tests on 26 November 2026; the logs in `results/` are from a complete second run on 29 November 2026, with the scripts as published here. Every result was the same.

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
