| Side under test | Impl. | Group | Case | Repetitions (what tls13_peer saw) | Alert written (strace) | Assessment |
|---|---|---|---|---|---|---|
| client | boringssl | MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| client | boringssl | MLKEM1024 | ct_short | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | boringssl | MLKEM1024 | ct_long | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | boringssl | MLKEM1024 | extra_end_random16 | alert internal_error (level 2) (x2) | 02 50 (internal_error) | wrong alert (MUST) |
| client | boringssl | x25519 | normal | handshake complete (x2) | — | classical control |
| client | boringssl | x25519 | ecdhe_short | alert internal_error (level 2) (x2) | 02 50 (internal_error) | classical control |
| client | boringssl | x25519 | ecdhe_long | alert internal_error (level 2) (x2) | 02 50 (internal_error) | classical control |
| client | boringssl | secp256r1 | normal | handshake complete (x2) | — | classical control |
| client | boringssl | secp256r1 | ecdhe_off_curve | alert internal_error (level 2) (x2) | 02 50 (internal_error) | classical control |
| client | boringssl | secp256r1 | ecdhe_short | alert internal_error (level 2) (x2) | 02 50 (internal_error) | classical control |
| client | boringssl | secp256r1 | ecdhe_long | alert internal_error (level 2) (x2) | 02 50 (internal_error) | classical control |
| client | botan | MLKEM512 | normal | handshake complete (x2) | — | control: ok |
| client | botan | MLKEM512 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | botan | MLKEM512 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | botan | MLKEM512 | extra_end_random16 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | botan | MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | botan | MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | botan | MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | botan | MLKEM768 | extra_end_random16 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | botan | MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| client | botan | MLKEM1024 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | botan | MLKEM1024 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | botan | MLKEM1024 | extra_end_random16 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | botan | x25519 | normal | handshake complete (x2) | — | classical control |
| client | botan | x25519 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | botan | x25519 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | botan | secp256r1 | normal | handshake complete (x2) | — | classical control |
| client | botan | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | botan | secp256r1 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | botan | secp256r1 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | go | MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| client | go | MLKEM1024 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | go | MLKEM1024 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | go | MLKEM1024 | extra_end_random16 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | go | x25519 | normal | handshake complete (x2) | — | classical control |
| client | go | x25519 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | go | x25519 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | go | secp256r1 | normal | handshake complete (x2) | — | classical control |
| client | go | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | go | secp256r1 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | go | secp256r1 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | nss | MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| client | nss | MLKEM1024 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | nss | MLKEM1024 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | nss | MLKEM1024 | extra_end_random16 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | nss | x25519 | normal | handshake complete (x2) | — | classical control |
| client | nss | x25519 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | nss | x25519 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | nss | secp256r1 | normal | handshake complete (x2) | — | classical control |
| client | nss | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | nss | secp256r1 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | nss | secp256r1 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | rustls | MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | rustls | MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | rustls | MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | rustls | MLKEM768 | extra_end_random16 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | rustls | MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| client | rustls | MLKEM1024 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | rustls | MLKEM1024 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | rustls | MLKEM1024 | extra_end_random16 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | rustls | x25519 | normal | handshake complete (x2) | — | classical control |
| client | rustls | x25519 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | rustls | x25519 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | rustls | secp256r1 | normal | handshake complete (x2) | — | classical control |
| client | rustls | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | rustls | secp256r1 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | rustls | secp256r1 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | wolfssl | MLKEM512 | normal | handshake complete (x2) | — | control: ok |
| client | wolfssl | MLKEM512 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl | MLKEM512 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl | MLKEM512 | extra_end_random16 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl | MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| client | wolfssl | MLKEM768 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl | MLKEM768 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl | MLKEM768 | extra_end_random16 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl | MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| client | wolfssl | MLKEM1024 | ct_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl | MLKEM1024 | ct_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl | MLKEM1024 | extra_end_random16 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| client | wolfssl | x25519 | normal | handshake complete (x2) | — | classical control |
| client | wolfssl | x25519 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | wolfssl | x25519 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | wolfssl | secp256r1 | normal | handshake complete (x2) | — | classical control |
| client | wolfssl | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | wolfssl | secp256r1 | ecdhe_short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| client | wolfssl | secp256r1 | ecdhe_long | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | boringssl | MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| server | boringssl | MLKEM1024 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | boringssl | MLKEM1024 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | boringssl | MLKEM1024 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | boringssl | MLKEM1024 | coef4095 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | boringssl | MLKEM1024 | coef_last | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | boringssl | x25519 | normal | handshake complete (x2) | — | classical control |
| server | boringssl | x25519 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | boringssl | x25519 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | boringssl | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | boringssl | secp256r1 | normal | handshake complete (x2) | — | classical control |
| server | boringssl | secp256r1 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | boringssl | secp256r1 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | boringssl | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | botan | MLKEM512 | normal | handshake complete (x2) | — | control: ok |
| server | botan | MLKEM512 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | botan | MLKEM512 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | botan | MLKEM512 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | botan | MLKEM512 | coef4095 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | botan | MLKEM512 | coef_last | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | botan | MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | botan | MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | botan | MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | botan | MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | botan | MLKEM768 | coef4095 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | botan | MLKEM768 | coef_last | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | botan | MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| server | botan | MLKEM1024 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | botan | MLKEM1024 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | botan | MLKEM1024 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | botan | MLKEM1024 | coef4095 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | botan | MLKEM1024 | coef_last | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | botan | x25519 | normal | handshake complete (x2) | — | classical control |
| server | botan | x25519 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | botan | x25519 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | botan | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | botan | secp256r1 | normal | handshake complete (x2) | — | classical control |
| server | botan | secp256r1 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | botan | secp256r1 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | botan | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | go | MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| server | go | MLKEM1024 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | go | MLKEM1024 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | go | MLKEM1024 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | go | MLKEM1024 | coef4095 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | go | MLKEM1024 | coef_last | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | go | x25519 | normal | handshake complete (x2) | — | classical control |
| server | go | x25519 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | go | x25519 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | go | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | go | secp256r1 | normal | handshake complete (x2) | — | classical control |
| server | go | secp256r1 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | go | secp256r1 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | go | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | nss | MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| server | nss | MLKEM1024 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | nss | MLKEM1024 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | nss | MLKEM1024 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | nss | MLKEM1024 | coef4095 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | nss | MLKEM1024 | coef_last | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | nss | x25519 | normal | handshake complete (x2) | — | classical control |
| server | nss | x25519 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | nss | x25519 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | nss | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | nss | secp256r1 | normal | handshake complete (x2) | — | classical control |
| server | nss | secp256r1 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | nss | secp256r1 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | nss | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | openssl-3.5 | MLKEM512 | normal | handshake complete (x2) | — | control: ok |
| server | openssl-3.5 | MLKEM512 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5 | MLKEM512 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5 | MLKEM512 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5 | MLKEM512 | coef4095 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5 | MLKEM512 | coef_last | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5 | MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | openssl-3.5 | MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5 | MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5 | MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5 | MLKEM768 | coef4095 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5 | MLKEM768 | coef_last | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5 | MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| server | openssl-3.5 | MLKEM1024 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5 | MLKEM1024 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5 | MLKEM1024 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5 | MLKEM1024 | coef4095 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5 | MLKEM1024 | coef_last | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.5 | x25519 | normal | handshake complete (x2) | — | classical control |
| server | openssl-3.5 | x25519 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | openssl-3.5 | x25519 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | openssl-3.5 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | openssl-3.5 | secp256r1 | normal | handshake complete (x2) | — | classical control |
| server | openssl-3.5 | secp256r1 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | openssl-3.5 | secp256r1 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | openssl-3.5 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | openssl-3.6 | MLKEM512 | normal | handshake complete (x2) | — | control: ok |
| server | openssl-3.6 | MLKEM512 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.6 | MLKEM512 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.6 | MLKEM512 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.6 | MLKEM512 | coef4095 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.6 | MLKEM512 | coef_last | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.6 | MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | openssl-3.6 | MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.6 | MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.6 | MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.6 | MLKEM768 | coef4095 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.6 | MLKEM768 | coef_last | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.6 | MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| server | openssl-3.6 | MLKEM1024 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.6 | MLKEM1024 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.6 | MLKEM1024 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.6 | MLKEM1024 | coef4095 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.6 | MLKEM1024 | coef_last | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-3.6 | x25519 | normal | handshake complete (x2) | — | classical control |
| server | openssl-3.6 | x25519 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | openssl-3.6 | x25519 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | openssl-3.6 | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | openssl-3.6 | secp256r1 | normal | handshake complete (x2) | — | classical control |
| server | openssl-3.6 | secp256r1 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | openssl-3.6 | secp256r1 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | openssl-3.6 | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | openssl-master | MLKEM512 | normal | handshake complete (x2) | — | control: ok |
| server | openssl-master | MLKEM512 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-master | MLKEM512 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-master | MLKEM512 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-master | MLKEM512 | coef4095 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-master | MLKEM512 | coef_last | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-master | MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | openssl-master | MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-master | MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-master | MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-master | MLKEM768 | coef4095 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-master | MLKEM768 | coef_last | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-master | MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| server | openssl-master | MLKEM1024 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-master | MLKEM1024 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-master | MLKEM1024 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-master | MLKEM1024 | coef4095 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-master | MLKEM1024 | coef_last | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | openssl-master | x25519 | normal | handshake complete (x2) | — | classical control |
| server | openssl-master | x25519 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | openssl-master | x25519 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | openssl-master | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | openssl-master | secp256r1 | normal | handshake complete (x2) | — | classical control |
| server | openssl-master | secp256r1 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | openssl-master | secp256r1 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | openssl-master | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | rustls | MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | rustls | MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | rustls | MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | rustls | MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | rustls | MLKEM768 | coef4095 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | rustls | MLKEM768 | coef_last | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | rustls | MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| server | rustls | MLKEM1024 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | rustls | MLKEM1024 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | rustls | MLKEM1024 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | rustls | MLKEM1024 | coef4095 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | rustls | MLKEM1024 | coef_last | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | rustls | x25519 | normal | handshake complete (x2) | — | classical control |
| server | rustls | x25519 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | rustls | x25519 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | rustls | x25519 | ecdhe_zero | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | rustls | secp256r1 | normal | handshake complete (x2) | — | classical control |
| server | rustls | secp256r1 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | rustls | secp256r1 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | rustls | secp256r1 | ecdhe_off_curve | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | classical control |
| server | wolfssl | MLKEM512 | normal | handshake complete (x2) | — | control: ok |
| server | wolfssl | MLKEM512 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | wolfssl | MLKEM512 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | wolfssl | MLKEM512 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | wolfssl | MLKEM512 | coef4095 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | wolfssl | MLKEM512 | coef_last | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | wolfssl | MLKEM768 | normal | handshake complete (x2) | — | control: ok |
| server | wolfssl | MLKEM768 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | wolfssl | MLKEM768 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | wolfssl | MLKEM768 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | wolfssl | MLKEM768 | coef4095 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | wolfssl | MLKEM768 | coef_last | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | wolfssl | MLKEM1024 | normal | handshake complete (x2) | — | control: ok |
| server | wolfssl | MLKEM1024 | short | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | wolfssl | MLKEM1024 | extra_end | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | wolfssl | MLKEM1024 | coef | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | wolfssl | MLKEM1024 | coef4095 | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | wolfssl | MLKEM1024 | coef_last | alert illegal_parameter (level 2) (x2) | 02 2f (illegal_parameter) | conforms |
| server | wolfssl | x25519 | normal | handshake complete (x2) | — | classical control |
| server | wolfssl | x25519 | short | ServerHello instead of aborting (x2) | — | classical control |
| server | wolfssl | x25519 | extra_end | ServerHello instead of aborting (x2) | — | classical control |
| server | wolfssl | x25519 | ecdhe_zero | ServerHello instead of aborting (x2) | — | classical control |
| server | wolfssl | secp256r1 | normal | handshake complete (x2) | — | classical control |
| server | wolfssl | secp256r1 | short | ServerHello instead of aborting (x2) | — | classical control |
| server | wolfssl | secp256r1 | extra_end | ServerHello instead of aborting (x2) | — | classical control |
| server | wolfssl | secp256r1 | ecdhe_off_curve | ServerHello instead of aborting (x2) | — | classical control |
