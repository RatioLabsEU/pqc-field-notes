/* Minimal TLS 1.3 server on the BoringSSL API (compatible with OpenSSL's), to test client authentication with
 * ML-DSA. bssl server will not do: it does not let us set the signature schemes accepted from the client, and
 * BoringSSL does not carry ML-DSA in its default verification list (ssl/extensions.cc, kVerifySignatureAlgorithms).
 *
 * Usage: bssl_server <port> <cert.pem> <key.pem> <roots.pem> <sigalgs>
 *   <sigalgs>: list for SSL_CTX_set1_sigalgs_list (in BoringSSL it sets both the signing and the verification
 *   schemes), e.g. the SIGALGS_ALL list of run.sh.
 *   One connection; requires a client certificate (SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT) against <roots>.
 * 127.0.0.1 only. build.sh compiles it with g++.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

int main(int argc, char **argv)
{
    if (argc < 6) {
        fprintf(stderr, "usage: %s <port> <cert.pem> <key.pem> <roots.pem> <sigalgs>\n", argv[0]);
        return 2;
    }
    setvbuf(stdout, NULL, _IOLBF, 0);
    SSL_CTX *ctx = SSL_CTX_new(TLS_method());
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    if (!SSL_CTX_use_certificate_chain_file(ctx, argv[2]) || !SSL_CTX_use_PrivateKey_file(ctx, argv[3], SSL_FILETYPE_PEM)) {
        printf("could not load the certificate or the key\n");
        ERR_print_errors_fp(stdout);
        return 1;
    }
    if (!SSL_CTX_load_verify_locations(ctx, argv[4], NULL)) {
        printf("could not load the roots\n");
        ERR_print_errors_fp(stdout);
        return 1;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    if (!SSL_CTX_set1_sigalgs_list(ctx, argv[5])) {
        printf("invalid signature scheme list: %s\n", argv[5]);
        ERR_print_errors_fp(stdout);
        return 1;
    }
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(atoi(argv[1])) };
    inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
    if (bind(ls, (struct sockaddr *) &sa, sizeof(sa)) != 0 || listen(ls, 4) != 0) {
        perror("bind/listen");
        return 1;
    }
    printf("READY bssl_server 127.0.0.1:%s sigalgs %s\n", argv[1], argv[5]);
    int fd = accept(ls, NULL, NULL);
    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, fd);
    int r = SSL_accept(ssl);
    if (r != 1) {
        int e = SSL_get_error(ssl, r);
        printf("SSL_accept: error %d; client certificate verification: %ld (%s)\n", e,
                (long) SSL_get_verify_result(ssl), X509_verify_cert_error_string(SSL_get_verify_result(ssl)));
        ERR_print_errors_fp(stdout);
    } else {
        uint16_t sig = SSL_get_peer_signature_algorithm(ssl);
        printf("SSL_accept: handshake complete; client signature %s (0x%04x)\n", SSL_get_signature_algorithm_name(sig, 0), sig);
        char buf[512];
        int n = SSL_read(ssl, buf, sizeof(buf));
        (void) n;
        const char *resp = "HTTP/1.0 200 OK\r\n\r\nhello from bssl_server\r\n";
        SSL_write(ssl, resp, strlen(resp));
        SSL_shutdown(ssl);
    }
    SSL_free(ssl);
    close(fd);
    SSL_CTX_free(ctx);
    return 0;
}
