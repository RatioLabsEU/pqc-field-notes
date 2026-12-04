/* Minimal program on the libssh2 API (main branch) to act as the client under test.
 *   libssh2_driver <port> <method>
 * 127.0.0.1 only. Normal use of the API, as in the libssh2 examples: if the handshake fails,
 * libssh2_session_disconnect() and libssh2_session_free(). Prints "RESULT_LIBSSH2 ...".
 * With NO_DISCONNECT set in the environment, libssh2_session_disconnect() is not called.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <libssh2.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: %s <port> <method>\n", argv[0]);
        return 2;
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    if (libssh2_init(0) != 0)
        return 1;
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons((unsigned short)atoi(argv[1]));
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(s, (struct sockaddr *)&sin, sizeof(sin)) != 0) {
        perror("connect");
        return 1;
    }
    LIBSSH2_SESSION *ses = libssh2_session_init();
    libssh2_session_set_timeout(ses, 15000);
    int rp = libssh2_session_method_pref(ses, LIBSSH2_METHOD_KEX, argv[2]);
    if (rp != 0) {
        printf("RESULT_LIBSSH2 client: method not supported (%d)\n", rp);
        return 1;
    }
    libssh2_session_method_pref(ses, LIBSSH2_METHOD_HOSTKEY, "ssh-ed25519,ecdsa-sha2-nistp256");
    int rc = libssh2_session_handshake(ses, s);
    char *msg = NULL;
    libssh2_session_last_error(ses, &msg, NULL, 0);
    printf("RESULT_LIBSSH2 client: libssh2_session_handshake=%d error=«%s»\n", rc, msg ? msg : "");
    if (getenv("NO_DISCONNECT") == NULL)
        libssh2_session_disconnect(ses, "Normal Shutdown");
    libssh2_session_free(ses);
    close(s);
    libssh2_exit();
    return 0;
}
