/* Minimal program on the libssh 0.12.2 API to act as the client or server under test.
 *   libssh_driver client <port> <method>
 *   libssh_driver server <port> <method> <host key> [<connections>]
 * 127.0.0.1 only. Normal use of the API: if something fails, ssh_disconnect() and ssh_free(), as in the libssh examples.
 * Prints "RESULT_LIBSSH ..." per connection. Library log at level SSH_LOG_PACKET.
 * With NO_DISCONNECT set in the environment, ssh_disconnect() is not called.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <libssh/libssh.h>
#include <libssh/server.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv)
{
    if (argc < 4) {
        fprintf(stderr, "usage: %s client|server <port> <method> [<key> <connections>]\n", argv[0]);
        return 2;
    }
    const char *mode = argv[1], *kex = argv[3];
    int port = atoi(argv[2]), level = SSH_LOG_PACKET;
    bool no = false;
    long timeout = 15;
    setvbuf(stdout, NULL, _IONBF, 0);

    if (strcmp(mode, "client") == 0) {
        ssh_session s = ssh_new();
        ssh_options_set(s, SSH_OPTIONS_PROCESS_CONFIG, &no);
        ssh_options_set(s, SSH_OPTIONS_HOST, "127.0.0.1");
        ssh_options_set(s, SSH_OPTIONS_PORT, &port);
        ssh_options_set(s, SSH_OPTIONS_USER, "nobody");
        ssh_options_set(s, SSH_OPTIONS_KEY_EXCHANGE, kex);
        ssh_options_set(s, SSH_OPTIONS_HOSTKEYS, "ssh-ed25519,ecdsa-sha2-nistp256");
        ssh_options_set(s, SSH_OPTIONS_KNOWNHOSTS, "/dev/null");
        ssh_options_set(s, SSH_OPTIONS_TIMEOUT, &timeout);
        ssh_options_set(s, SSH_OPTIONS_LOG_VERBOSITY, &level);
        int rc = ssh_connect(s);
        printf("RESULT_LIBSSH client: ssh_connect=%d error=«%s»\n", rc, ssh_get_error(s));
        if (getenv("NO_DISCONNECT") == NULL)
            ssh_disconnect(s);   /* normal use; with the variable, only ssh_free(): does the library send anything by itself? */
        ssh_free(s);
        return 0;
    }

    if (argc < 5) {
        fprintf(stderr, "the host key is missing\n");
        return 2;
    }
    int count = argc > 5 ? atoi(argv[5]) : 1;
    ssh_bind b = ssh_bind_new();
    ssh_bind_options_set(b, SSH_BIND_OPTIONS_PROCESS_CONFIG, &no);
    ssh_bind_options_set(b, SSH_BIND_OPTIONS_BINDADDR, "127.0.0.1");
    ssh_bind_options_set(b, SSH_BIND_OPTIONS_BINDPORT, &port);
    ssh_bind_options_set(b, SSH_BIND_OPTIONS_HOSTKEY, argv[4]);
    if (ssh_bind_options_set(b, SSH_BIND_OPTIONS_KEY_EXCHANGE, kex) != SSH_OK) {
        printf("RESULT_LIBSSH server: method not supported: %s (%s)\n", kex, ssh_get_error(b));
        return 1;
    }
    ssh_bind_options_set(b, SSH_BIND_OPTIONS_LOG_VERBOSITY, &level);
    if (ssh_bind_listen(b) < 0) {
        printf("ssh_bind_listen: %s\n", ssh_get_error(b));
        return 1;
    }
    printf("READY\n");
    for (int i = 1; i <= count; i++) {
        ssh_session s = ssh_new();
        if (ssh_bind_accept(b, s) != SSH_OK) {
            printf("ssh_bind_accept: %s\n", ssh_get_error(b));
            ssh_free(s);
            continue;
        }
        int rc = ssh_handle_key_exchange(s);
        printf("RESULT_LIBSSH server: connection %d: ssh_handle_key_exchange=%d error=«%s»\n", i, rc, ssh_get_error(s));
        if (getenv("NO_DISCONNECT") == NULL)
            ssh_disconnect(s);
        ssh_free(s);
    }
    ssh_bind_free(b);
    return 0;
}
