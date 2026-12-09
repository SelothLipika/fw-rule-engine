/*
 * dpictl.c - minidpi command-line client
 *
 * Usage: dpictl <command> [arguments...]
 *
 * Joins its arguments into one line, sends it to the daemon over the
 * Unix socket, prints the reply, and exits. Exit status is 0 if the
 * reply was received, non-zero if the daemon could not be reached.
 */

#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>

#define SOCK_PATH "/tmp/dpid.sock"
#define LINE_MAX_LEN 512

/* cppcheck-suppress constParameter */
int main(int argc, char *argv[])
{
    /* Checking the arguments. At least a command word is required;
     * otherwise print a usage line and exit with status 1. */
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <command> [arguments...]\n", argv[0]);
        return 1;
    }
    /* Building the command line. The arguments after the program name
     * are joined with single spaces and a newline is appended, because
     * the daemon expects one text line per command. snprintf() never
     * writes past the buffer, and a command that does not fit is
     * rejected. Limitation: joining with spaces loses quoting, so
     * "a b" and a b look the same. That is fine for a simple
     * line-based protocol. */
    char line[LINE_MAX_LEN];
    size_t len = 0;
    for (int i = 1; i < argc; i++) {
        int written = snprintf(line + len, sizeof(line) - len, "%s%s",
                           (i > 1) ? " " : "", argv[i]);
        if (written < 0 || (size_t)written >= sizeof(line) - len) {
            fprintf(stderr, "Command line too long\n");
            return 1;

        }
        len += (size_t)written;
    }
    if (len + 1 >= sizeof(line)) {
        fprintf(stderr, "Command line too long\n");
        return 1;
    }
    line[len++] = '\n';
    line[len] = '\0';

    /* Creating the client socket and filling in the daemon's address.
     * Same calls as in dpid.c; the difference comes next, where the
     * client connects instead of binding and listening. */
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd == -1) {perror("socket"); return 1; }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, SOCK_PATH, sizeof(addr.sun_path) - 1);
    /* Connecting to the daemon. A failure here means the daemon is not
     * running or the socket path is wrong, so print a clear message
     * and exit with a non-zero status. */
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == -1) {
        fprintf(stderr, "dpictl: cannot connect to dpid\n");
        close(fd);

        return 1;
    }

    /* Sending the command line to the daemon. */
    if (write(fd, line, len) == -1) {
        perror("write");
        close(fd);
        return 1;
    }

    /* Reading the reply until the daemon closes the connection. read()
     * returns 0 at end of stream, so a reply of any number of lines
     * is printed as it arrives. If nothing at all arrives, the daemon
     * closed without replying and we report it. */
    char reply[LINE_MAX_LEN];
    ssize_t n;
    int got_reply = 0;

    while ((n = read(fd, reply, sizeof(reply) - 1)) > 0) {
        reply[n] = '\0';
        printf("%s", reply);
        got_reply = 1;
    }
    if (!got_reply) {
        fprintf(stderr, "dpictl: no reply from dpid\n");
        close(fd);
        return 1;
    }

    close(fd);

    return 0;
}
