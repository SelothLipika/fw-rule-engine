#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/un.h>

#define SOCK_PATH "/tmp/dpid.sock"

int main(void)
{
    signal(SIGPIPE, SIG_IGN);

     /* Creating a listening socket. AF_UNIX = local communication on
     * this machine, SOCK_STREAM = ordered byte stream. The returned
     * file descriptor is our handle; -1 means the OS refused. */
    
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd == -1) { perror("socket"); return 1; }

    /* Building a socket address. Zeroing the struct first guarantees
     * the path ends with '\0'; copying at most sizeof - 1 bytes keeps
     * a too-long path from overflowing sun_path. */       

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, SOCK_PATH, sizeof(addr.sun_path) - 1);
    
    /* Removing  stale socket file left by a previous run, otherwise
     * bind() fails with "Address already in use". The return value is
     * ignored on purpose: -1 just means the file did not exist. */

    unlink(SOCK_PATH);

    /* Attaching the socket to the path so clients can find it by name.
     * bind() takes the generic struct sockaddr, hence the cast. */

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == -1) {
        perror("bind"); close(fd); return 1;
    }
 
    /* Switching to listening mode. 5 is the backlog: how many pending
     * connections the OS queues while we are busy with another one. */
    if (listen(fd,5) == -1) {perror("listen"); close(fd); return 1;}

    printf("dpid: listening on %s\n", SOCK_PATH);

    for (;;) {
    /* Phase 1 in progress: accept/read/reply is added next. Until
     * then, sleep so this empty loop does not burn CPU. */
     sleep(1);
    }
}
