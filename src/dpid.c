#include <stdio.h>
#include <stdlib.h>
#include <limits.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <pthread.h>
#include "rule.h"
#include "engine.h"

#define SOCK_PATH "/tmp/dpid.sock"
#define CMD_MAX 512
#define MAX_RULES 64
#define RULE_TEXT_MAX 256
#define PCAP_PATH "tests/sample.pcap"

/* One stored rule: a number the user can refer to, and the rule text.
 * For now the text is stored exactly as typed; phase 3 will parse and
 * validate it first. */
struct stored_rule {
    int id;
    char text[RULE_TEXT_MAX];
    struct rule parsed;  /* parsed form, for the engine */
};

static struct stored_rule rules[MAX_RULES];
static int rule_count = 0;
static int next_id = 1;

/* Protects rules[] and rule_count. The engine reads them from its
 * own thread, so every access to them must hold this lock. */
static pthread_mutex_t rules_lock = PTHREAD_MUTEX_INITIALIZER;

/* Adding a rule to the store. Returns the new rule's id, or -1 if the
 * store is full or the text does not fit. ids are never reused, so a
 * deleted rule's number stays retired. */
static int store_add(const char *text, const struct rule *parsed)
{
    pthread_mutex_lock(&rules_lock);

    if (rule_count >= MAX_RULES || strlen(text) >= RULE_TEXT_MAX) {
        pthread_mutex_unlock(&rules_lock);
        return -1;
    }

    rules[rule_count].id = next_id;
    strcpy(rules[rule_count].text, text);
    rules[rule_count].parsed = *parsed;
    rule_count++;
    int id = next_id++;

    pthread_mutex_unlock(&rules_lock);
    return id;
}


/* Removing a rule by id. The rules after it are shifted down by one
 * so the list stays packed. Returns 0 on success, -1 if no rule has
 * that id. */
static int store_del(int id)
{
    pthread_mutex_lock(&rules_lock);

    for (int i = 0; i < rule_count; i++) {
        if (rules[i].id == id) {
            memmove(&rules[i], &rules[i + 1],
                    (size_t)(rule_count - i - 1) * sizeof(rules[0]));
            rule_count--;
            pthread_mutex_unlock(&rules_lock);
            return 0;
        }
    }

    pthread_mutex_unlock(&rules_lock);
    return -1;
}

/* Deciding what to do with one packet. The rules are checked from
 * the first to the last; the first rule that matches decides. If no
 * rule matches, the default policy applies: allow. The lock is held
 * while the list is read, because the main thread may add or delete
 * rules at the same time. */
static int rules_verdict(const struct pkt_info *ip, const struct tcp_info *tcp,
                         const struct modbus_info *mb)
{
    int verdict = VERDICT_ALLOW;

    pthread_mutex_lock(&rules_lock);
    for (int i = 0; i < rule_count; i++) {
        if (rule_matches(&rules[i].parsed, ip, tcp, mb)) {
            verdict = (rules[i].parsed.action == ACTION_DENY)
                          ? VERDICT_DROP : VERDICT_ALLOW;
            break;
        }
    }
    pthread_mutex_unlock(&rules_lock);
    return verdict;
}

/* Reading one line from a client. Bytes are read one at a time until
 * a newline arrives, so a line split across several packets is still
 * assembled correctly. The newline is not stored and '\r' is skipped.
 * Returns the line length, -1 on a read error or if the client closed
 * before sending anything, and -2 if the line does not fit. */
static ssize_t read_line(int fd, char *buf, size_t size)
{
    size_t len = 0;

    for (;;) {
        char c;
        ssize_t n = read(fd, &c, 1);
        if (n < 0)
            return -1;
        if (n == 0) {
            if (len == 0)
                return -1;
            break;
        }
        if (c == '\n')
            break;
        if (c == '\r')
            continue;
        if (len == size - 1)
            return -2;
        buf[len++] = c;
    }
    buf[len] = '\0';
    return (ssize_t)len;
}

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
        /* Accepting a connection. The returned file descriptor is our
         * handle for this client; -1 means the OS refused. */
        int client_fd = accept(fd, NULL, NULL);
        if (client_fd == -1) { perror("accept"); continue; }

        /* Reading the client's command with the line reader, which
         * waits for the full line. A line that does not fit gets an
         * error reply. */
        char buf[CMD_MAX];
        ssize_t n = read_line(client_fd, buf, sizeof(buf));
        if (n == -2) {
            const char *msg = "ERR line too long\n";
            write(client_fd, msg, strlen(msg));
            close(client_fd);
            continue;
        }
        if (n < 0) { close(client_fd); continue; }

        /* Splitting the line into the command word and its arguments.
         * strchr() finds the first space; if there is one, it is
         * replaced by '\0' so buf holds just the command, and args
         * points to the text after it (or to an empty string). */
        char*args = "";
        char*space = strchr(buf, ' ');
        if (space != NULL) {
            *space = '\0';
            args = space + 1;
        }      
        char reply_buf[128];
        const char *reply = NULL;
        if(strcmp(buf, "ping") == 0) {
            reply = "pong\n";
        } else if (strcmp(buf, "add-rule") == 0) {
            /* Validating the rule before storing it. A rule that does
             * not parse is refused with the reason. */
            struct rule r;
            char err[96];
            if (parse_rule(args, &r, err, sizeof(err)) != 0) {
                snprintf(reply_buf, sizeof(reply_buf), "ERR %s\n", err);
                reply = reply_buf;
            } else {
            int id = store_add(args, &r);
            if (id == -1) {
                reply = "ERR cannot store rule\n";
            } else if (engine_start(PCAP_PATH, rules_verdict) != 0) {
                reply = "ERR cannot start engine\n";
                /* The engine could not start, so the rule is not
                * kept: a stored rule always means a running engine. */
                store_del(id);
                reply = "ERR cannot start engine\n";
            } else {
                snprintf(reply_buf, sizeof(reply_buf), "OK rule %d\n", id);
                reply = reply_buf;
            }
        }
        } else if (strcmp(buf, "del-rule") == 0) {
            /* Parsing the id. strtol() reports where it stopped, so text
             * like "12abc" or an empty argument is rejected. */
            char *end;
            long id = strtol(args, &end, 10);
            if (args[0] == '\0' || *end != '\0' || id < 1 || id > INT_MAX) {
                reply = "ERR usage: del-rule <id>\n";
            } else if (store_del((int)id) == -1) {
                reply = "ERR no such rule\n";
            } else {
                /* Stopping the engine when the last rule is gone. */
                if (rule_count == 0)
                    engine_stop();
                reply = "OK rule deleted\n";
            }

        } else if (strcmp(buf, "show") == 0) {
            pthread_mutex_lock(&rules_lock);
            /* Listing the stored rules. This reply has several lines, so
             * it is written directly to the client and reply stays NULL. */
            dprintf(client_fd, "OK %d rules\n", rule_count);
            for (int i = 0; i < rule_count; i++)
                dprintf(client_fd, "%d %s\n", rules[i].id, rules[i].text);
            pthread_mutex_unlock(&rules_lock);
        } else if (strcmp(buf, "stats") == 0) {
            snprintf(reply_buf, sizeof(reply_buf),
            "OK engine=%s packets=%lu malformed=%lu allowed=%lu dropped=%lu\n",
            engine_is_running() ? "on" : "off", engine_packets(), engine_malformed(), engine_allowed(), engine_dropped());
            reply = reply_buf;
        } else {
            reply = "ERR unknown command\n";
        }

        /* Sending the reply. The return value is ignored on purpose:
         * -1 means the client went away before we could write(). */
        if(reply != NULL)
        write(client_fd, reply, strlen(reply));

        /* Closing the connection. This is important: if we don't close
         * the socket, the client will never see EOF and will hang. */
        close(client_fd);
    }
}
