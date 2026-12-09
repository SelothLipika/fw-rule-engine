/*
 * rule.c - parsing and validation of rule text.
 *
 * parse_rule() turns text such as "deny tcp any any 502" into a
 * struct rule. It returns 0 on success; on failure it returns -1 and
 * writes a short human-readable reason into err.
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>
#include <arpa/inet.h>
#include "rule.h"

#define RULE_COPY_MAX 256

/* Parsing one address field: "any", a single IPv4 address, or an
 * address with a prefix length such as 10.0.0.0/24. The address is
 * stored in host byte order with the bits beyond the prefix cleared,
 * so 10.0.0.77/24 is stored as 10.0.0.0/24. inet_pton() is strict, so
 * values like 10.0.0.256 are rejected. Returns 0 on success, -1 if
 * the text is not valid. */
static int parse_ip_match(const char *text, struct ip_match *m)
{
    if (strcmp(text, "any") == 0) {
        m->any = 1;
        return 0;
    }

    char buf[64];
    if (strlen(text) >= sizeof(buf))
        return -1;
    strcpy(buf, text);

    int prefix = 32;
    char *slash = strchr(buf, '/');
    if (slash != NULL) {
        *slash = '\0';
        char *end;
        long p = strtol(slash + 1, &end, 10);
        if (!isdigit((unsigned char)slash[1]) || *end != '\0' || p > 32)
            return -1;
        prefix = (int)p;
    }

    struct in_addr a;
    if (inet_pton(AF_INET, buf, &a) != 1)
        return -1;

    uint32_t addr = ntohl(a.s_addr);
    if (prefix == 0)
        addr = 0;
    else
        addr &= 0xFFFFFFFFu << (32 - prefix);

    m->any = 0;
    m->addr = addr;
    m->prefix = prefix;
    return 0;
}

int parse_rule(const char *text, struct rule *out, char *err, size_t err_size)
{
    /* Working on a copy, because strtok_r() writes '\0' into the string
     * it splits and the caller's text must stay intact. */
    char copy[RULE_COPY_MAX];
    if (strlen(text) >= sizeof(copy)) {
        snprintf(err, err_size, "rule too long");
        return -1;
    }
    strcpy(copy, text);
    memset(out, 0, sizeof(*out));

    /* Splitting the first two words. strtok_r() returns NULL when the
     * words run out, which is how a missing field is detected. */
    char *save = NULL;
    const char *action = strtok_r(copy, " ", &save);
    const char *proto = strtok_r(NULL, " ", &save);
    const char *src = strtok_r(NULL, " ", &save);
    const char *dst = strtok_r(NULL, " ", &save);

    if (action == NULL) {
        snprintf(err, err_size, "empty rule");
        return -1;
    }
    if (strcmp(action, "allow") == 0) {
        out->action = ACTION_ALLOW;
    } else if (strcmp(action, "deny") == 0) {
        out->action = ACTION_DENY;
    } else {
        snprintf(err, err_size, "invalid action '%s'", action);
        return -1;
    }

    if (proto == NULL) {
        snprintf(err, err_size, "missing protocol");
        return -1;
    }
    if (strcmp(proto, "tcp") != 0) {
        snprintf(err, err_size, "invalid protocol '%s' (only tcp)", proto);
        return -1;
    }

    /* Parsing the source and destination addresses. */
    if (src == NULL) {
        snprintf(err, err_size, "missing source address");
        return -1;
    }
    if (parse_ip_match(src, &out->src) != 0) {
        snprintf(err, err_size, "invalid source '%s'", src);
        return -1;
    }
    if (dst == NULL) {
        snprintf(err, err_size, "missing destination address");
        return -1;
    }
    if (parse_ip_match(dst, &out->dst) != 0) {
        snprintf(err, err_size, "invalid destination '%s'", dst);
        return -1;
    }

    /* Parsing the destination port, 1 to 65535. */
    const char *port = strtok_r(NULL, " ", &save);
    if (port == NULL) {
        snprintf(err, err_size, "missing destination port");
        return -1;
    }
    char *end;
    long p = strtol(port, &end, 10);
    if (!isdigit((unsigned char)port[0]) || *end != '\0' || p < 1 || p > 65535) {
        snprintf(err, err_size, "invalid port '%s'", port);
        return -1;
    }
    out->dport = (uint16_t)p;

    /* Parsing the optional part: "modbus func=read|write|1-127". */
    const char *word = strtok_r(NULL, " ", &save);
    if (word != NULL) {
        if (strcmp(word, "modbus") != 0) {
            snprintf(err, err_size, "unexpected text '%s'", word);
            return -1;
        }
        char *fn = strtok_r(NULL, " ", &save);
        if (fn == NULL || strncmp(fn, "func=", 5) != 0) {
            snprintf(err, err_size, "modbus needs func=<read|write|1-127>");
            return -1;
        }
        const char *val = fn + 5;
        if (strcmp(val, "read") == 0) {
            out->modbus_func = MODBUS_READ;
        } else if (strcmp(val, "write") == 0) {
            out->modbus_func = MODBUS_WRITE;
        } else {
            long f = strtol(val, &end, 10);
            if (!isdigit((unsigned char)val[0]) || *end != '\0' || f < 1 || f > 127) {
                snprintf(err, err_size, "invalid function '%s'", val);
                return -1;
            }
            out->modbus_func = (int)f;
        }
        out->has_modbus = 1;

        word = strtok_r(NULL, " ", &save);
        if (word != NULL) {
            snprintf(err, err_size, "unexpected text '%s'", word);
            return -1;
        }
    }

    return 0;
}

/* Does an address fit an ip_match? The mask keeps the top "prefix"
 * bits. A prefix of 0 is handled separately, because shifting a
 * 32-bit value by 32 is undefined in C. */
static int ip_matches(const struct ip_match *m, uint32_t ip)
{
    if (m->any || m->prefix == 0)
        return 1;
    uint32_t mask = 0xFFFFFFFFu << (32 - m->prefix);
    return (ip & mask) == m->addr;
}

/* Does a Modbus function code fit what the rule asks for? "read" means
 * codes 1 to 4, "write" means 5, 6, 15 and 16, and a number matches
 * only itself. */
static int func_matches(int want, uint8_t func)
{
    if (want == MODBUS_READ)
        return func >= 1 && func <= 4;
    if (want == MODBUS_WRITE)
        return func == 5 || func == 6 || func == 15 || func == 16;
    return func == want;
}

int rule_matches(const struct rule *r, const struct pkt_info *ip,
                 const struct tcp_info *tcp, const struct modbus_info *mb)
{
    if (!ip_matches(&r->src, ip->src_ip) ||
        !ip_matches(&r->dst, ip->dst_ip) ||
        tcp->dport != r->dport)
        return 0;
    if (!r->has_modbus)
        return 1;
    return mb != NULL && func_matches(r->modbus_func, mb->func);
}

