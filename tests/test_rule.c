/*
 * test_rule.c - checks parse_rule() against valid and invalid rules.
 * Build and run with: make test
 */

#include <stdio.h>
#include <string.h>
#include "../src/rule.h"

static int total = 0;
static int failures = 0;

/* Running one case. If want_ok is 1 the rule must be accepted. If it
 * is 0 the rule must be refused and the error text must contain
 * want_msg. */
static void check(const char *text, int want_ok, const char *want_msg)
{
    struct rule r;
    char err[96] = "";
    int rc = parse_rule(text, &r, err, sizeof(err));
    int ok = want_ok ? (rc == 0) : (rc != 0 && strstr(err, want_msg) != NULL);

    total++;
    if (!ok) {
        failures++;
        printf("FAIL: \"%s\" -> rc=%d err=\"%s\"\n", text, rc, err);
    }
}

/* Checking one match: build a rule from text, a fake packet from the
 * addresses and port, and compare the answer. The packet carries no
 * Modbus message. */
static void check_match(const char *text, uint32_t src, uint32_t dst,
                        uint16_t dport, int want)
{
    struct rule r;
    char err[96];
    parse_rule(text, &r, err, sizeof(err));
    struct pkt_info ip = { .src_ip = src, .dst_ip = dst, .proto = 6 };
    struct tcp_info tcp = { .dport = dport };

    total++;
    if (rule_matches(&r, &ip, &tcp, NULL) != want) {
        failures++;
        printf("FAIL match: \"%s\" want %d\n", text, want);
    }
}

/* Like check_match, but the packet carries a Modbus message with the
 * given function code (func < 0 means no Modbus message). */
static void check_match_mb(const char *text, uint32_t src, uint32_t dst,
                           uint16_t dport, int func, int want)
{
    struct rule r;
    char err[96];
    parse_rule(text, &r, err, sizeof(err));
    struct pkt_info ip = { .src_ip = src, .dst_ip = dst, .proto = 6 };
    struct tcp_info tcp = { .dport = dport };
    struct modbus_info mb = { .func = (uint8_t)func };

    total++;
    if (rule_matches(&r, &ip, &tcp, func < 0 ? NULL : &mb) != want) {
        failures++;
        printf("FAIL modbus match: \"%s\" func %d want %d\n", text, func, want);
    }
}

int main(void)
{
    /* Valid rules */
    check("deny tcp 10.0.0.0/24 any 502 modbus func=write", 1, NULL);
    check("allow tcp any any 502", 1, NULL);
    check("allow tcp 10.0.0.5 192.168.1.0/16 80", 1, NULL);
    check("allow tcp 0.0.0.0/0 any 80", 1, NULL);
    check("deny tcp any any 502 modbus func=read", 1, NULL);
    check("deny tcp any any 502 modbus func=3", 1, NULL);

    /* Action and protocol */
    check("", 0, "empty rule");
    check("banana tcp any any 80", 0, "invalid action");
    check("allow", 0, "missing protocol");
    check("allow udp any any 80", 0, "invalid protocol");

    /* Addresses */
    check("allow tcp 10.0.0.256 any 80", 0, "invalid source");
    check("allow tcp 10.0.0.0/33 any 80", 0, "invalid source");
    check("allow tcp 10.0.0.0/ any 80", 0, "invalid source");
    check("allow tcp any 1.2.3 80", 0, "invalid destination");
    check("allow tcp any", 0, "missing destination address");
    check("allow tcp", 0, "missing source address");

    /* Port */
    check("allow tcp any any", 0, "missing destination port");
    check("allow tcp any any 0", 0, "invalid port");
    check("allow tcp any any 70000", 0, "invalid port");
    check("allow tcp any any 80x", 0, "invalid port");
    check("allow tcp any any +80", 0, "invalid port");

    /* Modbus part and extra words */
    check("allow tcp any any 502 modbus", 0, "modbus needs");
    check("allow tcp any any 502 modbus func=200", 0, "invalid function");
    check("allow tcp any any 502 modbus func=0", 0, "invalid function");
    check("allow tcp any any 502 banana", 0, "unexpected text");
    check("allow tcp any any 502 modbus func=read extra", 0, "unexpected text");

    /* Too long */
    char longrule[300];
    memset(longrule, 'a', sizeof(longrule) - 1);
    longrule[sizeof(longrule) - 1] = '\0';
    check(longrule, 0, "rule too long");

    /* Matching: 10.0.0.5 = 0x0a000005, 10.0.0.9 = 0x0a000009 */
    check_match("allow tcp any any 502", 0x0a000005, 0x0a000009, 502, 1);
    check_match("allow tcp any any 502", 0x0a000005, 0x0a000009, 80, 0);
    check_match("deny tcp 10.0.0.0/24 any 502", 0x0a000005, 0x0a000009, 502, 1);
    check_match("deny tcp 10.0.0.0/24 any 502", 0x0b000005, 0x0a000009, 502, 0);
    check_match("deny tcp 10.0.0.5 any 502", 0x0a000005, 0x0a000009, 502, 1);
    check_match("deny tcp 10.0.0.5 any 502", 0x0a000006, 0x0a000009, 502, 0);
    check_match("allow tcp 0.0.0.0/0 any 80", 0x01020304, 0x0a000009, 80, 1);
    check_match("allow tcp any 192.168.1.0/24 80", 0x0a000005, 0xC0A80105, 80, 1);
    check_match("allow tcp any 192.168.1.0/24 80", 0x0a000005, 0x0a000009, 80, 0);
    check_match("deny tcp any any 502 modbus func=write", 0x0a000005, 0x0a000009, 502, 0);

    /* Modbus function matching: 0x0a000005 = 10.0.0.5, 0x0a000009 = 10.0.0.9 */
    check_match_mb("deny tcp any any 502 modbus func=write", 0x0a000005, 0x0a000009, 502, 6, 1);
    check_match_mb("deny tcp any any 502 modbus func=write", 0x0a000005, 0x0a000009, 502, 3, 0);
    check_match_mb("deny tcp any any 502 modbus func=read", 0x0a000005, 0x0a000009, 502, 3, 1);
    check_match_mb("deny tcp any any 502 modbus func=read", 0x0a000005, 0x0a000009, 502, 16, 0);
    check_match_mb("deny tcp any any 502 modbus func=3", 0x0a000005, 0x0a000009, 502, 3, 1);
    check_match_mb("deny tcp any any 502 modbus func=3", 0x0a000005, 0x0a000009, 502, 4, 0);
    check_match_mb("deny tcp any any 502", 0x0a000005, 0x0a000009, 502, 6, 1);
    check_match_mb("deny tcp any any 502 modbus func=write", 0x0a000005, 0x0a000009, 502, -1, 0);

    printf("%d tests, %d failed\n", total, failures);
    return failures ? 1 : 0;
}
