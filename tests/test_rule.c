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

    printf("%d tests, %d failed\n", total, failures);
    return failures ? 1 : 0;
}
