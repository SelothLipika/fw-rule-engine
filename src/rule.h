/*
 * rule.h - the parsed form of one firewall rule.
 *
 * A rule text such as "deny tcp 10.0.0.0/24 any 502 modbus func=write"
 * is turned into this struct by the parser (rule.c). The engine then
 * matches packets against the struct, never against the text.
 */

#include <stddef.h>
#include "pkt.h"

#ifndef RULE_H
#define RULE_H

#include <stdint.h>

enum rule_action { ACTION_ALLOW, ACTION_DENY };

/* One address match: either "any", or a network address plus the
 * number of leading bits that must match (the CIDR prefix, 0 to 32).
 * A single host such as 10.0.0.5 is stored with prefix 32.
 * The address is kept in host byte order, so masking is simple. */
struct ip_match {
    int any;
    uint32_t addr;
    int prefix;
};

/* Pseudo function codes for the rule words "read" and "write". The
 * engine treats MODBUS_READ as codes 1-4 and MODBUS_WRITE as codes
 * 5, 6, 15 and 16. Real function codes are 1 to 127. */
#define MODBUS_READ  1000
#define MODBUS_WRITE 1001

/* The protocol is not stored because only tcp is supported. */
struct rule {
    enum rule_action action;
    struct ip_match src;
    struct ip_match dst;
    uint16_t dport;
    int has_modbus;      /* 1 if the rule has a modbus part */
    int modbus_func;     /* function code 1 to 127, valid if has_modbus */
};

int parse_rule(const char *text, struct rule *out, char *err, size_t err_size);

/* Does this packet fit this rule? Returns 1 for yes, 0 for no. mb is
 * the parsed Modbus message, or NULL if the packet has none; a rule
 * with a modbus part never matches when mb is NULL. */
int rule_matches(const struct rule *r, const struct pkt_info *ip,
                 const struct tcp_info *tcp, const struct modbus_info *mb);
                 
/* The engine's decision for one packet. */
enum verdict { VERDICT_ALLOW, VERDICT_DROP };
#endif
