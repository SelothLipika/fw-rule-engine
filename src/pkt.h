/*
 * pkt.h - safe parsing of the Ethernet and IPv4 headers of a packet.
 */

#ifndef PKT_H
#define PKT_H

#include <stddef.h>
#include <stdint.h>

enum pkt_result { PKT_OK = 0, PKT_NOT_IPV4 = 1, PKT_MALFORMED = -1 };

/* What the parser extracts. Addresses are in host byte order. l4 points
 * into the original packet at the first byte after the IP header. */
struct pkt_info {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint8_t proto;
    const uint8_t *l4;
    size_t l4_len;
};

int parse_ip_packet(const uint8_t *data, size_t len, struct pkt_info *out);

/* What the TCP parser extracts. The ports are in host byte order and
 * payload points into the original packet. */
struct tcp_info {
    uint16_t sport;
    uint16_t dport;
    const uint8_t *payload;
    size_t payload_len;
};

int parse_tcp(const uint8_t *l4, size_t len, struct tcp_info *out);

/* What the Modbus/TCP parser extracts. */
struct modbus_info {
    uint16_t tid;      /* transaction id */
    uint8_t unit;
    uint8_t func;      /* function code */
};

int parse_modbus(const uint8_t *payload, size_t len, struct modbus_info *out);

#endif
