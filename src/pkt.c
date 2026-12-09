/*
 * pkt.c - Ethernet and IPv4 header parsing.
 *
 * Every length is checked before the bytes it covers are read, so a
 * truncated or corrupt packet is reported as malformed and never read
 * past its end.
 */

#include "pkt.h"

#define ETH_HDR_LEN 14
#define ETHERTYPE_IPV4 0x0800
#define IPV4_MIN_HDR 20
#define TCP_MIN_HDR 20
#define MODBUS_MIN_LEN 8      /* 7-byte header + 1 function byte */
#define MODBUS_MAX_PDU 254

int parse_ip_packet(const uint8_t *data, size_t len, struct pkt_info *out)
{
    /* Ethernet: 14 bytes; the last two are the type of the next layer. */
    if (len < ETH_HDR_LEN)
        return PKT_MALFORMED;
    uint16_t ethertype = (uint16_t)((data[12] << 8) | data[13]);
    if (ethertype != ETHERTYPE_IPV4)
        return PKT_NOT_IPV4;

    /* IPv4: at least 20 bytes, version 4. The header length is stored
     * in the low 4 bits of the first byte, counted in 4-byte words. */
    const uint8_t *ip = data + ETH_HDR_LEN;
    size_t avail = len - ETH_HDR_LEN;
    if (avail < IPV4_MIN_HDR || (ip[0] >> 4) != 4)
        return PKT_MALFORMED;
    size_t ihl = (size_t)(ip[0] & 0x0F) * 4;
    if (ihl < IPV4_MIN_HDR || ihl > avail)
        return PKT_MALFORMED;

    /* The total length field says where the IP packet really ends;
     * bytes after it are Ethernet padding. A total larger than what
     * was captured means the packet is truncated. */
    size_t total = (size_t)((ip[2] << 8) | ip[3]);
    if (total < ihl || total > avail)
        return PKT_MALFORMED;

    out->proto = ip[9];
    out->src_ip = ((uint32_t)ip[12] << 24) | ((uint32_t)ip[13] << 16) |
                  ((uint32_t)ip[14] << 8) | (uint32_t)ip[15];
    out->dst_ip = ((uint32_t)ip[16] << 24) | ((uint32_t)ip[17] << 16) |
                  ((uint32_t)ip[18] << 8) | (uint32_t)ip[19];
    out->l4 = ip + ihl;
    out->l4_len = total - ihl;
    return PKT_OK;
}

/* Parsing a TCP header. The data offset (the high 4 bits of byte 12)
 * gives the header length in 4-byte words; it must be at least 20
 * bytes and must fit inside what we have. Returns PKT_OK or
 * PKT_MALFORMED. */
int parse_tcp(const uint8_t *l4, size_t len, struct tcp_info *out)
{
    if (len < TCP_MIN_HDR)
        return PKT_MALFORMED;

    size_t hdr = (size_t)(l4[12] >> 4) * 4;
    if (hdr < TCP_MIN_HDR || hdr > len)
        return PKT_MALFORMED;

    out->sport = (uint16_t)((l4[0] << 8) | l4[1]);
    out->dport = (uint16_t)((l4[2] << 8) | l4[3]);
    out->payload = l4 + hdr;
    out->payload_len = len - hdr;
    return PKT_OK;
}

/* Parsing a Modbus/TCP message. The header holds a transaction id (2
 * bytes), a protocol id that must be 0 (2 bytes), a length (2 bytes)
 * counting everything after it, and a unit id (1 byte). The function
 * code follows. The length field is checked against what was really
 * captured. Only the first message of a packet is looked at. */
int parse_modbus(const uint8_t *payload, size_t len, struct modbus_info *out)
{
    if (len < MODBUS_MIN_LEN)
        return PKT_MALFORMED;

    uint16_t proto = (uint16_t)((payload[2] << 8) | payload[3]);
    size_t length = (size_t)((payload[4] << 8) | payload[5]);
    if (proto != 0 || length < 2 || length > MODBUS_MAX_PDU)
        return PKT_MALFORMED;
    if (len < 6 + length)
        return PKT_MALFORMED;

    out->tid = (uint16_t)((payload[0] << 8) | payload[1]);
    out->unit = payload[6];
    out->func = payload[7];
    return PKT_OK;
}
