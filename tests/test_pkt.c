/*
 * test_pkt.c - checks parse_ip_packet() on good and damaged packets.
 */

#include <stdio.h>
#include <string.h>
#include "../src/pkt.h"

static int total = 0;
static int failures = 0;

static void check(const char *name, int got, int want)
{
    total++;
    if (got != want) {
        failures++;
        printf("FAIL: %s: got %d, want %d\n", name, got, want);
    }
}

/* A valid 54-byte packet: Ethernet, an IPv4 header (total length 40,
 * protocol 6, 10.0.0.5 to 10.0.0.9) and 20 bytes of TCP. */
static const uint8_t good[54] = {
    0, 0, 0, 0, 0, 2,  0, 0, 0, 0, 0, 1,  0x08, 0x00,
    0x45, 0, 0, 40,  0, 0, 0, 0,  64, 6, 0, 0,
    10, 0, 0, 5,  10, 0, 0, 9,
};

int main(void)
{
    struct pkt_info info;
    uint8_t buf[54];

    check("valid packet", parse_ip_packet(good, sizeof(good), &info), PKT_OK);
    check("src ip", (int)info.src_ip, 0x0a000005);
    check("dst ip", (int)info.dst_ip, 0x0a000009);
    check("protocol", info.proto, 6);
    check("l4 length", (int)info.l4_len, 20);

    check("too short for ethernet", parse_ip_packet(good, 10, &info), PKT_MALFORMED);
    check("truncated inside ip header", parse_ip_packet(good, 30, &info), PKT_MALFORMED);
    check("truncated payload", parse_ip_packet(good, 40, &info), PKT_MALFORMED);

    memcpy(buf, good, sizeof(buf));
    buf[13] = 0x06;                       /* ethertype 0x0806 = ARP */
    check("not ipv4", parse_ip_packet(buf, sizeof(buf), &info), PKT_NOT_IPV4);

    memcpy(buf, good, sizeof(buf));
    buf[14] = 0x42;                       /* header length 8 bytes: too small */
    check("bad header length", parse_ip_packet(buf, sizeof(buf), &info), PKT_MALFORMED);

    memcpy(buf, good, sizeof(buf));
    buf[14] = 0x65;                       /* version 6 */
    check("wrong ip version", parse_ip_packet(buf, sizeof(buf), &info), PKT_MALFORMED);

    /* TCP header: ports 40000 and 502, data offset 5 words (20 bytes),
     * followed by 12 bytes of payload. */
    uint8_t tcp[32] = { [0] = 0x9C, [1] = 0x40, [2] = 0x01, [3] = 0xF6, [12] = 0x50 };
    struct tcp_info t;

    check("tcp valid", parse_tcp(tcp, sizeof(tcp), &t), PKT_OK);
    check("tcp source port", t.sport, 40000);
    check("tcp destination port", t.dport, 502);
    check("tcp payload length", (int)t.payload_len, 12);

    check("tcp too short", parse_tcp(tcp, 19, &t), PKT_MALFORMED);

    tcp[12] = 0x40;                       /* header length 16: too small */
    check("tcp offset too small", parse_tcp(tcp, sizeof(tcp), &t), PKT_MALFORMED);

    tcp[12] = 0xF0;                       /* header length 60: beyond the packet */
    check("tcp offset beyond packet", parse_tcp(tcp, sizeof(tcp), &t), PKT_MALFORMED);

    /* Modbus: transaction 1, protocol 0, length 6, unit 1, function 3,
     * then 4 data bytes. */
    uint8_t mb[12] = { 0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x03,
                       0x00, 0x00, 0x00, 0x01 };
    struct modbus_info m;

    check("modbus valid", parse_modbus(mb, sizeof(mb), &m), PKT_OK);
    check("modbus function", m.func, 3);
    check("modbus transaction id", m.tid, 1);
    check("modbus too short", parse_modbus(mb, 7, &m), PKT_MALFORMED);

    mb[3] = 1;                            /* protocol id must be 0 */
    check("modbus bad protocol id", parse_modbus(mb, sizeof(mb), &m), PKT_MALFORMED);
    mb[3] = 0;

    mb[5] = 1;                            /* length too small */
    check("modbus length too small", parse_modbus(mb, sizeof(mb), &m), PKT_MALFORMED);

    mb[5] = 20;                           /* length larger than the data */
    check("modbus length beyond data", parse_modbus(mb, sizeof(mb), &m), PKT_MALFORMED);

    printf("%d tests, %d failed\n", total, failures);
    return failures ? 1 : 0;
}
