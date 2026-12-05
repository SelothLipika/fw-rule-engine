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

    printf("%d tests, %d failed\n", total, failures);
    return failures ? 1 : 0;
}
