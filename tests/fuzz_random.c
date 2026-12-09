/*
 * fuzz_random.c - random-input stress test for the parsers.
 *
 * Builds random rule text and random packets and feeds them to the
 * parsers. It checks nothing about the results: its job is to make
 * the sanitizers report any out-of-bounds read, overflow or other
 * undefined behaviour. Packets are allocated at exactly their length,
 * so AddressSanitizer catches a read even one byte past the end.
 *
 * Usage: fuzz_random [iterations] [seed]
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "../src/rule.h"
#include "../src/pkt.h"

static const char *tokens[] = {
    "allow", "deny", "tcp", "udp", "any", "10.0.0.0/24", "10.0.0.256",
    "1.2.3", "/", "0", "33", "502", "65535", "70000", "modbus",
    "func=write", "func=read", "func=3", "func=", "-1",
    "99999999999999999999", "\t", "  "
};
#define NTOKENS (sizeof(tokens) / sizeof(tokens[0]))

/* One random rule text: mostly random tokens joined by spaces, and
 * now and then pure random bytes. */
static void fuzz_rule(void)
{
    char text[600];
    size_t len = 0;
    text[0] = '\0';

    if (rand() % 10 == 0) {
        size_t n = (size_t)(rand() % 400);
        for (size_t i = 0; i < n; i++)
            text[i] = (char)(1 + rand() % 255);
        text[n] = '\0';
    } else {
        int words = rand() % 12;
        for (int i = 0; i < words && len < 500; i++) {
            int w = snprintf(text + len, sizeof(text) - len, "%s%s",
                             i ? " " : "", tokens[(size_t)rand() % NTOKENS]);
            if (w > 0)
                len += (size_t)w;
        }
    }

    struct rule r;
    char err[96];
    parse_rule(text, &r, err, sizeof(err));
}

/* One random packet. Half the time the fixed fields are set so the
 * parsers get past the first checks and the deeper code runs too. */
static void fuzz_packet(void)
{
    size_t len = (size_t)(rand() % 120);
    uint8_t *buf = malloc(len ? len : 1);
    if (buf == NULL)
        return;
    for (size_t i = 0; i < len; i++)
        buf[i] = (uint8_t)rand();

    if (len >= 20 && rand() % 2) {
        buf[12] = 0x08; buf[13] = 0x00;
        if (len > 14) buf[14] = (uint8_t)(0x40 | (rand() % 16));
        if (len > 17) { buf[16] = 0; buf[17] = (uint8_t)(len - 14); }
        if (len > 23) buf[23] = 6;
    }

    struct pkt_info ip;
    if (parse_ip_packet(buf, len, &ip) == PKT_OK) {
        struct tcp_info tcp;
        if (parse_tcp(ip.l4, ip.l4_len, &tcp) == PKT_OK) {
            struct modbus_info mb;
            parse_modbus(tcp.payload, tcp.payload_len, &mb);
        }
    }
    free(buf);
}

int main(int argc, char *argv[])
{
    long iterations = argc > 1 ? atol(argv[1]) : 200000;
    unsigned seed = argc > 2 ? (unsigned)atol(argv[2]) : 12345u;

    printf("fuzz_random: %ld iterations, seed %u\n", iterations, seed);
    srand(seed);
    for (long i = 0; i < iterations; i++) {
        fuzz_rule();
        fuzz_packet();
    }
    printf("done, no crashes\n");
    return 0;
}
