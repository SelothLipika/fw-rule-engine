/*
 * engine.c - the engine thread.
 *
 * For now the thread only counts ticks (every 100 ms) to show that it
 * is alive. Phase 5 replaces the tick with real packet processing.
 */

#include <stdio.h>
#include <string.h>
#include <pcap.h>
#include <pthread.h>
#include <stdatomic.h>
#include <time.h>
#include "engine.h"
#include "pkt.h"
#include "rule.h"

static pthread_t thread;
static atomic_int running = 0;
static atomic_ulong ticks = 0;
static atomic_ulong packets = 0;
static char pcap_path[256];
static atomic_ulong malformed = 0;
static verdict_fn verdict_cb;
static atomic_ulong allowed = 0;
static atomic_ulong dropped = 0;

/* Going through the capture file once. pcap_next_ex() returns 1 for
 * each packet and something else at the end of the file or on error.
 * The running flag is checked on every packet so a stop request is
 * honoured quickly. */
static void process_file(void)
{
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle = pcap_open_offline(pcap_path, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "engine: cannot open capture: %s\n", errbuf);
        return;
    }

    struct pcap_pkthdr *header;
    const u_char *data;
        while (atomic_load(&running) && pcap_next_ex(handle, &header, &data) == 1) {
        atomic_fetch_add(&packets, 1);

        /* Parsing the headers. caplen is the number of bytes actually
         * captured, which is what the parsers may read. Damaged packets
         * are only counted; anything that is not TCP over IPv4 is
         * allowed, because no rule can describe it. */
        struct pkt_info info;
        struct tcp_info tcp;
        int r = parse_ip_packet(data, header->caplen, &info);
        if (r == PKT_MALFORMED) {
            atomic_fetch_add(&malformed, 1);
        } else if (r == PKT_OK && info.proto == 6 &&
                   parse_tcp(info.l4, info.l4_len, &tcp) == PKT_OK) {
            /* Trying to read a Modbus message from the payload. If the
             * payload is not valid Modbus, mb stays unused and NULL is
             * passed, so a rule with a modbus part cannot match. */
            struct modbus_info mb;
            int has_mb = tcp.payload_len > 0 &&
                         parse_modbus(tcp.payload, tcp.payload_len, &mb) == PKT_OK;
            if (verdict_cb(&info, &tcp, has_mb ? &mb : NULL) == VERDICT_DROP)
                atomic_fetch_add(&dropped, 1);
            else
                atomic_fetch_add(&allowed, 1);
        } else {
            atomic_fetch_add(&allowed, 1);
        }
    }
    pcap_close(handle);
}

/* The thread body. It checks the running flag on every pass, so
 * setting the flag to 0 makes it finish within one tick. The flag is
 * atomic because two threads read and write it. */
static void *engine_loop(void *arg)
{
    (void)arg;
    process_file();
    while (atomic_load(&running)) {
        struct timespec ts = { 0, 100 * 1000 * 1000 };
        nanosleep(&ts, NULL);
        atomic_fetch_add(&ticks, 1);
    }
    return NULL;
}

int engine_start(const char *pcap_file, verdict_fn verdict)
{
    verdict_cb = verdict;
    if (atomic_load(&running))
        return 0;
    strncpy(pcap_path, pcap_file, sizeof(pcap_path) - 1);
    pcap_path[sizeof(pcap_path) - 1] = '\0';
    atomic_store(&ticks, 0);
    atomic_store(&packets, 0);
    atomic_store(&malformed, 0);
    atomic_store(&running, 1);
    atomic_store(&allowed, 0);
    atomic_store(&dropped, 0);
    atomic_store(&running, 1);
    if (pthread_create(&thread, NULL, engine_loop, NULL) != 0) {
        atomic_store(&running, 0);
        return -1;
    }
    return 0;
}

/* Asking the thread to stop, then waiting for it. Without the join
 * the thread's resources would never be released. */
void engine_stop(void)
{
    if (!atomic_load(&running))
        return;
    atomic_store(&running, 0);
    pthread_join(thread, NULL);
}

int engine_is_running(void)
{
    return atomic_load(&running);
}

unsigned long engine_ticks(void)
{
    return atomic_load(&ticks);
}

unsigned long engine_packets(void)
{
    return atomic_load(&packets);
}

unsigned long engine_malformed(void)
{
    return atomic_load(&malformed);
}

unsigned long engine_allowed(void)
{
    return atomic_load(&allowed);
}

unsigned long engine_dropped(void)
{
    return atomic_load(&dropped);
}
