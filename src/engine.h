/*
 * engine.h - the packet engine's thread control.
 *
 * The engine runs in its own thread. It is started when the first
 * valid rule exists and stopped when the last rule is deleted.
 */

#ifndef ENGINE_H
#define ENGINE_H

struct pkt_info;
struct tcp_info;
struct modbus_info;

/* The engine asks this function what to do with each TCP packet. mb is
 * the Modbus message found in the payload, or NULL if there is none.
 * It returns VERDICT_ALLOW or VERDICT_DROP. */
typedef int (*verdict_fn)(const struct pkt_info *ip, const struct tcp_info *tcp,
                          const struct modbus_info *mb);

int engine_start(const char *pcap_file, verdict_fn verdict);   /* 0 on success (or already running) */
unsigned long engine_packets(void);
void engine_stop(void);          /* waits for the thread to finish */
int engine_is_running(void);
unsigned long engine_ticks(void);
unsigned long engine_malformed(void);
unsigned long engine_allowed(void);
unsigned long engine_dropped(void);

#endif
