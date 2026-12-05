/*
 * engine.h - the packet engine's thread control.
 *
 * The engine runs in its own thread. It is started when the first
 * valid rule exists and stopped when the last rule is deleted.
 */

#ifndef ENGINE_H
#define ENGINE_H

int engine_start(const char *pcap_file);   /* 0 on success (or already running) */
unsigned long engine_packets(void);
void engine_stop(void);          /* waits for the thread to finish */
int engine_is_running(void);
unsigned long engine_ticks(void);
unsigned long engine_malformed(void);

#endif
