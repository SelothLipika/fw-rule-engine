/*
 * engine.c - the engine thread.
 *
 * For now the thread only counts ticks (every 100 ms) to show that it
 * is alive. Phase 5 replaces the tick with real packet processing.
 */

#include <pthread.h>
#include <stdatomic.h>
#include <time.h>
#include "engine.h"

static pthread_t thread;
static atomic_int running = 0;
static atomic_ulong ticks = 0;

/* The thread body. It checks the running flag on every pass, so
 * setting the flag to 0 makes it finish within one tick. The flag is
 * atomic because two threads read and write it. */
static void *engine_loop(void *arg)
{
    (void)arg;
    while (atomic_load(&running)) {
        struct timespec ts = { 0, 100 * 1000 * 1000 };
        nanosleep(&ts, NULL);
        atomic_fetch_add(&ticks, 1);
    }
    return NULL;
}

int engine_start(void)
{
    if (atomic_load(&running))
        return 0;
    atomic_store(&ticks, 0);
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
