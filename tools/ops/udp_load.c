/* Four independent loopback sockets sharing one process and two BPF keys. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <time.h>
#include <unistd.h>

#define THREADS 4
#define BINS 100001
#ifndef SECONDS
#define SECONDS 10
#endif
static unsigned long hist[THREADS][BINS];
static pthread_barrier_t ready;
static unsigned long deadline;

static unsigned long ns(clockid_t clock_id) {
    struct timespec t;
    if (clock_gettime(clock_id, &t)) abort();
    return t.tv_sec * 1000000000UL + t.tv_nsec;
}

static void *worker(void *arg) {
    unsigned long *bins = arg;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof(addr);
    struct timeval timeout = {.tv_sec = 2};
    if (fd < 0 || bind(fd, (void *)&addr, len) ||
        getsockname(fd, (void *)&addr, &len) ||
        connect(fd, (void *)&addr, len) ||
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout))) abort();
    char payload[100] = {1}, data[101];
    pthread_barrier_wait(&ready);
    unsigned long start;
    while ((start = ns(CLOCK_MONOTONIC_RAW)) < deadline) {
        if (send(fd, payload, 100, 0) != 100 || recv(fd, data, 101, 0) != 100 ||
            memcmp(data, payload, 100)) abort();
        unsigned long bin = (ns(CLOCK_MONOTONIC_RAW) - start) / 100;
        bins[bin < BINS ? bin : BINS - 1]++;
    }
    close(fd);
    return NULL;
}

int main(void) {
    pthread_t threads[THREADS];
    if (prctl(PR_SET_NAME, "udploadtest") || pthread_barrier_init(&ready, NULL, THREADS+1)) return 1;
    for (int i = 0; i < THREADS; i++)
        if (pthread_create(&threads[i], NULL, worker, hist[i])) return 1;
    puts("ready");
    fflush(stdout);
    if (getchar() != 'g') return 1;
    unsigned long start = ns(CLOCK_MONOTONIC_RAW), cpu = ns(CLOCK_PROCESS_CPUTIME_ID);
    deadline = start + SECONDS * 1000000000UL;
    pthread_barrier_wait(&ready);
    for (int i = 0; i < THREADS; i++)
        if (pthread_join(threads[i], NULL)) return 1;
    unsigned long elapsed = ns(CLOCK_MONOTONIC_RAW) - start;
    cpu = ns(CLOCK_PROCESS_CPUTIME_ID) - cpu;
    unsigned long count = 0, sum = 0;
    for (int b = 0; b < BINS; b++) {
        for (int i = 1; i < THREADS; i++) hist[0][b] += hist[i][b];
        count += hist[0][b];
    }
    if (!count || hist[0][BINS-1] * 1000 >= count) return 1;
    printf("{\"count\":%lu,\"seconds\":%.6f,\"load_cpu_pct\":%.3f", count,
           elapsed / 1e9, 100.0 * cpu / elapsed);
    int q[] = {500, 990, 999}, j = 0;
    for (int b = 0; b < BINS; b++) {
        sum += hist[0][b];
        while (j < 3 && sum * 1000 >= count * q[j])
            printf(",\"q%d_us\":%.1f", q[j++], (b+1)/10.0);
    }
    puts("}");
    return 0;
}
