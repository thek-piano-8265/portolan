/*
 * sensor_daemon - a small 1 kHz sampling loop written the "Linux way".
 *
 * It is the starting point of CODELAB.md: every Linux-only construct a typical
 * robotics/automotive daemon uses is in here (epoll, timerfd, eventfd, prctl,
 * sched_setaffinity, raw syscall numbers, /proc/self/exe, -lrt).
 * `portolan scan examples/linux_sensor_daemon` lists them all; the QNX 8.0
 * version is in ../qnx_sensor_daemon/.
 *
 * Build on Linux:  cmake -S . -B build && cmake --build build && ./build/sensor_daemon
 */
#define _GNU_SOURCE
#include <errno.h>
#include <math.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>

#define PERIOD_NS 1000000L          /* 1 ms -> 1 kHz */
#define REPORT_EVERY 1000           /* print stats once per second */

static int stop_fd = -1;

static void on_signal(int sig)
{
    (void)sig;
    uint64_t one = 1;
    if (write(stop_fd, &one, sizeof one) < 0) { /* nothing useful to do in a handler */ }
}

static double now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1e6 + ts.tv_nsec / 1e3;
}

static double read_sensor(unsigned long n)
{
    /* stand-in for an ADC read: a 50 Hz signal */
    return sin(2.0 * M_PI * 50.0 * (double)n / 1000.0);
}

int main(void)
{
    char exe[512] = {0};
    if (readlink("/proc/self/exe", exe, sizeof exe - 1) < 0)
        strcpy(exe, "?");
    printf("sensor_daemon %s (tid %ld)\n", exe, (long)syscall(SYS_gettid));

    prctl(PR_SET_NAME, "sensor-loop", 0, 0, 0);

    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(0, &set);
    if (sched_setaffinity(0, sizeof set, &set) != 0)
        perror("sched_setaffinity");

    struct sched_param sp = { .sched_priority = 50 };
    if (sched_setscheduler(0, SCHED_FIFO, &sp) != 0)
        perror("sched_setscheduler (run as root for real-time priority)");

    int tfd = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC);
    struct itimerspec its = { .it_interval = { 0, PERIOD_NS }, .it_value = { 0, PERIOD_NS } };
    timerfd_settime(tfd, 0, &its, NULL);

    stop_fd = eventfd(0, EFD_CLOEXEC);
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    int ep = epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event ev = { .events = EPOLLIN, .data.fd = tfd };
    epoll_ctl(ep, EPOLL_CTL_ADD, tfd, &ev);
    ev.data.fd = stop_fd;
    epoll_ctl(ep, EPOLL_CTL_ADD, stop_fd, &ev);

    unsigned long n = 0;
    double last = now_us(), worst = 0.0, sum = 0.0, acc = 0.0;
    for (;;) {
        struct epoll_event out[2];
        int k = epoll_wait(ep, out, 2, -1);
        if (k < 0 && errno == EINTR)
            continue;
        for (int i = 0; i < k; i++) {
            if (out[i].data.fd == stop_fd)
                goto done;
            uint64_t expirations;
            if (read(tfd, &expirations, sizeof expirations) != sizeof expirations)
                continue;
            double t = now_us();
            double jitter = fabs((t - last) - PERIOD_NS / 1000.0);
            last = t;
            if (n > 0) {
                sum += jitter;
                if (jitter > worst)
                    worst = jitter;
            }
            acc += read_sensor(n);
            if (++n % REPORT_EVERY == 0) {
                printf("%6lu samples  mean jitter %7.2f us  worst %8.2f us  acc %+.3f\n",
                       n, sum / (double)(n - 1), worst, acc);
                fflush(stdout);
            }
        }
    }
done:
    printf("stopped after %lu samples\n", n);
    close(ep);
    close(tfd);
    close(stop_fd);
    return 0;
}
