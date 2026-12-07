/*
 * sensor_daemon for QNX 8.0 - the end state of CODELAB.md.
 *
 * Same 1 kHz sampling loop as ../linux_sensor_daemon, rewritten with the QNX
 * primitives portolan recommends. Each change is tagged with the rule id that
 * asked for it, so the diff between the two files doubles as a porting guide.
 *
 *   Linux                          QNX 8.0
 *   timerfd + epoll                timer_create(SIGEV_PULSE) + MsgReceivePulse()   QNX-E004, QNX-E001
 *   eventfd + signal handler       sigwaitinfo() thread -> MsgSendPulse()           QNX-E003, QNX-E005
 *   prctl(PR_SET_NAME)             pthread_setname_np()                             QNX-E007
 *   sched_setaffinity()            ThreadCtl(_NTO_TCTL_RUNMASK)                     QNX-E006
 *   syscall(SYS_gettid)            gettid() from <process.h>                        QNX-E010, QNX-W014
 *   readlink("/proc/self/exe")     read("/proc/self/exefile")                       QNX-W016
 *   -lrt                           (timers are in libc)                             QNX-B201
 */
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <process.h>        /* QNX-W014: gettid() lives here on QNX */
#include <sys/neutrino.h>   /* ChannelCreate, ConnectAttach, MsgReceivePulse, MsgSendPulse, ThreadCtl */
#include <sys/siginfo.h>    /* struct sigevent, SIGEV_PULSE_INIT */

#define PERIOD_NS    1000000L                    /* 1 ms -> 1 kHz */
#define REPORT_EVERY 1000
#define PULSE_TICK   (_PULSE_CODE_MINAVAIL + 0)
#define PULSE_STOP   (_PULSE_CODE_MINAVAIL + 1)
#define TWO_PI       6.283185307179586

static int g_coid = -1;

/* QNX-E003/E005: no eventfd/signalfd. One thread owns the signals and turns
 * them into a pulse on the same channel the sampling loop already waits on. */
static void *signal_thread(void *arg)
{
    const sigset_t *set = arg;
    siginfo_t info;
    while (sigwaitinfo(set, &info) == -1 && errno == EINTR)
        ;
    MsgSendPulse(g_coid, -1, PULSE_STOP, 0);
    return NULL;
}

static double now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1e6 + ts.tv_nsec / 1e3;
}

static double read_sensor(unsigned long n)
{
    return sin(TWO_PI * 50.0 * (double)n / 1000.0);
}

int main(void)
{
    /* QNX-W016: the executable path is the content of /proc/self/exefile */
    char exe[512] = "?";
    int fd = open("/proc/self/exefile", O_RDONLY);
    if (fd >= 0) {
        ssize_t r = read(fd, exe, sizeof exe - 1);
        exe[r > 0 ? r : 0] = '\0';
        close(fd);
    }
    printf("sensor_daemon %s (tid %d)\n", exe, gettid());            /* QNX-E010 */

    pthread_setname_np(pthread_self(), "sensor-loop");               /* QNX-E007 */

    uint64_t runmask = 0x1;                                          /* QNX-E006: CPU 0 only */
    if (ThreadCtl(_NTO_TCTL_RUNMASK, (void *)(uintptr_t)runmask) == -1)
        perror("ThreadCtl(_NTO_TCTL_RUNMASK)");

    struct sched_param sp = { .sched_priority = 50 };
    int rc = pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);
    if (rc != 0)
        fprintf(stderr, "pthread_setschedparam: %s\n", strerror(rc));

    /* the loop's only wait point: a private channel */
    int chid = ChannelCreate(_NTO_CHF_PRIVATE);
    g_coid = ConnectAttach(0, 0, chid, _NTO_SIDE_CHANNEL, 0);
    if (chid == -1 || g_coid == -1) {
        perror("ChannelCreate/ConnectAttach");
        return 1;
    }

    /* QNX-E005: block the signals everywhere, consume them in one thread */
    static sigset_t sigs;
    sigemptyset(&sigs);
    sigaddset(&sigs, SIGINT);
    sigaddset(&sigs, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &sigs, NULL);
    pthread_t sig_tid;
    pthread_create(&sig_tid, NULL, signal_thread, &sigs);

    /* QNX-E004: a POSIX timer that delivers a pulse instead of a timerfd */
    struct sigevent ev;
    SIGEV_PULSE_INIT(&ev, g_coid, SIGEV_PULSE_PRIO_INHERIT, PULSE_TICK, 0);
    timer_t tid;
    if (timer_create(CLOCK_MONOTONIC, &ev, &tid) == -1) {
        perror("timer_create");
        return 1;
    }
    struct itimerspec its = { .it_interval = { 0, PERIOD_NS }, .it_value = { 0, PERIOD_NS } };
    timer_settime(tid, 0, &its, NULL);

    unsigned long n = 0;
    double last = now_us(), worst = 0.0, sum = 0.0, acc = 0.0;
    for (;;) {
        struct _pulse pulse;                                         /* QNX-E001: replaces epoll_wait() */
        if (MsgReceivePulse(chid, &pulse, sizeof pulse, NULL) == -1) {
            if (errno == EINTR)
                continue;
            perror("MsgReceivePulse");
            break;
        }
        if (pulse.code == PULSE_STOP)
            break;
        if (pulse.code != PULSE_TICK)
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
    printf("stopped after %lu samples\n", n);
    timer_delete(tid);
    pthread_join(sig_tid, NULL);
    ConnectDetach(g_coid);
    ChannelDestroy(chid);
    return 0;
}
