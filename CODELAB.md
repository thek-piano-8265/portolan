# Codelab: from a Linux daemon to a QNX 8.0 real-time loop with portolan

**Duration:** about 30 minutes  ·  **Level:** you know C and POSIX; you have never written QNX code
**You will:** take a 1 kHz sampling daemon written the Linux way, let `portolan` list everything
that blocks a QNX 8.0 build, replace each Linux-only construct with its QNX-native counterpart, generate
QNX build files, and run the result on a QEMU target.

Starting point: [`examples/linux_sensor_daemon/sensor_daemon.c`](examples/linux_sensor_daemon/sensor_daemon.c)
End point: [`examples/qnx_sensor_daemon/sensor_daemon.c`](examples/qnx_sensor_daemon/sensor_daemon.c)

---

## 1. What you need

| for | you need |
|---|---|
| steps 2-5 (scan and port the code) | Python 3.9+ on Linux, macOS or Windows. No QNX tools yet. |
| steps 6-7 (build and run) | A Linux host with QNX SDP 8.0 from [QNX Everywhere](https://www.qnx.com/products/everywhere/) (free for non-commercial use) |

```bash
git clone <this repository> portolan && cd portolan
python -m pip install .          # or run it in place: python -m portolan ...
```

## 2. Scan the Linux daemon

```bash
portolan scan examples/linux_sensor_daemon
```

portolan reads every C/C++ file and build file, follows `#if`/`#ifdef` the way the QNX compiler would,
and reports **18 errors and 3 warnings**: `sys/epoll.h`, `sys/timerfd.h`, `sys/eventfd.h`,
`sys/prctl.h`, `cpu_set_t`/`sched_setaffinity()`, `syscall(SYS_gettid)`, `/proc/self/exe`,
`if(UNIX AND NOT APPLE)` and `-lrt` in CMake. None of these needs a QNX toolchain to find.

Turn the findings into a checklist with the reasons, the fix and the QNX documentation link for each:

```bash
portolan scan examples/linux_sensor_daemon --format md -o PLAN.md
```

## 3. Replace the event loop: timerfd + epoll -> timer pulse + MsgReceivePulse (QNX-E004, QNX-E001)

On QNX the idiomatic way to run a periodic job is a POSIX timer that delivers a **pulse** (a small,
non-blocking kernel message) to a **channel** your thread is blocked on. There is no fd to read and no
readiness API in between, and the pulse is delivered at the priority you choose.

```c
#include <sys/neutrino.h>   /* ChannelCreate, ConnectAttach, MsgReceivePulse */
#include <sys/siginfo.h>    /* SIGEV_PULSE_INIT */

#define PULSE_TICK (_PULSE_CODE_MINAVAIL + 0)

int chid = ChannelCreate(_NTO_CHF_PRIVATE);
int coid = ConnectAttach(0, 0, chid, _NTO_SIDE_CHANNEL, 0);

struct sigevent ev;
SIGEV_PULSE_INIT(&ev, coid, SIGEV_PULSE_PRIO_INHERIT, PULSE_TICK, 0);
timer_t tid;
timer_create(CLOCK_MONOTONIC, &ev, &tid);
struct itimerspec its = { .it_interval = { 0, 1000000 }, .it_value = { 0, 1000000 } };
timer_settime(tid, 0, &its, NULL);

for (;;) {
    struct _pulse pulse;
    if (MsgReceivePulse(chid, &pulse, sizeof pulse, NULL) == -1) continue;
    if (pulse.code == PULSE_TICK) sample();
}
```

Docs: [timer_create()](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/t/timer_create.html),
[MsgReceivePulse()](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/m/msgreceivepulse.html),
[ChannelCreate()](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/c/channelcreate.html).

## 4. Stop cleanly without eventfd or a signal handler (QNX-E003, QNX-E005)

The Linux version writes to an eventfd from a signal handler. On QNX, block the signals in every thread,
let one thread wait for them with `sigwaitinfo()`, and have it send a pulse to the same channel:

```c
#define PULSE_STOP (_PULSE_CODE_MINAVAIL + 1)

static void *signal_thread(void *arg) {
    siginfo_t info;
    while (sigwaitinfo((const sigset_t *)arg, &info) == -1 && errno == EINTR) ;
    MsgSendPulse(g_coid, -1, PULSE_STOP, 0);      /* -1: priority of the calling thread */
    return NULL;
}

/* in main(), before creating other threads */
static sigset_t sigs;
sigemptyset(&sigs); sigaddset(&sigs, SIGINT); sigaddset(&sigs, SIGTERM);
pthread_sigmask(SIG_BLOCK, &sigs, NULL);
pthread_create(&sig_tid, NULL, signal_thread, &sigs);
```

The main loop now has exactly one wait point for both events: `if (pulse.code == PULSE_STOP) break;`.

## 5. The small ones

| portolan rule | Linux | QNX 8.0 |
|---|---|---|
| QNX-E007 | `prctl(PR_SET_NAME, "sensor-loop")` | `pthread_setname_np(pthread_self(), "sensor-loop")` |
| QNX-E006 | `cpu_set_t` + `sched_setaffinity()` | `ThreadCtl(_NTO_TCTL_RUNMASK, (void *)(uintptr_t)0x1)` |
| QNX-E010, QNX-W014 | `syscall(SYS_gettid)` | `gettid()` - declared in `<process.h>` on QNX |
| QNX-W016 | `readlink("/proc/self/exe")` | `read()` the text of `/proc/self/exefile` |
| QNX-B201, QNX-B203 | `if(UNIX AND NOT APPLE)` -> `rt m` | link `m` only; timers are in libc |

Re-scan until it is clean:

```bash
portolan scan examples/qnx_sensor_daemon
#   0 errors, 0 warnings, 0 notes - ready to try a QNX build
```

## 6. Generate the QNX build files

```bash
portolan init-port examples/qnx_sensor_daemon --name sensor_daemon --out build-files/ports/sensor_daemon
```

This writes the layout used by the official [qnx-ports/build-files](https://github.com/qnx-ports/build-files)
project: a recursive `Makefile`, `common.mk` that drives CMake with `qcc`, one directory per target CPU
(`nto-x86_64-o` for QEMU and PCs, `nto-aarch64-le` for a Raspberry Pi 5), a `qnx.nto.toolchain.cmake`,
and `PORTING_PLAN.md`.

On the Linux host with the SDP installed (the source tree must sit next to `build-files`, as the
generated README explains):

```bash
source ~/qnx800/qnxsdp-env.sh
make -C build-files/ports/sensor_daemon install JLEVEL=4 \
     INSTALL_ROOT_nto=$HOME/qnx_stage USE_INSTALL_ROOT=true
```

`portolan scan --sdp $QNX_TARGET` re-checks the findings against the headers and libraries of the SDP you
just used, so "not documented" becomes "declared in `<header>`" or "confirmed absent".

## 7. Run it on a QEMU target

`mkqnximage` (part of the SDP) builds and boots a QEMU image; `--repos` lets the image pick up your staged
files and `--ssh-ident` lets you log in as root:

```bash
mkdir -p ~/qnx_vm && cd ~/qnx_vm
mkqnximage --type=qemu --arch=x86_64 --ssh-ident=$HOME/.ssh/id_ed25519 --build --run
```

Copy `sensor_daemon` from `$HOME/qnx_stage/x86_64/usr/local/bin` to the target (for example with `scp`)
and run it. Every second it prints the mean and worst period jitter of the 1 kHz loop; stop it with
Ctrl-C and the signal thread ends the loop through the stop pulse.

## What you learned

* Most "it doesn't build on QNX" problems are a small set of Linux-only APIs, glibc's implicit includes and
  `#if` chains that forget QNX - all visible before you install a toolchain.
* QNX's own primitives (channels, pulses, `ThreadCtl`) replace epoll, timerfd, eventfd and affinity calls
  with fewer moving parts: one blocking call that receives every event the loop cares about.
* `portolan init-port` gives you the same build layout the QNX team uses for its 150+ official ports.
