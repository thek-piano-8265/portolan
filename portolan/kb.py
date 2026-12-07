"""Knowledge base: Linux/glibc-isms that break or misbehave when porting to QNX 8.0.

Every rule carries:
  * the construct to look for (headers, call names, tokens, path literals),
  * why it matters on QNX 8.0 (with a pointer to the QNX 8.0 documentation),
  * the fix that QNX engineers actually used in the official qnx-ports patches
    where one exists ("evidence").

Wording policy: if the QNX 8.0 C Library Reference has a page for the
replacement we link it.  If the Linux API simply has no page there we say so
("not in the QNX 8.0 C Library Reference") instead of guessing - and
`portolan scan --sdp $QNX_TARGET` turns that into a hard yes/no by reading the
headers of the installed SDP.
"""
from __future__ import annotations

from dataclasses import dataclass, field

LIBREF = "https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/"
PORTS = "https://github.com/qnx-ports/build-files/tree/main/ports/"

ERROR, WARN, INFO = "error", "warning", "note"


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str                 # error | warning | note
    category: str                 # api | header | path | build | platform | rt
    title: str
    why: str
    fix: str
    headers: tuple = ()           # include names, e.g. "sys/epoll.h"
    calls: tuple = ()             # identifiers followed by "("
    tokens: tuple = ()            # identifiers anywhere (macros, types)
    paths: tuple = ()             # prefixes of string literals
    symbols: tuple = ()           # what --sdp should look for in QNX headers
    docs: tuple = ()
    evidence: tuple = ()
    feature_gated_ok: bool = True  # downgrade when inside #ifdef HAVE_xxx

    def all_triggers(self):
        return self.headers + self.calls + self.tokens + self.paths


R = Rule
RULES: list[Rule] = [
    R("QNX-E001", ERROR, "api", "epoll is not available on QNX",
      "epoll is a Linux kernel interface. There is no epoll page in the QNX 8.0 C Library Reference; "
      "QNX resource managers deliver readiness through ionotify() and sigevents/pulses.",
      "Use poll()/select() for portable code, or ionotify() with a pulse for an event-driven loop "
      "(Boost.Asio's QNX reactor does exactly this). For a drop-in, link the qnx-ports epoll compatibility library.",
      headers=("sys/epoll.h",), calls=("epoll_create", "epoll_create1", "epoll_ctl", "epoll_wait", "epoll_pwait"),
      symbols=("epoll_create", "epoll_wait"),
      docs=(LIBREF + "i/ionotify.html",),
      evidence=(PORTS + "boost (boost_1_74-ionotify.patch)", PORTS + "epoll")),
    R("QNX-W002", WARN, "api", "inotify lives in libfsnotify on QNX",
      "QNX 8.0 implements inotify_init()/inotify_add_watch() in libfsnotify, not in libc; "
      "a Linux build that never links it fails at link time.",
      "Link with -l fsnotify (CMake: target_link_libraries(<t> fsnotify) inside if(QNX)), "
      "and make sure the filesystem event service described on the inotify_init() page runs in your target image.",
      headers=("sys/inotify.h",), calls=("inotify_init", "inotify_init1", "inotify_add_watch", "inotify_rm_watch"),
      symbols=("inotify_init",), docs=(LIBREF + "i/inotify_init.html",), feature_gated_ok=False),
    R("QNX-E003", ERROR, "api", "eventfd is not available on QNX",
      "eventfd() has no page in the QNX 8.0 C Library Reference.",
      "Wake a loop with a self-pipe created by pipe2(fds, O_CLOEXEC|O_NONBLOCK), "
      "or - QNX-native - MsgSendPulse() to a channel the loop already blocks on.",
      headers=("sys/eventfd.h",), calls=("eventfd", "eventfd_read", "eventfd_write"),
      symbols=("eventfd",), docs=(LIBREF + "p/pipe2.html", LIBREF + "m/msgsendpulse.html")),
    R("QNX-E004", ERROR, "api", "timerfd is not available on QNX",
      "timerfd_create() has no page in the QNX 8.0 C Library Reference.",
      "Use timer_create() with a SIGEV_PULSE sigevent and receive the pulse with MsgReceivePulse(): "
      "it is the idiomatic QNX periodic timer and keeps jitter low.",
      headers=("sys/timerfd.h",), calls=("timerfd_create", "timerfd_settime", "timerfd_gettime"),
      symbols=("timerfd_create",), docs=(LIBREF + "t/timer_create.html",)),
    R("QNX-E005", ERROR, "api", "signalfd is not available on QNX",
      "signalfd() has no page in the QNX 8.0 C Library Reference.",
      "Block the signals and consume them with sigwaitinfo() in a dedicated thread, or forward them as pulses.",
      headers=("sys/signalfd.h",), calls=("signalfd",), symbols=("signalfd",),
      docs=(LIBREF + "s/sigwaitinfo.html",)),
    R("QNX-E006", ERROR, "api", "CPU affinity uses ThreadCtl() runmasks on QNX",
      "sched_setaffinity()/pthread_setaffinity_np() and cpu_set_t are GNU extensions with no page in the "
      "QNX 8.0 C Library Reference.",
      "Use ThreadCtl(_NTO_TCTL_RUNMASK_GET_AND_SET_INHERIT, ...) from <sys/neutrino.h> to pin the calling thread "
      "(and threads it creates) to a set of CPUs.",
      calls=("sched_setaffinity", "sched_getaffinity", "pthread_setaffinity_np", "pthread_getaffinity_np",
             "pthread_attr_setaffinity_np"),
      tokens=("cpu_set_t", "CPU_SET", "CPU_ZERO", "CPU_ISSET", "CPU_COUNT"),
      symbols=("sched_setaffinity", "cpu_set_t"), docs=(LIBREF + "t/threadctl.html",)),
    R("QNX-E007", ERROR, "api", "prctl() does not exist on QNX",
      "prctl() and <sys/prctl.h> are Linux-only (no page in the QNX 8.0 C Library Reference).",
      "For PR_SET_NAME use pthread_setname_np(pthread_self(), name); drop PR_SET_PDEATHSIG-style logic or "
      "replace it with a procmgr death notification.",
      headers=("sys/prctl.h",), calls=("prctl",), symbols=("prctl",),
      docs=(LIBREF + "p/pthread_setname_np.html",)),
    R("QNX-E008", ERROR, "api", "sysinfo()/get_nprocs() are Linux-only",
      "sysinfo() and get_nprocs() have no page in the QNX 8.0 C Library Reference.",
      "CPU count: sysconf(_SC_NPROCESSORS_ONLN). Memory/uptime: read them from the QNX system page or "
      "clock_gettime(CLOCK_MONOTONIC) instead of struct sysinfo.",
      headers=("sys/sysinfo.h",), calls=("sysinfo", "get_nprocs", "get_nprocs_conf"),
      symbols=("sysinfo", "get_nprocs"), docs=(LIBREF + "s/sysconf.html",)),
    R("QNX-E009", ERROR, "header", "Linux kernel UAPI header",
      "<linux/...> headers describe Linux kernel ABIs (netlink, ioctls, input events) that do not exist on the "
      "QNX microkernel.",
      "Guard the code with #ifdef __linux__ and provide a QNX path (devctl() on the matching QNX resource manager, "
      "io-sock routing sockets, etc.).",
      headers=("linux/",), symbols=()),
    R("QNX-E010", ERROR, "api", "raw Linux syscall numbers",
      "syscall(SYS_...) and __NR_* are Linux system-call numbers; QNX is a microkernel with its own kernel calls "
      "and message passing, so these numbers mean nothing there.",
      "Call the libc wrapper instead - e.g. syscall(SYS_gettid) becomes gettid() from <process.h> on QNX.",
      headers=("sys/syscall.h",), calls=("syscall",), tokens=("SYS_gettid", "SYS_futex", "SYS_getrandom",
                                                                 "SYS_memfd_create", "SYS_tgkill"),
      symbols=("syscall",), docs=(LIBREF + "g/gettid.html",)),
    R("QNX-E011", ERROR, "api", "getauxval() is Linux-only",
      "getauxval()/<sys/auxv.h> (hwcaps for CPU feature detection) have no page in the QNX 8.0 C Library Reference.",
      "Detect CPU features from the QNX system page (cpuinfo entries) or compile-time macros; the qnx-ports "
      "cpuinfo port adds a dedicated QNX backend for this.",
      headers=("sys/auxv.h",), calls=("getauxval",), symbols=("getauxval",),
      evidence=(PORTS + "cpuinfo",)),
    R("QNX-W012", WARN, "api", "glibc backtrace()",
      "backtrace()/<execinfo.h> are glibc extensions; they have no page in the QNX 8.0 C Library Reference.",
      "Guard crash-dump code with #ifdef __GLIBC__ or use QNX's backtrace library; confirm with --sdp.",
      headers=("execinfo.h",), calls=("backtrace", "backtrace_symbols", "backtrace_symbols_fd"),
      symbols=("backtrace_symbols",)),
    R("QNX-W013", WARN, "api", "GNU/Linux libc extension",
      "These functions have no page in the QNX 8.0 C Library Reference, so expect a missing declaration.",
      "accept4 -> accept()+fcntl(FD_CLOEXEC); dup3 -> dup2()+fcntl; sendfile/splice -> read()/write() loop; "
      "memfd_create -> shm_open(SHM_ANON); pthread_getattr_np -> keep your own attr copy. Confirm with --sdp.",
      calls=("accept4", "dup3", "sendfile", "splice", "vmsplice", "tee", "memfd_create",
             "pthread_getattr_np", "getrandom", "ppoll", "qsort_r", "pipe_buf"),
      headers=("sys/sendfile.h", "sys/random.h"),
      symbols=("accept4", "dup3", "sendfile", "memfd_create", "pthread_getattr_np", "getrandom", "ppoll", "qsort_r"),
      docs=(LIBREF + "s/shm_open.html", LIBREF + "p/pipe2.html")),
    R("QNX-W014", WARN, "header", "gettid() needs <process.h> on QNX",
      "glibc declares gettid() in <unistd.h>; QNX 8.0 declares it in <process.h>, so the call compiles "
      "on Linux and fails as an implicit declaration on QNX.",
      "Add `#ifdef __QNX__` / `#include <process.h>` / `#endif` next to the other includes.",
      calls=("gettid",), symbols=("gettid",), docs=(LIBREF + "g/gettid.html",),
      evidence=(PORTS + "g3log",)),
    R("QNX-W015", WARN, "header", "alloca() needs <alloca.h> on QNX",
      "glibc's <stdlib.h> pulls alloca() in implicitly; QNX 8.0 documents it in <alloca.h> only.",
      "Include <alloca.h> explicitly (guarded with __QNX__ if the file must stay MSVC-clean).",
      calls=("alloca",), symbols=("alloca",), docs=(LIBREF + "a/alloca.html",)),
    R("QNX-W016", WARN, "path", "Linux /proc layout",
      "QNX has /proc, but it is a different filesystem: one directory per process with an address-space "
      "file queried by devctl(DCMD_PROC_*). /proc/self/maps, /proc/meminfo, /proc/cpuinfo, /proc/stat do not exist.",
      "Executable path: /proc/self/exefile. Process/thread info: devctl() on /proc/<pid>/as. CPU info: the system page.",
      paths=("/proc/self/maps", "/proc/self/status", "/proc/self/stat", "/proc/self/exe", "/proc/self/fd",
             "/proc/self/cmdline", "/proc/meminfo", "/proc/cpuinfo", "/proc/stat", "/proc/loadavg",
             "/proc/sys/", "/proc/net/", "/proc/%d/", "/proc/self/task")),
    R("QNX-W017", WARN, "path", "sysfs does not exist on QNX",
      "/sys is a Linux kernel pseudo-filesystem; QNX exposes hardware through resource managers under /dev.",
      "Query the driver's resource manager (devctl()) or the system page instead of reading /sys files.",
      paths=("/sys/class/", "/sys/devices/", "/sys/bus/", "/sys/fs/cgroup", "/sys/kernel/")),
    R("QNX-W018", WARN, "path", "/dev/shm is /dev/shmem on QNX",
      "QNX shows POSIX shared-memory objects under /dev/shmem, so code that builds paths in /dev/shm breaks.",
      "Use shm_open()/shm_unlink() with a plain name instead of hard-coded paths.",
      paths=("/dev/shm",), docs=(LIBREF + "s/shm_open.html",)),
    R("QNX-W019", WARN, "api", "Linux-only open/mmap flag",
      "O_DIRECT and MAP_HUGETLB are Linux flags; the qnx-ports patches guard O_DIRECT out.",
      "Wrap the flag in #ifdef O_DIRECT / #ifdef MAP_HUGETLB so QNX builds without it.",
      tokens=("O_DIRECT", "MAP_HUGETLB", "MAP_POPULATE", "MADV_DONTDUMP", "MFD_CLOEXEC"),
      symbols=("O_DIRECT", "MAP_HUGETLB", "MAP_POPULATE"), feature_gated_ok=True),
    R("QNX-W020", WARN, "api", "CRTSCTS hardware flow control",
      "QNX termios expresses hardware flow control with IHFLOW/OHFLOW in c_cflag; CRTSCTS is not defined "
      "(the qnx-ports picocom patch has to define it).",
      "Under __QNX__ use (IHFLOW | OHFLOW) where Linux uses CRTSCTS.",
      tokens=("CRTSCTS",), symbols=("CRTSCTS",), evidence=(PORTS + "picocom (0001-qnx-compat.patch)",)),
    R("QNX-W021", WARN, "api", "glibc-only facility",
      "<error.h>, <argp.h>, <mcheck.h> and program_invocation_name are glibc features, not POSIX.",
      "Replace error() with fprintf(stderr, ...)+exit(), argp with getopt(), program_invocation_name with argv[0].",
      headers=("error.h", "argp.h", "mcheck.h", "gnu/libc-version.h"),
      tokens=("program_invocation_name", "program_invocation_short_name"), calls=("gnu_get_libc_version",),
      symbols=("program_invocation_name", "argp_parse")),
    R("QNX-W023", WARN, "header", "select() needs <sys/select.h> on QNX",
      "glibc makes select()/fd_set visible through <sys/types.h> and <sys/time.h>; on QNX 8.0 they come from "
      "<sys/select.h> (the qnx-ports picocom patch adds exactly this include).",
      "Include <sys/select.h> in every file that calls select()/pselect() or uses fd_set.",
      calls=("select", "pselect"), symbols=("select",), docs=(LIBREF + "s/select.html",),
      evidence=(PORTS + "picocom (0001-qnx-compat.patch)",)),
    R("QNX-W024", WARN, "header", "struct timeval / gettimeofday() need <sys/time.h> on QNX",
      "glibc headers drag struct timeval and gettimeofday() in through unrelated includes; QNX 8.0 headers do not, "
      "so the file stops compiling (the QNX rtl-sdr port adds exactly this include).",
      "Include <sys/time.h> in every file that uses struct timeval, gettimeofday() or the timeradd() family.",
      calls=("gettimeofday", "settimeofday", "timeradd", "timersub", "timercmp", "utimes"),
      tokens=("struct timeval",), symbols=("gettimeofday",), docs=(LIBREF + "g/gettimeofday.html",),
      evidence=("https://github.com/qnx-ports/rtl-sdr",)),
    R("QNX-W025", WARN, "header", "byte-order / sockaddr_in helpers need <netinet/in.h> on QNX",
      "htonl()/ntohs(), struct sockaddr_in and INADDR_* reach Linux code through unrelated glibc headers; QNX 8.0 "
      "needs <netinet/in.h> (or <arpa/inet.h>) included explicitly - the QNX AMQP-CPP port adds exactly that.",
      "Include <netinet/in.h> in the file (guarded with __QNX__ if the project must stay header-minimal).",
      calls=("htonl", "htons", "ntohl", "ntohs"), tokens=("struct sockaddr_in", "INADDR_ANY", "INADDR_LOOPBACK"),
      evidence=("https://github.com/qnx-ports/AMQP-CPP",)),
    R("QNX-E026", ERROR, "api", "adjtime()/adjtimex() are not available on QNX",
      "Clock slewing uses Linux/BSD calls that have no page in the QNX 8.0 C Library Reference; QNX adjusts the "
      "system clock with the ClockAdjust() kernel call (the QNX chrony port ships its own adjtime() on top of it).",
      "Implement the slew with ClockAdjust(CLOCK_REALTIME, &new, &old) under __QNX__.",
      calls=("adjtime", "adjtimex", "ntp_adjtime", "clock_adjtime"), headers=("sys/timex.h",),
      symbols=("adjtime", "adjtimex", "ntp_adjtime"), docs=(LIBREF + "c/clockadjust.html",),
      evidence=("https://github.com/qnx-ports/chrony",)),
    R("QNX-N022", INFO, "rt", "periodic sleep loop",
      "A loop paced by sleep() drifts by the loop body's run time and wakes with scheduler jitter.",
      "On QNX, create a timer with timer_create()+SIGEV_PULSE at a fixed period and block in MsgReceivePulse(); "
      "give the thread SCHED_FIFO priority so the deadline is honoured.",
      calls=("usleep", "nanosleep", "sleep_for", "clock_nanosleep"),
      docs=(LIBREF + "t/timer_create.html",), feature_gated_ok=False),
]

# platform-dispatch rules (handled by the preprocessor model, see cpp.py)
PLATFORM_ERROR = R(
    "QNX-E100", ERROR, "platform", "platform switch sends QNX into #error",
    "This #if/#elif chain names other operating systems but not QNX, and its #else branch is an #error - "
    "the file cannot compile for QNX 8.0.",
    "Add a `defined(__QNX__)` branch (or extend an existing POSIX branch with `|| defined(__QNX__)`). "
    "Most of the 900+ __QNX__ lines in the official qnx-ports patches are exactly this fix.",
    evidence=(PORTS + "picocom (0001-qnx-compat.patch)", PORTS + "pdfium (v8 patches)"))
PLATFORM_HOLE = R(
    "QNX-W101", WARN, "platform", "platform switch has no QNX branch",
    "This chain provides code for several operating systems but none of its branches is taken on QNX, "
    "so the definitions it guards will be missing.",
    "Add a `defined(__QNX__)` branch, usually by extending the closest POSIX branch.",
    evidence=(PORTS + "picocom (0001-qnx-compat.patch)",))
PLATFORM_ALLOWLIST = R(
    "QNX-W103", WARN, "platform", "QNX is missing from a POSIX allow-list",
    "This #if enables a POSIX feature for a list of Unix-like systems (Linux, the BSDs, macOS, ...) but not for QNX, "
    "so QNX silently loses the feature or the definitions in it.",
    "Append `|| defined(__QNX__)` to the list if QNX 8.0 supports the feature (it is POSIX-compliant), "
    "otherwise add an explicit QNX alternative.",
    evidence=(PORTS + "picocom (0001-qnx-compat.patch: USE_IOCTL list)",))
PLATFORM_FALLBACK = R(
    "QNX-N102", INFO, "platform", "QNX falls into a generic #else",
    "The chain names other operating systems but not QNX; QNX gets the #else branch. Usually fine - verify it.",
    "If the #else assumes Linux (e.g. /proc or epoll), add an explicit __QNX__ branch.")

BUILD_RULES: list[Rule] = [
    R("QNX-B201", WARN, "build", "links librt",
      "On QNX, clock_*, timer_*, shm_* and mq_* live in libc; the official qnx-ports patches drop -lrt.",
      "Link rt only `if(NOT QNX)` (CMake) / `if host_machine.system() != 'qnx'` (Meson)."),
    R("QNX-B202", WARN, "build", "libatomic required",
      "A hard requirement on libatomic breaks QNX builds (glib's QNX patch makes it optional).",
      "Make the lookup optional: meson `cc.find_library('atomic', required: false)`; CMake `find_library(... )` "
      "without REQUIRED.", evidence=(PORTS + "glib (001-skip-detecting-latomic.patch)",)),
    R("QNX-B203", WARN, "build", "UNIX AND NOT APPLE means Linux here",
      "CMake sets UNIX on QNX, so `if(UNIX AND NOT APPLE)` sends QNX down a branch written for Linux.",
      "Add `AND NOT QNX` or split out `elseif(QNX)`."),
    R("QNX-N204", INFO, "build", "Linux-only branch in build script",
      "This branch is skipped for QNX (CMAKE_SYSTEM_NAME is \"QNX\"); check nothing QNX needs lives only there.",
      "Add a QNX branch if it sets definitions or sources the port needs."),
    R("QNX-B205", ERROR, "build", "socket API used but libsocket not linked",
      "On QNX the BSD socket API (socket, connect, getaddrinfo, ...) is in libsocket, not libc.",
      "Add `socket` to the link line inside if(QNX) / for Meson `cc.find_library('socket')` when host is qnx.",
      evidence=(PORTS + "wayland (wayland-client/common.mk links -lsocket)",
                PORTS + "webrtc (third_party patch adds -lsocket)")),
    R("QNX-B206", ERROR, "build", "inotify used but libfsnotify not linked",
      "QNX 8.0 ships inotify in libfsnotify.", "Link fsnotify for QNX builds.",
      docs=(LIBREF + "i/inotify_init.html",)),
    R("QNX-B207", WARN, "build", "-march=native in a cross build",
      "QNX builds are cross-compiled with qcc; -march=native tunes for the build host, not the target.",
      "Pass the CPU through the qcc -V target (e.g. gcc_ntoaarch64le) and drop native tuning for QNX."),
    R("QNX-N208", INFO, "build", "libdl linked",
      "dlopen() is part of QNX libc; a separate -ldl is usually unnecessary.",
      "Keep it only if `--sdp` shows a libdl in your SDP."),
]

SOCKET_CALLS = ("socket", "connect", "bind", "listen", "accept", "getaddrinfo", "freeaddrinfo", "gethostbyname",
                "inet_pton", "inet_ntop", "setsockopt", "getsockopt", "recvfrom", "sendto", "recvmsg", "sendmsg",
                "getnameinfo", "getifaddrs", "if_nametoindex")

BSD_NET = R(
    "QNX-W104", WARN, "platform", "BSD-specific networking branch: decide where QNX belongs",
    "QNX 8.0's network stack (io-sock) is derived from FreeBSD, so socket options, getaddrinfo flags and routing "
    "code usually behave like the BSD branch - yet this #if only names the BSDs. The official QNX ports repeatedly "
    "add `|| defined(__QNX__)` to such branches (restbed, dnsmasq) or exclude QNX alongside a BSD (aws-c-io).",
    "Check the option/flag on QNX 8.0 and add `defined(__QNX__)` to the matching branch.",
    evidence=("https://github.com/qnx-ports/restbed", "https://github.com/qnx-ports/aws-c-io"))

ALL_RULES = {r.id: r for r in RULES + BUILD_RULES + [PLATFORM_ERROR, PLATFORM_HOLE, PLATFORM_ALLOWLIST,
                                                      PLATFORM_FALLBACK, BSD_NET]}
POSIX_FAMILIES = {"linux", "apple", "bsd", "__FreeBSD__", "__NetBSD__", "__OpenBSD__", "__DragonFly__", "sun", "android",
                  "cygwin", "__HAIKU__", "_AIX", "__hpux", "__gnu_hurd__"}

# macros the QNX 8.0 compiler defines (qcc -Vgcc_nto*) vs. macros of other platforms
QNX_TRUE = {"__QNX__", "__QNXNTO__", "__ELF__"}
OTHER_OS = {"__linux__", "__linux", "linux", "__gnu_linux__", "__APPLE__", "__MACH__", "_WIN32", "_WIN64",
            "WIN32", "_MSC_VER", "__FreeBSD__", "__NetBSD__", "__OpenBSD__", "__DragonFly__", "__ANDROID__",
            "__CYGWIN__", "__MINGW32__", "__MINGW64__", "__sun", "__sun__", "__HAIKU__", "__EMSCRIPTEN__",
            "__GLIBC__", "__gnu_hurd__", "__Fuchsia__", "__wasi__", "_AIX", "__hpux", "__OS2__", "__VXWORKS__",
            "__ZEPHYR__", "__NuttX__", "__unikraft__", "TARGET_OS_IPHONE", "__BIONIC__", "__FreeRTOS__",
            "__UCLIBC__", "__NEWLIB__", "__DJGPP__", "__GNU__",
            "__CloudABI__", "__managarm__", "__serenity__", "__illumos__", "__minix", "__INTEGRITY",
            "__rtems__", "__vxworks", "__OHOS__", "__wasm__"}
OS_FAMILY = {  # collapse aliases so "two operating systems" means two different systems
    "__linux": "linux", "linux": "linux", "__linux__": "linux", "__gnu_linux__": "linux", "__GLIBC__": "linux",
    "__ANDROID__": "android", "__BIONIC__": "android", "__UCLIBC__": "linux", "__GNU__": "__gnu_hurd__", "__APPLE__": "apple", "__MACH__": "apple",
    "TARGET_OS_IPHONE": "apple", "_WIN32": "win", "_WIN64": "win", "WIN32": "win", "_MSC_VER": "win",
    "__MINGW32__": "win", "__MINGW64__": "win", "__CYGWIN__": "cygwin", "__sun": "sun", "__sun__": "sun",
    "__illumos__": "sun", "__vxworks": "vxworks", "__VXWORKS__": "vxworks",
}
QNX_NAMES = {"__QNX__", "__QNXNTO__", "__QNX", "QNX", "_QNX_SOURCE", "__NTO_VERSION", "__QNXNTO"}
