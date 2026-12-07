# Portolan — know what breaks before your first QNX 8.0 build

QNX 8.0 is now free for non-commercial use, and the fastest way to put it to work is to bring code you
already have: drivers, middleware, robotics and telemetry stacks written for Linux. The QNX team has done
this 150+ times in [qnx-ports](https://github.com/qnx-ports), and the same problems come back every time:
`epoll` and `timerfd` don't exist, glibc's implicit includes are missing, `#if` platform switches forget QNX,
`-lrt` and `if(UNIX AND NOT APPLE)` send QNX down the Linux path, sockets need `libsocket`.

**Portolan** finds those problems in minutes, before you have a toolchain, explains each one with the
QNX 8.0 documentation and the fix the official ports used, and generates the QNX build directory in the
same layout the QNX team uses.

```text
$ portolan scan mavlink-router --exclude 'modules/*'
portolan 0.1.0 - QNX 8.0 porting scan of mavlink-router
  39 C/C++ files, 9,038 lines, build system: meson

  error   QNX-E001  src/mainloop.cpp:22  sys/epoll.h
           epoll is not available on QNX
  error   QNX-E004  src/mainloop.cpp:513  timerfd_create()
           timerfd is not available on QNX
  error   QNX-E009  src/endpoint.cpp:30  linux/serial.h
           Linux kernel UAPI header
  error   QNX-B205  src/endpoint.cpp:1135  socket, connect, bind, listen()
           socket API used but libsocket not linked (no build file links 'socket')
  warning QNX-W020  src/endpoint.cpp:849  CRTSCTS
           CRTSCTS hardware flow control
  ...
  15 errors, 7 warnings, 0 notes - fix the errors below before the first QNX build
```

## What it does

| command | result |
|---|---|
| `portolan scan <src>` | every construct that will not compile, link or behave on QNX 8.0, ranked error / warning / note |
| `portolan scan <src> --format md -o PLAN.md` | a porting checklist: why, fix, QNX 8.0 doc link and the official port that made the same fix |
| `portolan scan <src> --format sarif` | GitHub code-scanning alerts (see `action.yml`) |
| `portolan scan <src> --sdp $QNX_TARGET` | re-checks every finding against the headers and libraries of **your installed SDP 8.0** |
| `portolan init-port <src> --out build-files/ports/<name>` | a qnx-ports style build directory: recursive `Makefile`, `common.mk` driving CMake / Meson / Autotools / Make with `qcc`, `nto-x86_64-o` and `nto-aarch64-le` targets, CMake toolchain or Meson cross file, README and `PORTING_PLAN.md` |

### How it reads code

portolan does not grep. It strips comments and string literals, keeps a three-valued model of every
`#if/#ifdef/#elif/#else` from QNX's point of view (`__QNX__` true, `__linux__`/`_WIN32`/`__APPLE__`/BSDs false,
configuration macros unknown), and only reports code the QNX compiler would actually see:

* code inside `#ifdef __linux__` is skipped; code behind `#ifdef HAVE_EPOLL` becomes a *note* ("make sure the
  build does not enable it for QNX");
* `#if` chains that name other operating systems but leave QNX in an `#error` (**QNX-E100**), without any branch
  (**QNX-W101**) or outside a POSIX allow-list (**QNX-W103**) are reported at the chain;
* BSD-only networking branches are flagged because QNX 8.0's io-sock stack is FreeBSD-derived (**QNX-W104**);
* "needs an include on QNX" rules (`gettid()` → `<process.h>`, `alloca()` → `<alloca.h>`, `select()` →
  `<sys/select.h>`, `struct timeval` → `<sys/time.h>`, `htonl()` → `<netinet/in.h>`) follow the project's own
  include graph, so a header that already pulls the system header in silences them;
* calls into the project's own shims (`static int eventfd(...)`) are not reported;
* project-level checks combine sources and build files: socket calls without `libsocket`, inotify without
  `libfsnotify`, `-lrt`, required `libatomic`, `-march=native`, `UNIX AND NOT APPLE`.

`portolan rules` lists all 39 rules. Every rule text was checked against the QNX 8.0 C Library Reference:
where QNX documents a replacement we link it; where the Linux API simply has no QNX 8.0 page we say exactly
that, and `--sdp` turns it into a definite answer for your toolchain.

## Evidence of QNX use

| file | what is QNX-specific |
|---|---|
| `portolan/kb.py` | QNX 8.0 API knowledge: `ionotify()`, `timer_create()`+`SIGEV_PULSE`, `MsgReceivePulse()`, `MsgSendPulse()`, `ThreadCtl(_NTO_TCTL_RUNMASK…)`, `pthread_setname_np()`, `gettid()` in `<process.h>`, `libfsnotify`, `libsocket`, `/proc/self/exefile`, `/dev/shmem`, `IHFLOW/OHFLOW`, `ClockAdjust()`, each with its QNX 8.0 documentation link |
| `portolan/cpp.py` | the preprocessor model uses the macros `qcc -Vgcc_nto*` defines (`__QNX__`, `__QNXNTO__`) |
| `portolan/genport.py` | emits QNX recursive-make (`qconfig.mk`, `qmacros.mk`, `qtargets.mk`, `recurse.mk`), `qcc -Vgcc_nto<cpu>` toolchain settings, `nto-x86_64-o` / `nto-aarch64-le` variants, `--host=<cpu>-unknown-nto-qnx8.0.0` for Autotools |
| `portolan/sdp.py` | reads `$QNX_TARGET/usr/include` and `$QNX_TARGET/<cpu>/lib` of an installed SDP 8.0 |
| `examples/qnx_sensor_daemon/` | a 1 kHz sampling loop written with QNX channels, pulses, a pulse-driven POSIX timer and `ThreadCtl` runmasks — the end state of `CODELAB.md` |
| `bench/` | the benchmark against the official QNX ports (below) |

## Reality check: portolan vs. the official QNX ports

A porting tool should be judged against real ports, so `bench/fork_bench.py` replays the QNX team's own work.
For every fork in [github.com/qnx-ports](https://github.com/qnx-ports) it takes the upstream tree **before the
first QNX commit**, runs portolan on it, and compares the findings with the lines the QNX engineers changed
afterwards (diff from that base to the QNX branch, C/C++ files touched by QNX commits).

Rules were written from the QNX 8.0 documentation plus a development set of 32 forks (22 with QNX edits in
C/C++ files); a **held-out set of 24 forks** (20 with such edits) was only measured, after the rules were frozen:

|  | development set (rules tuned here) | held-out set (measured once) |
|---|---|---|
| ports with QNX edits in C/C++ files | 22 (1.4 M lines) | 20 (8.5 M lines) |
| ports where Portolan pointed at a line the QNX engineers changed | 10 | 5 |
| `#if` platform-switch edits located | 58 / 157 (37%) | 9 / 151 (6%) |
| missing-include edits located | 5 / 38 (13%) | 1 / 22 (5%) |
| other code edits located | 16 / 1,441 (1%) | 1 / 229 (0.4%) |
| files changed by the port that Portolan flagged | 106 / 235 (45%) | 14 / 161 (9%) |
| flagged files that the port actually changed | 44% | 7% |

Held-out examples where the finding is exactly the edit the QNX engineers made:
**Fast-DDS** `"/dev/shm"` → QNX-W018 "/dev/shm is /dev/shmem on QNX" (the port switches to `"/dev/shmem"` under `__QNXNTO__`);
**ntpsec** `ntp_adjtime()` / `<sys/timex.h>` → QNX-E026; **OpenBLAS** BSD-only memory code → QNX-W103/W104;
**strongswan** a Linux/FreeBSD allow-list → QNX-W103.

What this says, plainly:

* The gap between the two columns is the headline. Rules generalise where the problem is a Linux API or a
  QNX filesystem/library difference; they over-fit where they learned one project's habits.
* Much of what the QNX engineers did in the held-out ports is new QNX-only code — custom allocators in
  libcamera, features switched off in ntpsec and strongswan — that no scanner can predict from the upstream
  tree. Some of it is learnable (s2n-tls needed `MIN`/`MAX`, which glibc headers provide implicitly) and is next
  on the rule list.
* Portolan over-reports in Linux-only backend files the QNX build never compiles, because it does not read
  the build graph yet; reading `compile_commands.json` is the next step.

Results: `bench/results/dev.json`, `bench/results/holdout.json`.

Reproduce: `python bench/fork_bench.py --repos libuv:qnx-v1.51.0,restbed:qnx-4.8 --work /tmp/b --out r.json && python bench/show.py r.json`

## Build and run

* **QNX version:** QNX SDP 8.0 (QNX Everywhere, non-commercial).
* **portolan itself** is a host tool: Python 3.9+ on Linux, macOS or Windows, no dependencies.
  `python -m pip install .` then `portolan --help`, or run in place with `python -m portolan`.
* **Generated build files** target the SDP 8.0 `qcc` toolchain on a Linux host, for `x86_64` (QEMU image from
  `mkqnximage --type=qemu`) and `aarch64le` (e.g. Raspberry Pi 5): `source ~/qnx800/qnxsdp-env.sh && make -C
  build-files/ports/<name> install`.
* **Tests:** `python -m unittest discover -s tests` (26 tests, including the `--sdp` check against a fake SDP tree).
* **CI / GitHub:** `action.yml` runs the scan and uploads SARIF to code scanning.

Start with [`CODELAB.md`](CODELAB.md): a 30-minute walk from a Linux epoll/timerfd daemon to a QNX
pulse-driven real-time loop.

## License

Apache-2.0. The rule texts link to the QNX 8.0 documentation and to the public qnx-ports repositories;
no QNX source code or headers are included.
