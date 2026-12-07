import os
import sys
import tempfile
import textwrap
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from portolan import report  # noqa: E402
from portolan.build import BuildScan  # noqa: E402
from portolan.cpp import FileScan, qnx_value, strip_source  # noqa: E402
from portolan.genport import generate  # noqa: E402
from portolan.project import scan  # noqa: E402


def rules(src, name="a.c"):
    return [(f.rule, f.severity, f.line) for f in FileScan(name, textwrap.dedent(src)).run().findings]


class Preprocessor(unittest.TestCase):
    def test_values(self):
        self.assertIs(qnx_value("ifdef", "__QNX__"), True)
        self.assertIs(qnx_value("ifdef", "__linux__"), False)
        self.assertIs(qnx_value("ifndef", "_WIN32"), True)
        self.assertIs(qnx_value("if", "defined(__linux__) || defined(__APPLE__)"), False)
        self.assertIs(qnx_value("if", "!defined(_WIN32) && !defined(__APPLE__)"), True)
        self.assertIsNone(qnx_value("if", "defined(HAVE_EPOLL)"))
        self.assertIs(qnx_value("if", "defined(__linux__) && HAVE_EPOLL"), False)
        self.assertIs(qnx_value("if", "__GLIBC__ >= 2"), False)
        self.assertIsNone(qnx_value("if", "__QNX__ >= 800"))

    def test_comments_and_strings_ignored(self):
        code, strings = strip_source('/* epoll_wait( */ x = "epoll_wait("; // epoll_create(\n')
        self.assertNotIn("epoll", code)
        self.assertEqual(strings, [(1, "epoll_wait(")])
        self.assertEqual(rules('/* epoll_wait(fd) */\nconst char *s = "epoll_wait(";\n'), [])


class CRules(unittest.TestCase):
    def test_epoll(self):
        r = rules("#include <sys/epoll.h>\nint f(void){ return epoll_create1(0); }\n")
        self.assertEqual({x[0] for x in r}, {"QNX-E001"})
        self.assertTrue(all(x[1] == "error" for x in r))

    def test_linux_guard_suppresses(self):
        self.assertEqual(rules("#ifdef __linux__\n#include <sys/epoll.h>\nint a = epoll_create1(0);\n#endif\n"), [])

    def test_feature_guard_downgrades(self):
        r = rules("#ifdef HAVE_EPOLL\nint a = epoll_create1(0);\n#endif\n")
        self.assertEqual(r, [("QNX-E001", "note", 2)])

    def test_platform_error(self):
        src = """\
        #if defined(__linux__)
        # define X 1
        #elif defined(__APPLE__)
        # define X 2
        #else
        # error unsupported platform
        #endif
        """
        self.assertEqual(rules(src), [("QNX-E100", "error", 1)])

    def test_platform_ok_with_qnx(self):
        src = "#if defined(__linux__)\n#elif defined(__QNX__)\n#else\n#error no\n#endif\n"
        self.assertEqual(rules(src), [])

    def test_platform_hole(self):
        src = "#if defined(__linux__)\nint a;\n#elif defined(__APPLE__)\nint b;\n#endif\n"
        self.assertEqual(rules(src), [("QNX-W101", "warning", 1)])

    def test_allow_list(self):
        src = "#if defined(__linux__) || \\\n    defined(__FreeBSD__) || defined(__APPLE__)\n#define USE_IOCTL\n#endif\n"
        self.assertEqual(rules(src), [("QNX-W103", "warning", 1)])

    def test_arch_chain_not_flagged(self):
        src = "#if defined(__x86_64__)\n#elif defined(__aarch64__)\n#else\n#error arch\n#endif\n"
        self.assertEqual(rules(src), [])

    def test_gettid_needs_process_h(self):
        self.assertEqual(rules("#include <unistd.h>\nint t(void){ return gettid(); }\n"), [("QNX-W014", "warning", 2)])
        self.assertEqual(rules("#include <process.h>\nint t(void){ return gettid(); }\n"), [])

    def test_alloca(self):
        self.assertEqual(rules("#include <stdlib.h>\nvoid f(void){ char *p = alloca(8); }\n"), [("QNX-W015", "warning", 2)])
        self.assertEqual(rules("#include <alloca.h>\nvoid f(void){ char *p = alloca(8); }\n"), [])

    def test_declaration_is_not_a_call(self):
        self.assertEqual(rules("static int eventfd(int a, int b) { return a; }\n"), [])
        self.assertEqual(rules("int f(void){ return obj.sysinfo(1) + p->prctl(2); }\n"), [])

    def test_proc_paths(self):
        r = rules('FILE *f = fopen("/proc/meminfo", "r");\n')
        self.assertEqual(r, [("QNX-W016", "warning", 1)])

    def test_affinity_and_syscall(self):
        r = rules("cpu_set_t s; CPU_ZERO(&s);\nlong t = syscall(SYS_gettid);\n")
        self.assertEqual([x[0] for x in r], ["QNX-E006", "QNX-E010"])

    def test_periodic_loop_hint(self):
        r = rules("void f(void){\n  while (run) {\n    work();\n    usleep(1000);\n  }\n}\n")
        self.assertEqual(r, [("QNX-N022", "note", 4)])
        self.assertEqual(rules("void f(void){ usleep(10); }\n"), [])


class BuildRules(unittest.TestCase):
    def ids(self, name, src):
        return [f.rule for f in BuildScan(name, textwrap.dedent(src)).run().findings]

    def test_cmake(self):
        src = """\
        if(UNIX AND NOT APPLE)
          target_link_libraries(app rt dl)
        endif()
        if(NOT QNX)
          target_link_libraries(app rt)
        endif()
        """
        self.assertEqual(self.ids("CMakeLists.txt", src), ["QNX-B203", "QNX-B201", "QNX-N208"])

    def test_meson_atomic(self):
        self.assertEqual(self.ids("meson.build", "atomic = cc.find_library('atomic')\n"), ["QNX-B202"])
        self.assertEqual(self.ids("meson.build", "atomic = cc.find_library('atomic', required: false)\n"), [])


class Project(unittest.TestCase):
    def test_scan_and_generate(self):
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "proj")
            os.makedirs(os.path.join(src, "src"))
            with open(os.path.join(src, "CMakeLists.txt"), "w") as fh:
                fh.write("add_executable(app src/main.c)\ntarget_link_libraries(app rt)\n")
            with open(os.path.join(src, "src", "main.c"), "w") as fh:
                fh.write("#include <sys/socket.h>\nint main(void){ return socket(2,1,0); }\n")
            res = scan(src)
            ids = sorted({f.rule for f in res.findings})
            self.assertEqual(ids, ["QNX-B201", "QNX-B205"])
            self.assertIn("QNX-B205", report.markdown(res))
            self.assertIn('"ruleId": "QNX-B205"', report.sarif(res))
            out = os.path.join(d, "port")
            files = generate(out, "proj", res.build_system, plan_md=report.markdown(res), extra_libs=["socket"])
            self.assertIn("qnx.nto.toolchain.cmake", files)
            with open(os.path.join(out, "common.mk")) as fh:
                mk = fh.read()
            self.assertIn("-lsocket", mk)
            self.assertIn("CMAKE_TOOLCHAIN_FILE", mk)


if __name__ == "__main__":
    unittest.main()
