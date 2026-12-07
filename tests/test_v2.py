import os
import sys
import tempfile
import textwrap
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from portolan.cpp import FileScan  # noqa: E402
from portolan.project import scan  # noqa: E402
from portolan.sdp import SDP  # noqa: E402


def rules(src, name="a.c"):
    return [(f.rule, f.severity, f.line) for f in FileScan(name, textwrap.dedent(src)).run().findings]


def write(root, rel, text):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as fh:
        fh.write(textwrap.dedent(text))


class V2Rules(unittest.TestCase):
    def test_bsd_network_branch(self):
        src = """\
        #ifdef __APPLE__
          setsockopt(fd, IPPROTO_TCP, TCP_KEEPALIVE, &v, sizeof v);
        #elif defined(__FreeBSD__) || defined(__NetBSD__)
          setsockopt(fd, IPPROTO_TCP, SO_KEEPALIVE, &v, sizeof v);
        #else
          setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &v, sizeof v);
        #endif
        """
        self.assertIn(("QNX-W104", "warning", 3), rules(src))

    def test_bsd_branch_without_network_code_is_quiet(self):
        self.assertEqual(rules("#if defined(__FreeBSD__)\nint x = 1;\n#endif\n"), [])

    def test_netinet_include(self):
        self.assertEqual(rules("#include <stdint.h>\nuint32_t f(uint32_t v){ return htonl(v); }\n"),
                         [("QNX-W025", "warning", 2)])
        self.assertEqual(rules("#include <arpa/inet.h>\nuint32_t f(uint32_t v){ return htonl(v); }\n"), [])

    def test_adjtime(self):
        self.assertEqual([r[0] for r in rules("#include <sys/time.h>\nint f(struct timeval *d){ return adjtime(d, 0); }\n")],
                         ["QNX-E026"])

    def test_exefile_is_not_proc_self_exe(self):
        self.assertEqual(rules('int fd = open("/proc/self/exefile", 0);\n'), [])
        self.assertEqual([r[0] for r in rules('readlink("/proc/self/exe", b, n);\n')], ["QNX-W016"])

    def test_transitive_project_include(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "include/net.h", "#include <netinet/in.h>\n")
            write(d, "src/a.c", '#include "net.h"\nunsigned f(unsigned v){ return htonl(v); }\n')
            write(d, "src/b.c", "unsigned g(unsigned v){ return htonl(v); }\n")
            res = scan(d)
            self.assertEqual([(f.file, f.rule) for f in res.findings], [("src/b.c", "QNX-W025")])


class SdpCheck(unittest.TestCase):
    def test_sdp_confirms_and_downgrades(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "target/qnx/usr/include/sys/neutrino.h", "int ThreadCtl(int, void *);\n")
            write(d, "target/qnx/usr/include/process.h", "int gettid(void);\n")
            write(d, "target/qnx/usr/include/sys/inotify.h", "int inotify_init(void);\n")
            write(d, "target/qnx/x86_64/lib/libc.so.6", "")
            write(d, "src/main.c", "#include <sys/epoll.h>\n#include <sys/inotify.h>\n"
                                   "int main(void){ return epoll_create1(0) + inotify_init(); }\n")
            write(d, "src/CMakeLists.txt", "target_link_libraries(app rt)\n")
            res = scan(os.path.join(d, "src"))
            SDP(os.path.join(d, "target", "qnx")).apply(res.findings)
            by = {(f.rule, f.trigger): f for f in res.findings}
            self.assertEqual(by[("QNX-E001", "sys/epoll.h")].sdp, "confirmed absent from SDP headers")
            self.assertEqual(by[("QNX-E001", "sys/epoll.h")].severity, "error")
            self.assertIn("declared in <sys/inotify.h>", by[("QNX-W002", "sys/inotify.h")].sdp)
            self.assertEqual(by[("QNX-B201", "rt")].sdp, "librt absent in SDP")


if __name__ == "__main__":
    unittest.main()
