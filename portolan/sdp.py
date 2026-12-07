"""Optional verification against an installed QNX SDP 8.0.

`portolan scan --sdp $QNX_TARGET` reads the target headers and libraries of the
SDP you build with and turns every "not in the QNX 8.0 C Library Reference"
finding into a definite answer for *your* toolchain:

  * symbol declared in $QNX_TARGET/usr/include  -> finding downgraded to a note
  * symbol absent                               -> finding marked "confirmed"
  * -lrt / -ldl findings                        -> checked against the libs
"""
from __future__ import annotations

import os
import re

from . import kb

CPUS = ("x86_64", "aarch64le")


class SDP:
    def __init__(self, target: str):
        self.target = target
        self.include = os.path.join(target, "usr", "include")
        if not os.path.isdir(self.include):
            raise FileNotFoundError(f"{self.include} not found - point --sdp at $QNX_TARGET (e.g. ~/qnx800/target/qnx)")
        self._index = None

    def _headers(self):
        if self._index is None:
            idx = []
            for dp, _, fns in os.walk(self.include):
                for fn in fns:
                    if fn.endswith((".h", ".hpp")) or "." not in fn:
                        p = os.path.join(dp, fn)
                        try:
                            with open(p, encoding="utf-8", errors="replace") as fh:
                                idx.append((os.path.relpath(p, self.include), fh.read()))
                        except OSError:
                            pass
            self._index = idx
        return self._index

    def declared(self, symbol: str):
        pat = re.compile(r"(?<![\w$])" + re.escape(symbol) + r"(?![\w$])")
        for rel, text in self._headers():
            if pat.search(text):
                return rel.replace(os.sep, "/")
        return None

    def has_lib(self, name: str):
        for cpu in CPUS:
            for sub in ("lib", os.path.join("usr", "lib")):
                d = os.path.join(self.target, cpu, sub)
                if os.path.isdir(d) and any(f.startswith("lib" + name + ".") for f in os.listdir(d)):
                    return True
        return False

    def apply(self, findings):
        cache = {}
        for f in findings:
            rule = kb.ALL_RULES.get(f.rule)
            if rule is None:
                continue
            if f.rule in ("QNX-B201", "QNX-N208"):
                lib = "rt" if f.rule == "QNX-B201" else "dl"
                ok = self.has_lib(lib)
                f.sdp = f"lib{lib} {'present' if ok else 'absent'} in SDP"
                if ok:
                    f.severity = kb.INFO
                continue
            if not rule.symbols:
                continue
            hit = None
            for s in rule.symbols:
                if s not in cache:
                    cache[s] = self.declared(s)
                if cache[s]:
                    hit = (s, cache[s])
                    break
            if hit:
                f.sdp = f"{hit[0]} declared in <{hit[1]}>"
                if f.rule not in ("QNX-W014", "QNX-W015", "QNX-W002"):
                    f.severity = kb.INFO
            else:
                f.sdp = "confirmed absent from SDP headers"
        return findings
