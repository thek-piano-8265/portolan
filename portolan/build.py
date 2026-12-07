"""Build-system checks (CMake, Meson, Autotools, plain Make) and detection."""
from __future__ import annotations

import os
import re

from . import kb
from .cpp import Finding

BUILD_NAMES = {"CMakeLists.txt", "meson.build", "configure.ac", "configure.in", "Makefile", "GNUmakefile",
               "Makefile.am", "Makefile.in", "makefile"}
BUILD_EXT = {".cmake", ".mk", ".mak"}


def is_build_file(name: str) -> bool:
    return name in BUILD_NAMES or os.path.splitext(name)[1] in BUILD_EXT


def detect(root: str) -> str:
    names = set(os.listdir(root)) if os.path.isdir(root) else set()
    if "CMakeLists.txt" in names:
        return "cmake"
    if "meson.build" in names:
        return "meson"
    if names & {"configure.ac", "configure.in", "configure"}:
        return "autotools"
    if names & {"Makefile", "GNUmakefile", "makefile"}:
        return "make"
    return "unknown"


_CM_IF = re.compile(r"^\s*(if|elseif|else|endif)\s*\((.*?)\)?\s*$", re.I)


def _cmake_branch_value(cond: str):
    """Does QNX take this CMake if()? True/False/None."""
    c = cond.strip()
    if re.search(r"\bQNX\b", c):
        if re.search(r"NOT\s+QNX\b", c):
            return False
        return True
    if re.search(r'CMAKE_SYSTEM_NAME\s+(STREQUAL|MATCHES)\s+"?(Linux|Android|Darwin|Windows|FreeBSD|iOS)', c) \
            or re.fullmatch(r"(LINUX|APPLE|WIN32|MSVC|ANDROID|IOS|MINGW|CYGWIN|BSD|EMSCRIPTEN)", c):
        return False
    if re.fullmatch(r"NOT\s+(WIN32|MSVC|APPLE|ANDROID|MINGW)", c) or re.fullmatch(r"UNIX", c):
        return True
    if re.fullmatch(r"UNIX\s+AND\s+NOT\s+APPLE", c):
        return True
    return None


class BuildScan:
    def __init__(self, relpath: str, src: str):
        self.relpath = relpath
        self.src = src
        self.lines = src.splitlines()
        self.findings: list[Finding] = []
        self.kind = os.path.basename(relpath)

    def _emit(self, rid, ln, trig, note=""):
        r = kb.ALL_RULES[rid]
        self.findings.append(Finding(r.id, r.severity, self.relpath, ln, self.lines[ln - 1].strip()[:200], trig, note))

    def run(self):
        is_cmake = self.kind == "CMakeLists.txt" or self.relpath.endswith(".cmake")
        is_meson = self.kind == "meson.build"
        stack = []          # cmake if() values
        for i, raw in enumerate(self.lines, 1):
            line = raw.split("#", 1)[0] if (is_cmake or is_meson or self.kind.startswith(("Makefile", "GNUmake", "makefile")) or self.relpath.endswith((".mk", ".mak"))) else raw
            if self.kind in ("configure.ac", "configure.in") and line.lstrip().startswith("dnl"):
                continue
            if not line.strip():
                continue
            active = True
            if is_cmake:
                m = _CM_IF.match(line)
                if m:
                    kw = m.group(1).lower()
                    cond = m.group(2) or ""
                    if kw == "if":
                        v = _cmake_branch_value(cond)
                        stack.append([v])
                        if re.fullmatch(r"\s*UNIX\s+AND\s+NOT\s+APPLE\s*", cond):
                            self._emit("QNX-B203", i, "UNIX AND NOT APPLE")
                        elif v is False and re.search(r"Linux|LINUX", cond):
                            self._emit("QNX-N204", i, cond.strip()[:60])
                    elif kw == "elseif" and stack:
                        prev = stack[-1]
                        v = _cmake_branch_value(cond)
                        prev.append(False if any(x is True for x in prev) else v)
                    elif kw == "else" and stack:
                        prev = stack[-1]
                        prev.append(False if any(x is True for x in prev) else (True if all(x is False for x in prev) else None))
                    elif kw == "endif" and stack:
                        stack.pop()
                    continue
                active = all(fr[-1] is not False for fr in stack)
            if not active:
                continue
            low = line
            if re.search(r"(?<![\w-])-lrt\b", low) or (is_cmake and re.search(r"target_link_libraries\s*\([^)]*\brt\b", low)) \
                    or (is_meson and re.search(r"find_library\(\s*'rt'", low)):
                self._emit("QNX-B201", i, "rt")
            if is_meson and re.search(r"find_library\(\s*'atomic'", low) and not re.search(r"required\s*:\s*false", low):
                self._emit("QNX-B202", i, "atomic")
            elif is_cmake and re.search(r"find_library\s*\([^)]*\batomic\b[^)]*\bREQUIRED\b", low):
                self._emit("QNX-B202", i, "atomic")
            if is_meson and re.search(r"host_machine\.system\(\)\s*==\s*'linux'", low):
                self._emit("QNX-N204", i, "host_machine.system() == 'linux'")
            if re.search(r"-m(arch|tune|cpu)=native\b", low):
                self._emit("QNX-B207", i, re.search(r"-m(arch|tune|cpu)=native", low).group(0))
            if re.search(r"(?<![\w-])-ldl\b", low) or (is_cmake and re.search(r"target_link_libraries\s*\([^)]*\bdl\b", low)):
                self._emit("QNX-N208", i, "dl")
        return self


def links(build_texts: list[str], lib: str) -> bool:
    pat = re.compile(r"(-l\s*%s\b|\b%s\b)" % (lib, lib))
    for t in build_texts:
        for m in pat.finditer(t):
            ctx = t[max(0, m.start() - 200):m.end() + 50]
            if re.search(r"link|LIBS|LDADD|LDFLAGS|find_library|dependency|-l", ctx, re.I):
                return True
    return False
