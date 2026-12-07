"""Scan a whole source tree."""
from __future__ import annotations

import fnmatch
import re
import os
from collections import Counter
from dataclasses import dataclass, field

from . import build, kb
from .cpp import C_EXT, FileScan, Finding, collect_decls

SKIP_DIRS = {".git", ".svn", ".hg", "node_modules", "__pycache__", "build", "out", "dist", ".github", ".vscode",
             ".idea", "nto-x86_64-o", "nto-aarch64-le"}
MAX_BYTES = 3_000_000
_INC_RE = re.compile(r'(?m)^[ \t]*#[ \t]*include[ \t]*[<"]([^>"]+)[>"]')
SEV_ORDER = {kb.ERROR: 0, kb.WARN: 1, kb.INFO: 2}


@dataclass
class ScanResult:
    root: str
    build_system: str
    files: int = 0
    lines: int = 0
    findings: list = field(default_factory=list)

    def counts(self):
        return Counter(f.severity for f in self.findings)

    def by_rule(self):
        groups = {}
        for f in self.findings:
            groups.setdefault(f.rule, []).append(f)
        return dict(sorted(groups.items(), key=lambda kv: (SEV_ORDER[min((x.severity for x in kv[1]),
                                                                           key=SEV_ORDER.get)], -len(kv[1]), kv[0])))


def _read(path):
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return None
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return None


def iter_files(root, exclude=()):
    for dp, dns, fns in os.walk(root):
        dns[:] = sorted(d for d in dns if d not in SKIP_DIRS and not d.startswith("cmake-build")
                        and not any(fnmatch.fnmatch(os.path.relpath(os.path.join(dp, d), root).replace(os.sep, "/"), g)
                                    for g in exclude))
        for fn in sorted(fns):
            rel = os.path.relpath(os.path.join(dp, fn), root).replace(os.sep, "/")
            if any(fnmatch.fnmatch(rel, g) for g in exclude):
                continue
            yield rel


def scan(root: str, exclude=(), min_severity=kb.INFO) -> ScanResult:
    root = os.path.abspath(root)
    res = ScanResult(root=root, build_system=build.detect(root))
    c_files, b_files = [], []
    for rel in iter_files(root, exclude):
        ext = os.path.splitext(rel)[1].lower()
        if ext in C_EXT:
            c_files.append(rel)
        elif build.is_build_file(os.path.basename(rel)):
            b_files.append(rel)

    headers, decls, texts = set(), set(), {}
    for rel in c_files:
        src = _read(os.path.join(root, rel))
        if src is None:
            continue
        texts[rel] = src
        if os.path.splitext(rel)[1].lower() in {".h", ".hh", ".hpp", ".hxx", ".h++"}:
            parts = rel.split("/")
            for k in range(len(parts)):
                headers.add("/".join(parts[k:]))
        decls |= collect_decls(src)

    # include graph inside the project: a file "has" every system header its own headers include
    direct = {rel: set(_INC_RE.findall(src)) for rel, src in texts.items()}
    by_suffix = {}
    for rel in texts:
        parts = rel.split("/")
        for k in range(len(parts)):
            by_suffix.setdefault("/".join(parts[k:]), rel)

    def closure(rel):
        seen, todo, out = {rel}, [rel], set()
        while todo:
            for h in direct.get(todo.pop(), ()):
                out.add(h)
                t = by_suffix.get(h)
                if t and t not in seen:
                    seen.add(t)
                    todo.append(t)
        return out

    calls = {}
    for rel, src in texts.items():
        fs = FileScan(rel, src, frozenset(headers), frozenset(decls), extra_includes=closure(rel)).run()
        res.files += 1
        res.lines += src.count("\n") + 1
        res.findings.extend(fs.findings)
        for name, ln in fs.calls_seen.items():
            old = calls.get(name)
            if old is None or (_aux(old[0]) and not _aux(rel)):
                calls[name] = (rel, ln)

    build_texts = []
    for rel in b_files:
        src = _read(os.path.join(root, rel))
        if src is None:
            continue
        build_texts.append(src)
        res.findings.extend(build.BuildScan(rel, src).run().findings)

    # project-level link checks
    sock = [n for n in kb.SOCKET_CALLS if n in calls]
    if sock and build_texts and not build.links(build_texts, "socket"):
        rel, ln = calls[sock[0]]
        r = kb.ALL_RULES["QNX-B205"]
        res.findings.append(Finding(r.id, r.severity, rel, ln, _line(texts[rel], ln), ", ".join(sock[:4]) + "()",
                                    "no build file links 'socket'"))
    ino = [n for n in ("inotify_init", "inotify_init1") if n in calls]
    if ino and build_texts and not build.links(build_texts, "fsnotify"):
        rel, ln = calls[ino[0]]
        r = kb.ALL_RULES["QNX-B206"]
        res.findings.append(Finding(r.id, r.severity, rel, ln, _line(texts[rel], ln), ino[0] + "()",
                                    "no build file links 'fsnotify'"))

    floor = SEV_ORDER[min_severity]
    res.findings = [f for f in res.findings if SEV_ORDER[f.severity] <= floor]
    res.findings.sort(key=lambda f: (SEV_ORDER[f.severity], f.file, f.line, f.rule))
    return res


def _aux(rel):
    return bool(re.search(r"(^|/)(examples?|tests?|demos?|contrib|samples?|tools|benchmarks?)/", rel, re.I))


def _line(src, ln):
    lines = src.splitlines()
    return lines[ln - 1].strip()[:200] if 0 < ln <= len(lines) else ""
