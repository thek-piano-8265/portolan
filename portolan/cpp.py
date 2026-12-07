"""Preprocessor-aware C/C++ scanner.

The scanner never runs a compiler.  It strips comments, keeps string literals
aside, and follows #if/#ifdef/#elif/#else/#endif with a three-valued model of
"is this branch compiled when the target is QNX 8.0?":

    True   - QNX definitely compiles it  (e.g. #ifdef __QNX__, #ifndef _WIN32)
    False  - QNX definitely skips it     (e.g. #ifdef __linux__, #ifdef _WIN32)
    None   - depends on configuration    (e.g. #ifdef HAVE_EPOLL, include guards)

Findings in False regions are dropped (the port already handles them), findings
in configuration-dependent feature guards are downgraded to notes, and every
#if chain that names other operating systems but leaves QNX without a branch is
reported - that is the single most common edit in the official QNX ports.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from . import kb

C_EXT = {".c", ".h", ".cc", ".cpp", ".cxx", ".c++", ".hh", ".hpp", ".hxx", ".h++", ".ipp", ".inl", ".tcc", ".m", ".mm"}

_DIRECTIVE = re.compile(r"^\s*#\s*(\w+)\s*(.*)$")
_INCLUDE = re.compile(r"^[<\"]([^>\"]+)[>\"]")
_FEATURE = re.compile(r"\b(HAVE_\w+|\w*_HAS_\w+|\w*HAS_\w+|ENABLE_\w+|\w*_ENABLE\w*|USE_\w+|\w*_USE_\w+|\w*_SUPPORT\w*|"
                      r"\w*EPOLL\w*|\w*INOTIFY\w*|\w*EVENTFD\w*|\w*TIMERFD\w*|\w*SIGNALFD\w*|\w*AFFINITY\w*|"
                      r"\w*SYSCALL\w*|\w*BACKTRACE\w*|\w*EXECINFO\w*|\w*PRCTL\w*|\w*SYSINFO\w*|O_DIRECT|MAP_\w+|"
                      r"CRTSCTS|__GLIBC__|_GNU_SOURCE)\b")
_KEYWORDS_BEFORE_CALL = {"return", "else", "do", "case", "sizeof", "if", "while", "for", "switch", "throw", "new",
                         "delete", "co_return", "co_await", "co_yield", "not", "and", "or", "goto", "typeof",
                         "decltype", "alignof", "noexcept", "static_assert", "assert", "defined"}
LATE = {"QNX-W014", "QNX-W015", "QNX-W023", "QNX-W024", "QNX-W025"}   # decided after all #includes of the file are known
_LOOP = re.compile(r"\b(for|while)\s*\(|\bdo\s*\{")


@dataclass
class Finding:
    rule: str
    severity: str
    file: str
    line: int
    text: str
    trigger: str
    note: str = ""
    sdp: str = ""
    end: int = 0
    fix_at: int = 0
    anchors: tuple = ()      # directive lines of an #if chain finding

    def as_dict(self):
        return dict(rule=self.rule, severity=self.severity, file=self.file, line=self.line, text=self.text,
                    trigger=self.trigger, note=self.note, sdp=self.sdp,
                    end=self.end or self.line, fix_at=self.fix_at,
                    anchors=list(self.anchors))


# ----------------------------------------------------------------------------- lexing
def strip_source(src: str):
    """Return (code, strings): code has comments and literal bodies blanked
    (newlines kept, so line numbers stay valid); strings is [(line, text)]."""
    out = []
    strings = []
    i, n, line = 0, len(src), 1
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            j = src.find("\n", i)
            j = n if j < 0 else j
            # a backslash at the end of a // comment continues it - rare, ignore
            out.append(" " * (j - i))
            i = j
            continue
        if c == "/" and nxt == "*":
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            chunk = src[i:j]
            out.append(re.sub(r"[^\n]", " ", chunk))
            line += chunk.count("\n")
            i = j
            continue
        if c == "R" and nxt == '"' and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")):
            m = re.match(r'R"([^(\s]{0,16})\(', src[i:])
            if m:
                end = src.find(")" + m.group(1) + '"', i)
                end = n if end < 0 else end + len(m.group(1)) + 2
                chunk = src[i:end]
                strings.append((line, chunk))
                out.append('""' + re.sub(r"[^\n]", " ", chunk[2:]))
                line += chunk.count("\n")
                i = end
                continue
        if c == '"' or (c == "'" and not (i > 0 and (src[i - 1].isalnum() and src[i - 1] not in "uUL8"))):
            q = c
            j = i + 1
            while j < n and src[j] != q and src[j] != "\n":
                j += 2 if src[j] == "\\" else 1
            j = min(j + 1, n)
            chunk = src[i:j]
            if q == '"':
                strings.append((line, chunk[1:-1] if chunk.endswith('"') else chunk[1:]))
            body = re.sub(r"[^\n]", " ", chunk[1:-1]) if len(chunk) > 1 else ""
            out.append(q + body + (q if len(chunk) > 1 else ""))
            line += chunk.count("\n")
            i = j
            continue
        if c == "\n":
            line += 1
        out.append(c)
        i += 1
    return "".join(out), strings


# ----------------------------------------------------------------------------- #if evaluation
_TOK = re.compile(r"\s*(defined\b|&&|\|\||==|!=|>=|<=|[()!<>]|0[xX][0-9a-fA-F]+[uUlL]*|\d+[uUlL]*|[A-Za-z_]\w*|.)")


class _Expr:
    """Tri-state evaluator of a #if expression from QNX's point of view."""

    def __init__(self, text):
        self.toks = [t for t in _TOK.findall(text) if t.strip()]
        self.i = 0

    def peek(self):
        return self.toks[self.i] if self.i < len(self.toks) else None

    def take(self):
        t = self.peek()
        self.i += 1
        return t

    def parse(self):
        try:
            v = self._or()
            if self.peek() is not None:
                return None
            return v
        except Exception:
            return None

    def _or(self):
        vals = [self._and()]
        while self.peek() == "||":
            self.take()
            vals.append(self._and())
        if len(vals) == 1:
            return vals[0]
        if any(v is True for v in vals):
            return True
        if all(v is False for v in vals):
            return False
        return None

    def _and(self):
        vals = [self._cmp()]
        while self.peek() == "&&":
            self.take()
            vals.append(self._cmp())
        if len(vals) == 1:
            return vals[0]
        if any(v is False for v in vals):
            return False
        if all(v is True for v in vals):
            return True
        return None

    def _cmp(self):
        left = self._unary()
        op = self.peek()
        if op in ("==", "!=", ">=", "<=", ">", "<"):
            self.take()
            right = self._unary_raw()
            name = left[1] if isinstance(left, tuple) else None
            if name in kb.OTHER_OS and isinstance(right, int) and right > 0 and op in (">=", ">", "=="):
                return False
            return None
        return left[0] if isinstance(left, tuple) else left

    def _unary_raw(self):
        t = self.take()
        if t and re.match(r"0[xX]|\d", t):
            return int(re.sub(r"[uUlL]+$", "", t), 0)
        return None

    def _unary(self):
        t = self.peek()
        if t == "!":
            self.take()
            v = self._unary()
            v = v[0] if isinstance(v, tuple) else v
            return None if v is None else (not v)
        if t == "(":
            self.take()
            v = self._or()
            if self.take() != ")":
                raise ValueError
            return v
        if t == "defined":
            self.take()
            paren = self.peek() == "("
            if paren:
                self.take()
            name = self.take()
            if paren and self.take() != ")":
                raise ValueError
            return _defined(name)
        self.take()
        if t is None:
            raise ValueError
        if re.match(r"0[xX]|\d", t):
            return bool(int(re.sub(r"[uUlL]+$", "", t), 0))
        if re.match(r"[A-Za-z_]\w*$", t):
            if self.peek() == "(":  # function-like macro call: skip its arguments
                depth = 0
                while self.peek() is not None:
                    x = self.take()
                    depth += x == "("
                    depth -= x == ")"
                    if depth == 0:
                        break
                return None
            return (_defined(t), t)
        return None


def _defined(name):
    if name in kb.QNX_TRUE:
        return True
    if name in kb.OTHER_OS or _OS_LIKE.match(name or "") or _token_family(name):
        return False
    return None


# Projects wrap OS detection in their own macros (ZENOH_LINUX, HOST_OS_FREEBSD, GLOG_OS_WINDOWS, _IS_BSD,
# ANDROID, BSD). A macro whose name has an operating-system word as one of its "_" segments is treated as
# "not defined when building for QNX"; one that names QNX is treated as unknown.
_OS_TOKENS = {"LINUX": "linux", "ANDROID": "android", "DARWIN": "apple", "MACOS": "apple", "MACOSX": "apple",
              "OSX": "apple", "APPLE": "apple", "IOS": "apple", "BSD": "bsd", "FREEBSD": "__FreeBSD__",
              "NETBSD": "__NetBSD__", "OPENBSD": "__OpenBSD__", "DRAGONFLY": "__DragonFly__",
              "DRAGONFLYBSD": "__DragonFly__", "SOLARIS": "sun", "SUNOS": "sun", "ILLUMOS": "sun",
              "WINDOWS": "win", "WIN32": "win", "WIN64": "win", "WINNT": "win", "MINGW": "win", "CYGWIN": "cygwin",
              "HAIKU": "__HAIKU__", "EMSCRIPTEN": "wasm", "AIX": "_AIX", "HPUX": "__hpux", "HURD": "__gnu_hurd__"}
BSD_FAMILIES = {"bsd", "__FreeBSD__", "__NetBSD__", "__OpenBSD__", "__DragonFly__", "apple"}


def _token_family(name):
    if not name:
        return None
    parts = [x for x in name.upper().split("_") if x]
    if "QNX" in parts or "NTO" in parts or len(parts) > 5:
        return None
    for x in parts:
        if x in _OS_TOKENS:
            return _OS_TOKENS[x]
    return None


def family_of(name):
    if name in kb.OTHER_OS:
        return kb.OS_FAMILY.get(name, name)
    if _OS_LIKE.match(name or ""):
        return name
    return _token_family(name)


_OS_LIKE = re.compile(r"^__(\w*BSD\w*|FreeBSD_kernel|linux_\w+|APPLE_\w+|sun_\w+|CYGWIN32|MINGW\w*|ANDROID_API|"
                      r"HAIKU|hpux|AIX|OpenBSD|NetBSD|DragonFly|MVS|TOS_\w+|amigaos|AMIGA|BEOS|riscos|SYMBIAN32|"
                      r"OS400|VMS|vms|TANDEM)__$")


def qnx_value(directive: str, arg: str):
    if directive == "ifdef":
        return _defined(arg.split()[0]) if arg.split() else None
    if directive == "ifndef":
        v = _defined(arg.split()[0]) if arg.split() else None
        return None if v is None else (not v)
    return _Expr(arg).parse()


def os_families(text: str):
    fams = set()
    for name in re.findall(r"[A-Za-z_]\w*", text):
        f = family_of(name)
        if f:
            fams.add(f)
    return fams


def mentions_qnx(text: str):
    return any(n in kb.QNX_NAMES or "QNX" in n.upper().split("_") for n in re.findall(r"[A-Za-z_]\w*", text))


@dataclass
class _Frame:
    line: int
    conds: list = field(default_factory=list)      # [(text, value)] for #if/#elif
    values: list = field(default_factory=list)
    current: object = None
    has_else: bool = False
    else_error: bool = False
    else_line: int = 0
    feature: bool = False
    texts: list = field(default_factory=list)
    bodies: list = field(default_factory=lambda: [[]])   # code text of each branch
    lines: list = field(default_factory=list)            # line of each #if/#elif/#else


_BSD = {"__FreeBSD__", "__NetBSD__", "__OpenBSD__", "__DragonFly__", "__FreeBSD_kernel__"}
_NET = re.compile(r"\b(setsockopt|getsockopt|SO_[A-Z]\w*|TCP_[A-Z]\w*|IPPROTO_\w+|AI_[A-Z]\w+|IPV6_\w+|IP_[A-Z]\w+|"
                  r"sockaddr\w*|getifaddrs|ifaddrs|sysctl\w*|SIOC\w+|RTM_\w+|BIOC\w+|AF_LINK|ifreq|if_nametoindex|"
                  r"route|bpf\w*|kqueue|kevent|msghdr|cmsg\w*|SCM_\w+)\b")


# ----------------------------------------------------------------------------- scanning
class FileScan:
    def __init__(self, relpath: str, src: str, project_headers=frozenset(), project_decls=frozenset(),
                 extra_includes=frozenset()):
        self.relpath = relpath
        self.src = src
        self.lines = src.splitlines()
        self.project_headers = project_headers
        self.project_decls = project_decls
        self.findings: list[Finding] = []
        self.calls_seen: dict[str, int] = {}      # name -> first active line (for project-level rules)
        self.includes: set[str] = set()
        self.last_include = 0
        self.extra_includes = frozenset(extra_includes)   # system headers reached through project headers
        self.decls: set[str] = set()

    # -- helpers
    def _raw(self, ln):
        return self.lines[ln - 1].strip()[:200] if 0 < ln <= len(self.lines) else ""

    def _emit(self, rule, ln, trigger, severity=None, note=""):
        if any(f.rule == rule.id and f.line == ln for f in self.findings[-6:]):
            return
        self.findings.append(Finding(rule.id, severity or rule.severity, self.relpath, ln, self._raw(ln), trigger, note))

    def run(self):
        code, strings = strip_source(self.src)
        code_lines = code.split("\n")
        stack: list[_Frame] = []
        str_by_line: dict[int, list] = {}
        for ln, s in strings:
            str_by_line.setdefault(ln, []).append(s)

        def region():
            """(active_on_qnx, uncertain, feature_gated)"""
            unc = feat = False
            for f in stack:
                if f.current is False:
                    return False, False, False
                if f.current is None:
                    unc = True
                    if f.feature:
                        feat = True
            return True, unc, feat

        depth = 0
        loop_depths: list[int] = []
        pending_loop = False
        late_checks = []   # (rule, ln, trigger, sev, note) evaluated after includes are known
        i = 0
        while i < len(code_lines):
            ln = i + 1
            line = code_lines[i]
            # join continuation lines for directives
            full = line
            while full.rstrip().endswith("\\") and i + 1 < len(code_lines):
                i += 1
                full = full.rstrip()[:-1] + " " + code_lines[i]
            m = _DIRECTIVE.match(full)
            if m:
                d, arg = m.group(1), m.group(2).strip()
                self._directive(d, arg, ln, stack, region, str_by_line)
                i += 1
                continue
            if stack:
                stack[-1].bodies[-1].append(full)
            active, unc, feat = region()
            if active:
                # brace / loop tracking for the real-time hint
                if _LOOP.search(full):
                    pending_loop = True
                for ch in full:
                    if ch == "{":
                        depth += 1
                        if pending_loop:
                            loop_depths.append(depth)
                            pending_loop = False
                    elif ch == "}":
                        while loop_depths and loop_depths[-1] >= depth:
                            loop_depths.pop()
                        depth = max(0, depth - 1)
                    elif ch == ";" and pending_loop and not re.search(r"\bfor\s*\(", full):
                        pending_loop = False
                self._line(full, ln, unc, feat, bool(loop_depths), late_checks)
                for s in str_by_line.get(ln, []):
                    self._string(s, ln, feat)
            i += 1
        once = set()
        inc = self.includes | self.extra_includes
        for rule, ln, trig, sev, note in late_checks:
            if rule.id in once:
                continue
            once.add(rule.id)
            if any(h.lower().startswith(("boost/", "asio")) or h.lower() in ("windows.h", "winsock2.h")
                   for h in inc):
                continue
            if rule.id == "QNX-W014" and "process.h" in inc:
                continue
            if rule.id == "QNX-W015" and "alloca.h" in inc:
                continue
            if rule.id == "QNX-W023" and "sys/select.h" in inc:
                continue
            if rule.id == "QNX-W024" and inc & {"sys/time.h", "sys/select.h", "sys/resource.h"}:
                continue
            if rule.id == "QNX-W025" and inc & {"netinet/in.h", "arpa/inet.h", "netdb.h", "netinet/tcp.h",
                                                "netinet/ip.h", "netinet/udp.h", "ws2tcpip.h"}:
                continue
            self._emit(rule, ln, trig, sev, note)
            self.findings[-1].fix_at = self.last_include
        # one real-time hint per file is plenty
        seen = False
        kept = []
        for f in self.findings:
            if f.rule == "QNX-N022":
                if seen:
                    continue
                seen = True
            kept.append(f)
        self.findings = kept
        return self

    def _directive(self, d, arg, ln, stack, region, str_by_line):
        if d in ("if", "ifdef", "ifndef"):
            active, _, _ = region()
            text = arg if d == "if" else f"{d} {arg}"
            v = qnx_value(d, arg)
            fr = _Frame(line=ln, current=v if active else False, feature=bool(_FEATURE.search(arg)))
            fr.conds.append(text)
            fr.values.append(v)
            fr.texts.append(text)
            fr.lines.append(ln)
            fr.parent_active = active
            stack.append(fr)
        elif d in ("elif", "elifdef", "elifndef"):
            if not stack:
                return
            fr = stack[-1]
            dd = {"elif": "if", "elifdef": "ifdef", "elifndef": "ifndef"}[d]
            v = qnx_value(dd, arg)
            fr.conds.append(arg)
            fr.values.append(v)
            fr.texts.append(arg)
            fr.bodies.append([])
            fr.lines.append(ln)
            fr.feature = bool(_FEATURE.search(arg))
            if not getattr(fr, "parent_active", True):
                fr.current = False
            elif any(x is True for x in fr.values[:-1]):
                fr.current = False
            elif all(x is False for x in fr.values[:-1]):
                fr.current = v
            else:
                fr.current = None if v is not False else False
        elif d == "else":
            if not stack:
                return
            fr = stack[-1]
            fr.has_else = True
            fr.else_line = ln
            fr.bodies.append([])
            fr.lines.append(ln)
            fr.feature = any(_FEATURE.search(t) for t in fr.texts)
            if not getattr(fr, "parent_active", True):
                fr.current = False
            elif any(x is True for x in fr.values):
                fr.current = False
            elif all(x is False for x in fr.values):
                fr.current = True
            else:
                fr.current = None
        elif d == "endif":
            if stack:
                fr = stack.pop()
                self._close_chain(fr, ln)
                if stack:
                    stack[-1].bodies[-1].append('\n'.join('\n'.join(b) for b in fr.bodies))
        elif d == "error":
            if stack and stack[-1].has_else:
                stack[-1].else_error = True
        elif d in ("include", "include_next", "import"):
            m = _INCLUDE.match(arg)
            if not m:
                return
            hdr = m.group(1).strip()
            self.includes.add(hdr)
            self.last_include = ln
            active, unc, feat = region()
            if not active or not arg.startswith("<"):
                return
            if hdr in self.project_headers:
                return
            for rule in kb.RULES:
                for h in rule.headers:
                    if hdr == h or (h.endswith("/") and hdr.startswith(h)):
                        sev, note = self._grade(rule, unc, feat)
                        self._emit(rule, ln, hdr, sev, note)
                        break

    def _close_chain(self, fr: _Frame, end_ln=0):
        if not getattr(fr, "parent_active", True):
            return
        chain = " ".join(fr.conds)
        if not mentions_qnx(chain):
            for idx, (cond, val) in enumerate(zip(fr.conds, fr.values)):
                bsd = {n for n in re.findall(r"[A-Za-z_]\w*", cond) if n in _BSD or family_of(n) in BSD_FAMILIES - {"apple"}}
                if bsd and val is not None and _NET.search('\n'.join(fr.bodies[idx])):
                    self._emit(kb.BSD_NET, fr.lines[idx], ", ".join(sorted(bsd)),
                               note="QNX takes this branch" if val else "QNX skips this branch")
                    nxt = fr.lines[idx + 1] if idx + 1 < len(fr.lines) else end_ln
                    if self.findings and self.findings[-1].rule == kb.BSD_NET.id:
                        self.findings[-1].end = nxt
                        self.findings[-1].anchors = (fr.lines[idx], nxt)
                    break
        fams = os_families(chain)
        if not fams or mentions_qnx(chain):
            return
        if any(v is None for v in fr.values) or any(v is True for v in fr.values):
            return
        n0 = len(self.findings)
        # QNX takes none of the #if/#elif branches
        if fr.has_else and fr.else_error:
            self._emit(kb.PLATFORM_ERROR, fr.line, ", ".join(sorted(fams)),
                       note=f"#else at line {fr.else_line} is an #error")
        elif fr.has_else:
            if len(fams) >= 2:
                self._emit(kb.PLATFORM_FALLBACK, fr.line, ", ".join(sorted(fams)))
        elif len(fams) >= 2 and len(fr.conds) >= 2:
            self._emit(kb.PLATFORM_HOLE, fr.line, ", ".join(sorted(fams)))
        elif len(fr.conds) == 1 and len(fams & kb.POSIX_FAMILIES) >= 2 and "win" not in fams:
            self._emit(kb.PLATFORM_ALLOWLIST, fr.line, ", ".join(sorted(fams)))
        for f in self.findings[n0:]:
            f.end = end_ln
            f.anchors = tuple(fr.lines) + (end_ln,)

    def _grade(self, rule, unc, feat):
        if feat and rule.feature_gated_ok and rule.severity != kb.INFO:
            return kb.INFO, "feature-gated: make sure the build does not enable it for QNX"
        return rule.severity, ""

    def _line(self, code, ln, unc, feat, in_loop, late):
        for rule in kb.RULES:
            if rule.calls:
                for name in rule.calls:
                    if name not in code:
                        continue
                    for m in re.finditer(r"(?<![\w$])" + re.escape(name) + r"\s*\(", code):
                        before = code[:m.start()].rstrip()
                        if before.endswith(".") or before.endswith("->"):
                            continue
                        if before.endswith("::"):
                            q = re.search(r"(\w*)\s*::$", before)
                            if q and q.group(1) not in ("", "std", "this_thread"):
                                continue
                        prev = re.search(r"([\w*&]+)\s*$", before)
                        if prev and prev.group(1) not in _KEYWORDS_BEFORE_CALL and not before.endswith(("=", "(", ",")):
                            # looks like a declaration/definition: `int sysinfo(`
                            if re.match(r"[A-Za-z_]\w*$", prev.group(1)) or (
                                    re.match(r"\*+$", prev.group(1)) and re.search(r"[A-Za-z_]\w*\s*\*+\s*$", before)):
                                self.decls.add(name)
                                continue
                        if name in self.project_decls:
                            continue
                        self.calls_seen.setdefault(name, ln)
                        if rule.id == "QNX-N022" and not in_loop:
                            continue
                        sev, note = self._grade(rule, unc, feat)
                        if rule.id in LATE:
                            late.append((rule, ln, name, sev, note))
                        else:
                            self._emit(rule, ln, name + "()", sev, note)
                        break
            if rule.tokens:
                for tok in rule.tokens:
                    if tok in code and re.search(r"(?<![\w$])" + re.escape(tok).replace(r"\ ", r"\s+") + r"(?![\w$])", code):
                        sev, note = self._grade(rule, unc, feat)
                        if rule.id in LATE:
                            late.append((rule, ln, tok, sev, note))
                        else:
                            self._emit(rule, ln, tok, sev, note)
                        break
        for name in kb.SOCKET_CALLS:
            if name not in code:
                continue
            for m in re.finditer(r"(?<![\w$])" + name + r"\s*\(", code):
                before = code[:m.start()].rstrip()
                if before.endswith((".", "->")) or re.search(r"\w\s*::$", before):
                    continue
                prev = re.search(r"([A-Za-z_]\w*)\s*$", before)
                if prev and prev.group(1) not in _KEYWORDS_BEFORE_CALL:
                    continue   # declaration such as `int socket(`
                self.calls_seen.setdefault(name, ln)
                break

    def _string(self, s, ln, feat):
        for rule in kb.RULES:
            for p in rule.paths:
                if "%d" in p:
                    hit = s.startswith("/proc/%d/") or s.startswith("/proc/%u/") or s.startswith("/proc/%i/")
                else:
                    hit = s.startswith(p) and (p.endswith("/") or len(s) == len(p) or not (s[len(p)].isalnum() or s[len(p)] == "_"))
                if hit:
                    sev, note = self._grade(rule, False, feat)
                    self._emit(rule, ln, '"' + s[:60] + '"', sev, note)
                    return


def collect_decls(src: str):
    """Names of functions a project declares itself (shims) - used to avoid
    flagging calls into the project's own eventfd()/sysinfo() replacements."""
    code, _ = strip_source(src)
    names = set()
    wanted = {c for r in kb.RULES for c in r.calls}
    for m in re.finditer(r"(?m)^[ \t]*(?:static\s+|inline\s+|extern\s+|__\w+\s+)*([A-Za-z_][\w:<>]*)[\s*&]+(\w+)\s*\(", code):
        if m.group(2) in wanted and m.group(1) not in _KEYWORDS_BEFORE_CALL:
            names.add(m.group(2))
    for m in re.finditer(r"#\s*define\s+(\w+)\s*\(", code):
        if m.group(1) in wanted:
            names.add(m.group(1))
    return names
