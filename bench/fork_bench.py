"""Benchmark portolan against the real QNX ports.

For each fork in github.com/qnx-ports we take the upstream tree *before* the
QNX engineers touched it, run portolan on it, and compare the findings with
the lines the QNX port actually changed (git diff from that base to the QNX
branch, restricted to the files the QNX commits touched).

    python bench/fork_bench.py --repos libyaml,cJSON --work /tmp/bench --out results.json

Metrics (C/C++ files only):
  file recall     files the port changed that portolan flagged (error/warning)
  file precision  files portolan flagged that the port actually changed
  hunk recall     changed hunks with a finding within +-3 lines
  line precision  findings (error/warning) that sit within +-3 lines of a change
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tarfile
import io

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from portolan.project import scan  # noqa: E402

CPATHS = ["*.c", "*.h", "*.cc", "*.cpp", "*.cxx", "*.hpp", "*.hh", "*.hxx", "*.inl", "*.ipp"]
QNX_RE = r"__QNX|QNXNTO|_QNX_SOURCE|defined\(QNX\)|\bQNX\b"


def git(repo, *args, check=True):
    r = subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True, encoding="utf-8",
                       errors="replace")
    if check and r.returncode:
        raise RuntimeError(f"git {' '.join(args)}: {r.stderr.strip()[:300]}")
    return r.stdout


def hunks_of(diff_text):
    """file -> list of (start, end, added_lines, removed_lines) in old-file coordinates (-U0 diff)."""
    out, cur, h = {}, None, None
    for line in diff_text.splitlines():
        if line.startswith("--- "):
            cur = line[6:] if line.startswith("--- a/") else None
            h = None
        elif line.startswith("+++ "):
            continue
        elif line.startswith("@@") and cur:
            m = re.match(r"@@ -(\d+)(?:,(\d+))? \+", line)
            s, n = int(m.group(1)), int(m.group(2) if m.group(2) is not None else 1)
            h = [s, s + max(n, 1) - 1 if n else s + 1, [], []]
            out.setdefault(cur, []).append(h)
        elif h is not None and line[:1] in "+-":
            (h[2] if line[0] == "+" else h[3]).append(line[1:])
    return out


TESTY = re.compile(r"(^|/)(tests?|testing|unittests?|gtest|examples?|benchmarks?|fuzz\w*)/|(_test|_unittest|test_)\w*\.", re.I)
PP_COND = re.compile(r"^\s*#\s*(if|ifdef|ifndef|elif|else|endif)\b")
PP_INC = re.compile(r"^\s*#\s*include\b")


def kind_of(path, added, removed):
    if TESTY.search(path):
        return "tests"
    lines = [l for l in added + removed if l.strip() and not l.strip().startswith(("//", "/*", "*"))]
    if lines and all(PP_INC.match(l) or PP_COND.match(l) for l in lines) and any(PP_INC.match(l) for l in lines):
        return "include"
    if any(PP_COND.match(l) and re.search(r"QNX|NTO", l) for l in added) and len(lines) <= 6:
        return "platform_switch"
    return "code"


def _spans(f):
    """Where a finding 'points': #if-chain findings point at their directive lines (not the whole body),
    include findings at the use and at the include block, everything else at its line."""
    if f.anchors:
        sp = [(x, x) for x in f.anchors]
    else:
        sp = [(f.line, f.line)]
    if f.fix_at:
        sp.append((f.fix_at, f.fix_at))
    return sp


def bench_repo(name, branch, work, since="2022-06-01"):
    repo = os.path.join(work, name + ".git")
    if not os.path.isdir(repo):
        subprocess.run(["git", "clone", "-q", "--bare", "--single-branch", "--branch", branch,
                        f"https://github.com/qnx-ports/{name}.git", repo], check=True)
    tip = f"refs/heads/{branch}"
    # QNX port commits: message or author mentions QNX (BlackBerry QNX engineers), and touches C/C++ files
    log = git(repo, "log", "--no-merges", "--first-parent", f"--since={since}", "--format=%H%x09%ae%x09%s", tip)
    commits = []
    for row in log.splitlines():
        h, ae, subj = (row.split("\t", 2) + ["", ""])[:3]
        if re.search(r"qnx", subj, re.I) or re.search(r"qnx|blackberry", ae, re.I):
            if git(repo, "show", "--format=", "--name-only", h, "--", *CPATHS).strip():
                commits.append(h)
    if not commits:
        return {"repo": name, "skipped": "no QNX commits in C/C++ files"}
    earliest = commits[-1]
    base = git(repo, "rev-parse", earliest + "^").strip()
    touched = set()
    for c in commits:
        touched |= {p for p in git(repo, "show", "--format=", "--name-only", c, "--", *CPATHS).split("\n") if p}
    diff = git(repo, "diff", "-U0", base, tip, "--", *sorted(touched))
    changed = {f: h for f, h in hunks_of(diff).items() if f in touched}
    dest = os.path.join(work, name + "_base")
    if not os.path.isdir(dest):
        os.makedirs(dest)
        data = subprocess.run(["git", "-C", repo, "archive", "--format=tar", base], capture_output=True, check=True).stdout
        with tarfile.open(fileobj=io.BytesIO(data)) as tf:
            tf.extractall(dest, filter="data") if sys.version_info >= (3, 12) else tf.extractall(dest)
    res = scan(dest)
    serious = [f for f in res.findings if f.severity in ("error", "warning")]
    flagged = {f.file for f in serious}
    t_files = {f for f in changed if os.path.isfile(os.path.join(dest, f))}
    hit_files = t_files & flagged

    def near(f):
        end = max(f.end or f.line, f.line)
        spans = _spans(f)
        return any(h[0] - 3 <= e and s <= h[1] + 3 for h in changed.get(f.file, ()) for s, e in spans)

    n_hunks = sum(len(changed[f]) for f in t_files)
    hunks_hit = 0
    kinds = {}
    for fpath in t_files:
        fl = [f for f in serious if f.file == fpath]
        for a, b, added, removed in changed[fpath]:
            hit = any(a - 3 <= e and s_ <= b + 3 for f in fl for s_, e in _spans(f))
            hunks_hit += hit
            k = kinds.setdefault(kind_of(fpath, added, removed), [0, 0])
            k[0] += 1
            k[1] += hit
    in_t = [f for f in serious if f.file in t_files]
    return {
        "repo": name, "branch": branch, "base": base[:12], "qnx_commits": len(commits),
        "files_scanned": res.files, "kloc": round(res.lines / 1000, 1),
        "changed_files": len(t_files), "flagged_files": len(flagged), "hit_files": len(hit_files),
        "hunks": n_hunks, "hunks_hit": hunks_hit, "hunk_kinds": kinds,
        "findings_serious": len(serious), "findings_in_changed_files": len(in_t),
        "findings_near_change": sum(1 for f in in_t if near(f)),
        "missed_files": sorted(t_files - flagged)[:20],
        "false_files": sorted(flagged - t_files)[:20],
        "rules_hit": sorted({f.rule for f in in_t if near(f)}),
        "findings": [dict(f.as_dict(), near_change=near(f), in_changed_file=f.file in t_files) for f in serious][:400],
    }


def summarize(rows):
    ok = [r for r in rows if "skipped" not in r and "error" not in r]
    tot = lambda k: sum(r[k] for r in ok)
    s = {"repos": len(ok), "kloc": round(sum(r["kloc"] for r in ok), 1),
         "changed_files": tot("changed_files"), "hit_files": tot("hit_files"), "flagged_files": tot("flagged_files"),
         "hunks": tot("hunks"), "hunks_hit": tot("hunks_hit"),
         "findings_serious": tot("findings_serious"), "findings_near_change": tot("findings_near_change")}
    kinds = {}
    for r in ok:
        for k, (n, h) in r.get("hunk_kinds", {}).items():
            kinds.setdefault(k, [0, 0])
            kinds[k][0] += n
            kinds[k][1] += h
    s["hunk_kinds"] = {k: {"hunks": n, "hit": h, "recall": round(h / n, 3) if n else None} for k, (n, h) in kinds.items()}
    s["repos_with_hit"] = sum(1 for r in ok if r["hunks_hit"] > 0)
    s["repos_with_changes"] = sum(1 for r in ok if r["hunks"] > 0)
    s["file_recall"] = round(s["hit_files"] / s["changed_files"], 3) if s["changed_files"] else None
    s["file_precision"] = round(s["hit_files"] / s["flagged_files"], 3) if s["flagged_files"] else None
    s["hunk_recall"] = round(s["hunks_hit"] / s["hunks"], 3) if s["hunks"] else None
    s["line_precision"] = round(s["findings_near_change"] / s["findings_serious"], 3) if s["findings_serious"] else None
    return s


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repos", required=True, help="name:branch,name:branch,...")
    ap.add_argument("--work", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    os.makedirs(a.work, exist_ok=True)
    rows = []
    for item in a.repos.split(","):
        name, branch = item.split(":", 1)
        try:
            row = bench_repo(name, branch, a.work)
        except Exception as e:  # keep going, report the failure
            row = {"repo": name, "error": str(e)[:300]}
        rows.append(row)
        brief = {k: row.get(k) for k in ("repo", "changed_files", "hit_files", "flagged_files", "hunks", "hunks_hit",
                                          "findings_serious", "findings_near_change", "skipped", "error")}
        print(json.dumps(brief), flush=True)
    out = {"summary": summarize(rows), "repos": rows}
    with open(a.out, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=1)
    print("SUMMARY", json.dumps(out["summary"]))


if __name__ == "__main__":
    main()
