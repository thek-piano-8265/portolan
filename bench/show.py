"""Print a benchmark result file (from fork_bench.py) as a table.

    python bench/show.py bench/results/holdout.json [--color]
"""
import json
import sys

KIND_NAMES = {"include": "missing-include fixes", "platform_switch": "#if platform-switch fixes",
              "code": "other code changes", "tests": "test / example changes"}


def main():
    path = sys.argv[1]
    color = "--color" in sys.argv
    B, G, Y, D, R0 = ("\033[1m", "\033[32m", "\033[33m", "\033[2m", "\033[0m") if color else ("",) * 5
    data = json.load(open(path, encoding="utf-8"))
    rows = [r for r in data["repos"] if "base" in r and r["hunks"]]
    print(f"{B}portolan vs. the official QNX ports{R0} {D}({path.replace(chr(92), '/').split('/')[-1]}){R0}")
    print(f"{D}upstream tree before the QNX commits  ->  lines the QNX engineers changed afterwards{R0}")
    print()
    print(f"{B}{'repository':<24}{'kLOC':>7}{'files changed':>15}{'flagged':>9}{'hunks':>8}{'located':>9}{R0}")
    for r in sorted(rows, key=lambda r: -r["hunks_hit"]):
        hit = f"{G}{r['hunks_hit']:>9}{R0}" if r["hunks_hit"] else f"{D}{0:>9}{R0}"
        print(f"{r['repo']:<24}{r['kloc']:>7}{r['changed_files']:>15}{r['hit_files']:>9}{r['hunks']:>8}{hit}")
    s = data["summary"]
    print()
    print(f"{B}{s['repos_with_hit']} of {s['repos_with_changes']} ports{R0}: portolan pointed at a line the QNX "
          f"engineers had to change")
    for k in ("platform_switch", "include", "code", "tests"):
        v = s["hunk_kinds"].get(k)
        if v:
            print(f"  {KIND_NAMES[k]:<28}{v['hit']:>5} / {v['hunks']:<5} located  {Y}{v['recall']:.0%}{R0}")
    print(f"  files changed by the port and flagged: {s['hit_files']} / {s['changed_files']} "
          f"({s['file_recall']:.0%});  flagged files the port changed: {s['file_precision']:.0%}")


if __name__ == "__main__":
    main()
