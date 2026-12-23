#!/usr/bin/env python3
"""
Apply the sink gate (deepguard scan --sink-gate) to an existing RealVuln result: keep a Python
finding only if its CWE's grep pattern matches within 3 lines of it. Other files and CWEs pass
through, as in the Go gate. Lets a run made without the gate be scored with it.

Usage: RV=/path/to/Real-Vuln-Benchmark python3 scripts/realvuln_gate.py SRC_SLUG DST_SLUG repo [repo ...]
"""
import json
import os
import sys

from realvuln_grep import PATTERNS, RV

WINDOW = 3


def gate(results: list[dict], root: str) -> list[dict]:
    lines, out = {}, []
    for r in results:
        rx = PATTERNS.get((r["extra"]["metadata"].get("cwe") or [""])[0])
        path = os.path.join(root, r["path"])
        if rx is None or not path.endswith(".py") or not os.path.isfile(path):
            out.append(r)
            continue
        if path not in lines:
            lines[path] = open(path, errors="replace").read().splitlines()
        src, n = lines[path], r["start"]["line"]
        if any(rx.search(src[i]) for i in range(max(n - 1 - WINDOW, 0), min(n + WINDOW, len(src)))):
            out.append(r)
    return out


def main() -> int:
    src_slug, dst_slug, repos = sys.argv[1], sys.argv[2], sys.argv[3:]
    for repo in repos:
        src = f"{RV}/scan-results/{repo}/{src_slug}/results.json"
        if not os.path.exists(src):
            print(f"skip {repo} (no {src_slug} results)")
            continue
        data = json.load(open(src))
        kept = gate(data["results"], f"{RV}/repos/{repo}")
        os.makedirs(f"{RV}/scan-results/{repo}/{dst_slug}", exist_ok=True)
        json.dump(dict(data, results=kept), open(f"{RV}/scan-results/{repo}/{dst_slug}/results.json", "w"), indent=2)
        print(f"{repo}: kept {len(kept)} of {len(data['results'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
