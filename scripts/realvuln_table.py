#!/usr/bin/env python3
"""
Paper table for RealVuln runs: per split, P/R/F1/F3, Youden's J with the FP traps as
negatives, and precision of each repo's top 5 findings by confidence, at several line
tolerances. --random adds a control that moves every finding to a random line of its
file (same file, same CWE): what the scorer credits for file and CWE alone.

F3 is RealVuln's primary metric; +-10 lines is its tolerance. Design repos only; the
test repos stay sealed.

Usage: RV=... python3 scripts/realvuln_table.py --slugs deepguard-qwen7b-judgeN-verify grep-sinks bandit [--tol 10 3 0] [--random]
"""
from __future__ import annotations

import argparse
import json
import os
import random
import sys
from dataclasses import replace

RV = os.environ.get("RV") or sys.exit("set RV to the Real-Vuln-Benchmark checkout")
sys.path.insert(0, RV)
import scorer.matcher as matcher  # noqa: E402
from parsers import get_parser  # noqa: E402

DEV8 = ["pythonssti", "intentionally-vulnerable-python-application", "insecure-web", "dsvw",
        "python-insecure-app", "vulnerable-api", "vulnerable-tornado-app", "damn-vulnerable-flask-application"]
VAL13 = ["vfapi", "python-app", "vulnerable-flask-app", "vampi", "flask-xss", "lets-be-bad-guys",
         "extremely-vulnerable-flask-app", "dvblab", "dvpwa", "dsvpwa", "owasp-web-playground", "threatbyte",
         "vulnerable-python-apps"]
SPLITS = {"DEV8": ["realvuln-" + r for r in DEV8], "VAL13": ["realvuln-" + r for r in VAL13]}
GT = f"{RV}/ground-truth-inscope"
INSCOPE = set(json.load(open(f"{GT}/in-scope-cwes.json")))


def load(slug: str, repo: str) -> tuple[list, list]:
    """Parsed in-scope findings, and their confidences in the same order."""
    path = f"{RV}/scan-results/{repo}/{slug}/results.json"
    if not os.path.exists(path):
        return [], []
    raw = json.load(open(path)).get("results", [])
    conf = {(r["path"], r["start"]["line"], (r["extra"]["metadata"].get("cwe") or [""])[0]):
            r["extra"]["metadata"].get("confidence") for r in raw}
    fs = [f for f in get_parser(slug).parse(path) if f.cwe in INSCOPE]
    return fs, [conf.get((f.file, f.line, f.cwe)) for f in fs]


def randomised(fs: list, repo: str, rng: random.Random) -> list:
    out = []
    for f in fs:
        try:
            n = sum(1 for _ in open(f"{RV}/repos/{repo}/{f.file}", errors="replace"))
        except OSError:
            continue
        out.append(replace(f, line=rng.randint(1, max(n, 1))))
    return out


def counts(fs: list, gt: dict) -> tuple[int, int, int, int]:
    tp = fp = fn = trap = 0
    for m in matcher.match_findings(fs, gt):
        tp += m.classification == "TP"
        fp += m.classification == "FP"
        fn += m.classification == "FN"
        trap += m.classification == "FP" and m.ground_truth_entry is not None
    return tp, fp, fn, trap


def row(slug: str, repos: list[str], rand: bool) -> str:
    rng = random.Random(0)
    tp = fp = fn = trap = traps = top_tp = top_n = 0
    ranked = True
    for repo in repos:
        gt = matcher.load_ground_truth(f"{GT}/{repo}/ground-truth.json")
        traps += sum(not e["is_vulnerable"] and not matcher.is_non_scoring(e) for e in gt["findings"])
        fs, conf = load(slug, repo)
        if rand:
            fs = randomised(fs, repo, rng)
        t, f, n, tr = counts(fs, gt)
        tp, fp, fn, trap = tp + t, fp + f, fn + n, trap + tr
        if rand or not all(isinstance(c, (int, float)) for c in conf):
            ranked = False
            continue
        top = [f for _, _, f in sorted(zip(conf, range(len(fs)), fs), key=lambda x: (-x[0], x[1]))[:5]]
        top_tp += counts(top, gt)[0]
        top_n += len(top)
    p = tp / (tp + fp) if tp + fp else 0
    r = tp / (tp + fn) if tp + fn else 0
    f1 = 2 * p * r / (p + r) if p + r else 0
    f3 = 10 * p * r / (9 * p + r) if p + r else 0
    j = r - (trap / traps if traps else 0)
    p5 = f"{top_tp / top_n:.3f}" if ranked and top_n else "-"
    return f"{tp:>5}{fp:>6}{fn:>5}{p:>7.3f}{r:>7.3f}{f1:>7.3f}{f3:>7.3f}{j:>8.3f}{p5:>7}"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--slugs", nargs="+", required=True)
    ap.add_argument("--tol", type=int, nargs="+", default=[10, 3, 0], help="line tolerance; RealVuln uses 10")
    ap.add_argument("--random", action="store_true", help="add the random-line control for each slug")
    args = ap.parse_args()
    for tol in args.tol:
        matcher.DEFAULT_LINE_TOLERANCE = tol
        for split, repos in SPLITS.items():
            print(f"\n{split}  tol=+-{tol}")
            print(f"{'scanner':<40}{'TP':>5}{'FP':>6}{'FN':>5}{'P':>7}{'R':>7}{'F1':>7}{'F3':>7}{'J':>8}{'P@5':>7}")
            for slug in args.slugs:
                print(f"{slug:<40}" + row(slug, repos, False))
                if args.random:
                    print(f"{'  random line':<40}" + row(slug, repos, True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
