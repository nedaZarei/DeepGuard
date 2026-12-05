#!/usr/bin/env python3
"""
Run CodeQL on the RealVuln Python repos and write Semgrep-format results the
RealVuln scorer reads, to $RV/scan-results/<repo>/codeql/results.json.

Uses the python-security-extended suite of codeql/python-queries at the version
matching the installed CLI. Each alert keeps only its rule's first CWE tag: the
scorer counts every listed CWE as a separate finding, and CodeQL rules list up to
five. Committed virtualenvs are excluded, as for Bandit and DeepGuard.

Usage: RV=/path/to/Real-Vuln-Benchmark python3 scripts/realvuln_codeql.py [repo ...]
Databases and SARIF go to $CODEQL_WORK (default ~/Documents/university/deepguard-runs/codeql).
"""
import glob
import json
import os
import re
import subprocess
import sys

RV = os.environ.get("RV") or sys.exit("set RV to the Real-Vuln-Benchmark checkout")
WORK = os.environ.get("CODEQL_WORK", os.path.expanduser("~/Documents/university/deepguard-runs/codeql"))
SUITE = "codeql/python-queries@1.8.7:codeql-suites/python-security-extended.qls"
# The Python extractor reads path filters from this variable.
ENV = dict(os.environ, LGTM_INDEX_FILTERS="exclude:**/.venv/**\nexclude:**/venv/**")
SEVERITY_MAP = {"error": "ERROR", "warning": "WARNING", "note": "INFO"}


def python_repos() -> list[str]:
    out = []
    for p in sorted(glob.glob(f"{RV}/ground-truth/realvuln-*/ground-truth.json")):
        if json.load(open(p)).get("language") == "python":
            out.append(p.split("/")[-2])
    return out


def first_cwe(rule: dict) -> list[str]:
    for tag in rule.get("properties", {}).get("tags", []):
        m = re.fullmatch(r"external/cwe/cwe-0*(\d+)", tag)
        if m:
            return [f"CWE-{m.group(1)}"]
    return []


def convert(sarif: dict) -> dict:
    results = []
    for run in sarif.get("runs", []):
        rules = {r["id"]: r for r in run["tool"]["driver"].get("rules", [])}
        for res in run.get("results", []):
            loc = res["locations"][0]["physicalLocation"]
            line = loc.get("region", {}).get("startLine", 1)
            rule = rules.get(res["ruleId"], {})
            results.append({
                "check_id": f"codeql.{res['ruleId']}",
                "path": loc["artifactLocation"]["uri"],
                "start": {"line": line, "col": 1},
                "end": {"line": line, "col": 1},
                "extra": {
                    "message": res.get("message", {}).get("text", ""),
                    "severity": SEVERITY_MAP.get(res.get("level", "warning"), "WARNING"),
                    "metadata": {"cwe": first_cwe(rule),
                                 "security_severity": rule.get("properties", {}).get("security-severity")},
                },
            })
    return {"results": results, "errors": [], "version": "codeql"}


def main() -> int:
    print(subprocess.run(["codeql", "version"], capture_output=True, text=True).stdout.split("\n")[0])
    os.makedirs(WORK, exist_ok=True)
    for repo in sys.argv[1:] or python_repos():
        root = f"{RV}/repos/{repo}"
        if not os.path.isdir(root):
            print(f"skip {repo} (not cloned)")
            continue
        db, sarif = f"{WORK}/db/{repo}", f"{WORK}/sarif/{repo}.sarif"
        os.makedirs(os.path.dirname(sarif), exist_ok=True)
        os.makedirs(os.path.dirname(db), exist_ok=True)
        for cmd in (["codeql", "database", "create", db, "--language=python", f"--source-root={root}",
                     "--overwrite", "--threads=0"],
                    ["codeql", "database", "analyze", db, SUITE, "--format=sarif-latest",
                     f"--output={sarif}", "--threads=0"]):
            proc = subprocess.run(cmd, capture_output=True, text=True, env=ENV)
            if proc.returncode != 0:
                print(f"{repo}: {cmd[1]} {cmd[2]} failed: {proc.stderr.strip()[-300:]}")
                return 1
        out = convert(json.load(open(sarif)))
        dst = f"{RV}/scan-results/{repo}/codeql"
        os.makedirs(dst, exist_ok=True)
        json.dump(out, open(f"{dst}/results.json", "w"), indent=2)
        print(f"{repo}: {len(out['results'])} alerts")
    return 0


if __name__ == "__main__":
    sys.exit(main())
