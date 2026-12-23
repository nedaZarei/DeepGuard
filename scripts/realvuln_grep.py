#!/usr/bin/env python3
"""
Trivial baseline: one regex per DeepGuard type over every Python line, written in
Semgrep format to $RV/scan-results/<repo>/grep-sinks/results.json.

It shows what matching a dangerous call alone earns under the RealVuln scorer. The
patterns were written once, before scoring, and are frozen; do not tune them.
Files are the ones DeepGuard scans (its default exclusions plus committed venvs).

Usage: RV=/path/to/Real-Vuln-Benchmark python3 scripts/realvuln_grep.py repo [repo ...]
"""
import json
import os
import re
import sys

RV = os.environ.get("RV") or sys.exit("set RV to the Real-Vuln-Benchmark checkout")
SKIP_DIRS = {"node_modules", "vendor", ".git", "dist", "build", "__pycache__", ".deepguard", ".venv", "venv"}
SINKS = {
    "CWE-89": r"\.execute(many|script)?\(|\.raw\(|\btext\(|\.query\(",
    "CWE-79": r"render_template_string|Markup\(|mark_safe|\|\s*safe|make_response\(|return\s+f?['\"].*<|\.write\(|HTMLResponse",
    "CWE-78": r"os\.system|os\.popen|subprocess\.|shell\s*=\s*True|\beval\(|\bexec\(",
    "CWE-22": r"\bopen\(|send_file|send_from_directory|os\.path\.join|\.save\(",
    "CWE-918": r"requests\.(get|post|put|request|head)\(|urlopen\(|httpx\.|urllib\.request",
    "CWE-502": r"pickle\.loads?|yaml\.load\(|marshal\.loads|jsonpickle|shelve\.open|dill\.",
    "CWE-611": r"etree|minidom|lxml|XMLParser|parseString|xml\.sax|xml\.dom",
    "CWE-284": r"@\w*\.?route\(|@app\.(get|post|put|delete)\(|jwt\.decode|session\[",
    "CWE-327": r"md5|sha1|\bDES\b|\brandom\.|SECRET_KEY|ECB|password\s*=\s*['\"]",
}
PATTERNS = {cwe: re.compile(rx) for cwe, rx in SINKS.items()}


def scan(root: str) -> list[dict]:
    results = []
    for d, dirs, files in os.walk(root):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS)
        for name in sorted(files):
            if not name.endswith(".py"):
                continue
            path = os.path.join(d, name)
            rel = os.path.relpath(path, root).replace("\\", "/")
            for i, line in enumerate(open(path, errors="replace"), 1):
                for cwe, rx in PATTERNS.items():
                    if rx.search(line):
                        results.append({
                            "check_id": f"grep.{cwe}", "path": rel,
                            "start": {"line": i, "col": 1}, "end": {"line": i, "col": 1},
                            "extra": {"message": line.strip()[:200], "severity": "WARNING", "metadata": {"cwe": [cwe]}},
                        })
    return results


def main() -> int:
    for repo in sys.argv[1:]:
        root = f"{RV}/repos/{repo}"
        if not os.path.isdir(root):
            print(f"skip {repo} (not cloned)")
            continue
        dst = f"{RV}/scan-results/{repo}/grep-sinks"
        os.makedirs(dst, exist_ok=True)
        results = scan(root)
        json.dump({"results": results, "errors": [], "version": "grep-sinks"}, open(f"{dst}/results.json", "w"), indent=2)
        print(f"{repo}: {len(results)} findings")
    return 0


if __name__ == "__main__":
    sys.exit(main())
