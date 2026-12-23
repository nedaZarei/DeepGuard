#!/usr/bin/env bash
# Run DeepGuard on the RealVuln human-authored corpus (26 Python repos) and score it.
#
# Prereqs:
#   git clone https://github.com/kolega-ai/Real-Vuln-Benchmark.git $RV && cd $RV && pip install -e .
#   ls ground-truth | grep '^realvuln-' | xargs python3 clone_repos.py --repo
#   CGO_ENABLED=1 go build -o deepguard ./cmd/deepguard
#
# Model: any OpenAI-compatible endpoint. Free options:
#   Local (Ollama, no account):
#     ollama serve && ollama pull qwen2.5-coder:7b
#     export DEEPGUARD_OPENAI_BASE_URL=http://localhost:11434/v1
#     export DEEPGUARD_OPENAI_API_KEY=ollama
#     export DEEPGUARD_OPENAI_MODEL=qwen2.5-coder:7b
#   Groq free tier (needs a key from console.groq.com):
#     export DEEPGUARD_OPENAI_BASE_URL=https://api.groq.com/openai/v1
#     export DEEPGUARD_OPENAI_API_KEY=<groq key>
#     export DEEPGUARD_OPENAI_MODEL=llama-3.3-70b-versatile
# Open-weight model names are tracked at $0 cost, so the budget cap never trips.
#
# Usage: RV=/path/to/Real-Vuln-Benchmark SLUG=deepguard-qwen7b ./scripts/realvuln_run.sh [repo ...]
#   Resumable: repos that already have a report under reports/realvuln/$SLUG/ are
#   skipped (FORCE=1 re-scans). LANGS=js,ts for the JavaScript/TypeScript repos.
#   GT_DIR=ground-truth-inscope  -> score only the 9 classes DeepGuard covers
#                                   (create it with scripts/realvuln_baselines.py)
#   NO_SCORE=1                     -> scan and convert only (keeps a test set unscored)
set -euo pipefail
RV="${RV:?set RV to the Real-Vuln-Benchmark checkout}"
SLUG="${SLUG:-deepguard}"
BUDGET="${DEEPGUARD_BUDGET_CAP:-10}"
GT_DIR="${GT_DIR:-ground-truth}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/reports/realvuln/$SLUG"; mkdir -p "$OUT"

REPOS=("$@")
[ ${#REPOS[@]} -eq 0 ] && REPOS=($(ls "$RV/ground-truth" | grep '^realvuln-'))

for repo in "${REPOS[@]}"; do
  src="$RV/repos/$repo"
  [ -d "$src" ] || { echo "skip $repo (not cloned)"; continue; }
  scan_out="$OUT/$repo"; mkdir -p "$scan_out"
  report="$(ls -t "$scan_out"/scan-*.json 2>/dev/null | head -1 || true)"
  if [ -n "$report" ] && [ "${FORCE:-0}" != "1" ]; then
    echo "=== $repo === (report exists, skipping scan; FORCE=1 to redo)"
  else
    echo "=== $repo ==="
    DEEPGUARD_BUDGET_CAP="$BUDGET" "$ROOT/deepguard" scan --path "$src" --languages "${LANGS:-python}" --output "$scan_out" \
      2>&1 | grep -E "Extracted|Findings:|Cost:|Duration:|ERR|line snapping" || true
    report="$(ls -t "$scan_out"/scan-*.json 2>/dev/null | head -1 || true)"
  fi
  [ -n "$report" ] || { echo "no report for $repo"; continue; }
  if python3 -c 'import json,sys; a=json.load(open(sys.argv[1]))["scan_metadata"].get("analysis") or {}; sys.exit(0 if a.get("attempted") and a.get("failed")==a.get("attempted") else 1)' "$report"; then
    mv "$report" "$report.failed"
    echo "every model call failed for $repo (is the model server up?); report moved to $report.failed"
    exit 1
  fi
  if ! python3 "$ROOT/scripts/realvuln_adapter.py" "$report" "$src" "$RV/scan-results/$repo/$SLUG/results.json"; then
    echo "  ADAPTER FAILED for $repo - skipping, continuing batch"
    continue
  fi
  [ "${NO_SCORE:-0}" = 1 ] || (cd "$RV" && python3 score.py --repo "$repo" --scanner "$SLUG" --gt-dir "$GT_DIR" | grep -E "^$SLUG" || true)
done
[ "${NO_SCORE:-0}" = 1 ] && exit 0

echo; echo "Aggregate (micro) over scored repos:"
python3 - "$RV" "$SLUG" "$GT_DIR" <<'PY'
import sys, glob, json
rv, slug, gtdir = sys.argv[1:4]
sys.path.insert(0, rv)
from parsers import get_parser
from scorer.matcher import load_ground_truth, match_findings
from scorer.metrics import compute_scorecard
fam = json.load(open(f"{rv}/config/cwe-families.json"))
tp = fp = fn = tn = 0; n = 0
for res in sorted(glob.glob(f"{rv}/scan-results/realvuln-*/{slug}/results.json")):
    repo = res.split("/")[-3]
    gt = load_ground_truth(f"{rv}/{gtdir}/{repo}/ground-truth.json")
    findings = get_parser(slug).parse(res)
    if gtdir.endswith("ground-truth-inscope"):
        import os
        cw = set(json.load(open(f"{rv}/{gtdir}/in-scope-cwes.json")))
        findings = [x for x in findings if x.cwe in cw]
    card = compute_scorecard(repo, slug, "", match_findings(findings, gt), fam)
    tp += card.tp; fp += card.fp; fn += card.fn; tn += card.tn; n += 1
p = tp/(tp+fp) if tp+fp else 0; r = tp/(tp+fn) if tp+fn else 0
f1 = 2*p*r/(p+r) if p+r else 0; f2 = 5*p*r/(4*p+r) if p+r else 0
print(f"repos={n} TP={tp} FP={fp} FN={fn} TN={tn}  Prec={p:.3f} Rec={r:.3f} F1={f1:.3f} F2={f2*100:.1f}")
PY
