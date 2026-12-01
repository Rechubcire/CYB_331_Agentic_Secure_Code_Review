#!/usr/bin/env bash
# Get the lab back to a clean starting point before a run (design doc Section 8.4).
#
#   scripts/reset_run.sh           stop :3001, restart :3000, put hardened back to the
#                                  baseline (drops earlier verified fixes and fix/* branches
#                                  in work/juice-shop's LOCAL git) and rebuild it
#   scripts/reset_run.sh --fresh   same, but recreate work/juice-shop from scratch
#                                  (make_work_copy.sh --fresh: npm install, slow)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$ROOT/work/juice-shop"

fresh=0
[[ "${1:-}" == "--fresh" ]] && fresh=1

# 1. stop anything listening on :3001 (the patched copy from an earlier run)
pids=""
if command -v lsof > /dev/null; then
    pids="$(lsof -t -iTCP:3001 -sTCP:LISTEN 2>/dev/null || true)"
elif command -v fuser > /dev/null; then
    pids="$(fuser 3001/tcp 2>/dev/null || true)"
fi
if [[ -n "$pids" ]]; then
    echo "stopping :3001 (pid $pids)"
    kill $pids 2>/dev/null || true
    sleep 3
    kill -9 $pids 2>/dev/null || true
fi

# 2. clean scoreboard on the original
"$ROOT/scripts/start_original.sh"
docker restart juice-shop > /dev/null
echo "restarted the original on :3000"

# 3. work copy back to baseline
if (( fresh )) || [[ ! -d "$WORK/.git" ]]; then
    "$ROOT/scripts/make_work_copy.sh" --fresh
else
    cd "$WORK"
    git checkout -q -- .
    git switch -q hardened
    git reset -q --hard main
    for b in $(git for-each-ref --format='%(refname:short)' 'refs/heads/fix/'); do
        git branch -q -D "$b"
    done
    echo "rebuilding the baseline (server, then frontend; several minutes) ..."
    npm run build:server > "$ROOT/work/rebuild.log" 2>&1
    npm run build:frontend >> "$ROOT/work/rebuild.log" 2>&1
fi

echo "ready: .venv/bin/python -m controller --model dev"
