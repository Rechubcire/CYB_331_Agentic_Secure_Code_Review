#!/usr/bin/env bash
# Build the agents' working copy of Juice Shop (design doc Section 8.1).
#
#   scripts/make_work_copy.sh            create work/juice-shop (refuses if it exists)
#   scripts/make_work_copy.sh --fresh    delete and recreate it
#   scripts/make_work_copy.sh --no-install   skip npm install (git setup only)
#
# Copies target/juice-shop to work/juice-shop, makes a LOCAL git there
# (main = baseline, hardened = verified fixes; never pushed anywhere), then runs
# npm install, whose postinstall builds the frontend and the server.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

SOURCE="$ROOT/target/juice-shop"
WORK="$ROOT/work/juice-shop"
LOG="$ROOT/work/npm-install.log"

fresh=0
install=1
for arg in "$@"; do
    case "$arg" in
        --fresh) fresh=1 ;;
        --no-install) install=0 ;;
        *) echo "usage: $0 [--fresh] [--no-install]" >&2; exit 2 ;;
    esac
done

if [[ ! -d "$SOURCE" ]]; then
    echo "Error: Original Juice Shop source not found."
    exit 1
fi

if (( install )); then
    node_major="$(node --version 2>/dev/null | sed -E 's/^v([0-9]+).*/\1/' || true)"
    if [[ -z "$node_major" || "$node_major" -lt 22 || "$node_major" -gt 26 ]]; then
        echo "Error: Juice Shop v20.4.0 needs node 22-26 (found: $(node --version 2>/dev/null || echo none)). Try: nvm install 22" >&2
        exit 1
    fi
fi

if ! git -C "$ROOT" check-ignore -q work/; then
    echo "Error: work/ is not gitignored in this repo; refusing to create the work copy." >&2
    exit 1
fi

if [[ -e "$WORK" ]]; then
    if (( fresh )); then
        echo "Removing existing work copy ..."
        rm -rf "$WORK"
    else
        echo "Working copy already exists. No changes made. (Use --fresh to recreate it.)"
        exit 1
    fi
fi

mkdir -p "$ROOT/work"
cp -a "$SOURCE" "$WORK"

cd "$WORK"

git init -q -b main
git config user.name "remediation-agent"
git config user.email "remediation-agent@cyb331.local"

git add -A
git commit -qm "baseline v20.4.0"
git switch -q -c hardened

if (( install )); then
    echo "npm install (also builds frontend and server; can take 10+ minutes), log: $LOG"
    if ! npm install > "$LOG" 2>&1; then
        echo "Error: npm install failed. Last lines of $LOG:" >&2
        tail -n 40 "$LOG" >&2
        exit 1
    fi
    if [[ ! -f "$WORK/build/app.js" ]]; then
        echo "npm install did not build the server; running npm run build:server" | tee -a "$LOG"
        npm run build:server >> "$LOG" 2>&1
    fi
    # install/build must not leave tracked files changed on hardened
    if [[ -n "$(git status --porcelain --untracked-files=no)" ]]; then
        git commit -qam "Files changed by npm install"
        git branch -f main hardened
    fi
fi

echo "Working copy created successfully on branch hardened."
