#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

SOURCE="$ROOT/target/juice-shop"
WORK="$ROOT/work/juice-shop"

if [[ ! -d "$SOURCE" ]]; then
    echo "Error: Original Juice Shop source not found."
    exit 1
fi

if [[ -e "$WORK" ]]; then
    echo "Working copy already exists. No changes made."
    exit 1
fi

mkdir -p "$ROOT/work"
cp -a "$SOURCE" "$WORK"

cd "$WORK"

git init -b main
git config user.name "remediation-agent"
git config user.email "remediation-agent@cyb331.local"

git add -A
git commit -qm "baseline v20.4.0"
git switch -c hardened

echo "Working copy created successfully."
