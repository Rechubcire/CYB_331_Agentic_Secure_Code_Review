#!/usr/bin/env bash
# Export the verified fixes of a run as patch files (design doc Section 8.3).
#
#   scripts/export_patches.sh <run_id>
#
# Writes results/<run_id>/NNNN-*.patch (git format-patch main..hardened in
# work/juice-shop, one file per fix commit) and results/<run_id>/PATCHES.md with
# one row per patch: file | finding | files changed. Warns if a patch touches a
# path outside PATCH_DIRS. Reads the work copy's local git only; pushes nothing.
set -euo pipefail

run_id="${1:-}"
if [[ ! "$run_id" =~ ^[A-Za-z0-9._:-]+$ ]]; then
    echo "usage: $0 <run_id>   (letters, digits, . _ : - only)" >&2
    exit 2
fi

root="$(cd "$(dirname "$0")/.." && pwd)"
work="${JUICE_WORK_DIR:-$root/work/juice-shop}"
out="${RESULTS_DIR:-$root/results}/$run_id"
mkdir -p "$out"

g() { git -C "$work" "$@"; }

allowed_path() {
    local p="$1"
    case "$p" in
        test/*|*/test/*|data/*|*.spec.ts|lib/challengeUtils.ts|routes/verify.ts|package.json|*/package.json|package-lock.json|*/package-lock.json)
            return 1 ;;
        routes/*|lib/*|models/*|server.ts|frontend/src/app/*)
            return 0 ;;
    esac
    return 1
}

if [ -z "$(g rev-list main..hardened)" ]; then
    echo "no verified fixes in this run" > "$out/PATCHES.md"
    echo "no verified fixes in this run"
    exit 0
fi

rm -f "$out"/*.patch
g format-patch --quiet main..hardened -o "$out"

warnings=0
{
    echo "# Verified patches for run $run_id"
    echo
    echo "Generated from work/juice-shop: \`git format-patch main..hardened\`."
    echo
    echo "| Patch | Finding | Files changed |"
    echo "|---|---|---|"
    for patch in "$out"/*.patch; do
        name="$(basename "$patch")"
        subject="$(grep -m1 '^Subject: ' "$patch" | sed -E 's/^Subject: (\[PATCH[^]]*\] )?//')"
        finding="${subject%%:*}"
        files="$(grep '^diff --git a/' "$patch" | sed -E 's#^diff --git a/([^ ]+) b/.*#\1#' | sort -u)"
        list=""
        while IFS= read -r f; do
            [ -z "$f" ] && continue
            mark=""
            if ! allowed_path "$f"; then
                mark=" (OUTSIDE PATCH_DIRS)"
                echo "warning: $name touches $f, outside PATCH_DIRS" >&2
                warnings=$((warnings + 1))
            fi
            list="${list:+$list, }\`$f\`$mark"
        done <<< "$files"
        echo "| $name | $finding | $list |"
    done
} > "$out/PATCHES.md"

count="$(ls "$out"/*.patch | wc -l | tr -d ' ')"
echo "exported $count patch(es) to $out"
if [ "$warnings" -gt 0 ]; then
    echo "$warnings path warning(s); see PATCHES.md" >&2
fi
