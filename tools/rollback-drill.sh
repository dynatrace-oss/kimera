#!/usr/bin/env bash
# Rollback drill: run the baseline fixtures against the pre-operator release.
# Usage: bash tools/rollback-drill.sh [--plan]
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd -P)
tag=rollback/pre-operator-release
baseline_ref=rollback/cli-baseline
workdir=

die() { printf '%s\n' "$*" >&2; exit 1; }

plan() {
    local commit
    commit=$(git -C "$root" rev-parse --verify --quiet "$tag^{commit}") || die "Missing tag $tag"
    printf 'Tag: %s\n' "$tag"
    printf 'Commit: %s\n' "$commit"
    cat <<EOF
Steps:
1. Add a temporary worktree at $tag (under ROLLBACK_DRILL_DIR, default: mktemp -d).
2. Overlay tests/baseline from $baseline_ref, the fixtures as frozen at their introduction.
3. Run uv sync, then uv run pytest tests/baseline in the worktree.
4. Remove the temporary worktree on exit.
EOF
}

cleanup() {
    # Worktree add may fail before registering, so the remove result is not checked.
    git -C "$root" worktree remove --force "$workdir" >/dev/null 2>&1 || true
    rm -rf "$workdir"
}

case ${1:-} in
--plan)
    plan
    exit 0
    ;;
'') ;;
*) die "Usage: $0 [--plan]" ;;
esac

if [[ -n ${ROLLBACK_DRILL_DIR:-} ]]; then
    mkdir -p "$ROLLBACK_DRILL_DIR"
    workdir=$(mktemp -d "$ROLLBACK_DRILL_DIR/rollback-drill.XXXXXX")
else
    workdir=$(mktemp -d)
fi
trap cleanup EXIT

git -C "$root" worktree add --detach --quiet "$workdir" "$tag"
git -C "$workdir" checkout "$baseline_ref" -- tests/baseline
(cd "$workdir" && uv sync && uv run pytest tests/baseline)
printf 'Rollback drill passed against %s\n' "$tag"
