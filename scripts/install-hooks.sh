#!/usr/bin/env bash
# install-hooks.sh — install the arx-core git hooks into .git/hooks/ of the
# current repo via relative symlinks.
#
# Usage:
#   bash scripts/install-hooks.sh
#
# Idempotent: re-running recreates the symlinks via 'ln -sf', so it is safe
# to call after pulling changes that touched scripts/hooks/*. Exits
# non-zero if .git/ is missing (not a git repository) or if the hook
# sources are absent.
#
# Mirrors arxsentinel's scripts/install-hooks.sh (same repo owner, same
# pattern) for consistency across the two repos.

set -euo pipefail

REPO_ROOT="$(git rev-parse --show-toplevel)"
HOOKS_DIR="$REPO_ROOT/.git/hooks"

install_hook() {
  local name="$1"
  local target="../../scripts/hooks/$name"
  local link="$HOOKS_DIR/$name"

  mkdir -p "$HOOKS_DIR"
  ln -sfn "$target" "$link"
  chmod +x "$link"

  echo "[install-hooks] linked $link -> $target"
}

for hook in pre-commit; do
  src="$REPO_ROOT/scripts/hooks/$hook"
  if [[ ! -f "$src" ]]; then
    echo "[install-hooks] ERROR: missing hook source: $src" >&2
    exit 1
  fi
done

install_hook pre-commit

echo "[install-hooks] OK (pre-commit installed)"
