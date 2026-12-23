#!/usr/bin/env bash
# Fails if a normal (non-dev) workspace build would enable vme-engine's
# test-keys feature.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2
tree="$(cargo tree --workspace -e normal,features -i vme-engine 2>&1)" || {
  echo "cargo tree failed:"; echo "$tree"; exit 2; }
if echo "$tree" | grep -q 'test-keys'; then
  echo "test-keys is enabled in a normal workspace build:"
  echo "$tree"
  exit 1
fi
echo "no test-keys in a normal workspace build"
