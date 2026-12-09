#!/usr/bin/env bash
# Fail when production code holds a function no command can reach.
# Tests do not count as callers: code only a test calls is dead, so delete it
# or move it into a _test.go file. Cross-package test seams are the one
# exception and must be named *ForTest.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."

if ! output="$(deadcode ./cmd/... ./internal/... 2>&1)"; then
  printf '%s\n' "${output}" >&2
  echo "FAIL deadcode could not analyse the module" >&2
  exit 1
fi

dead="$(grep -v 'ForTest$' <<<"${output}" || true)"
if [[ -n "${dead}" ]]; then
  printf '%s\n' "${dead}" >&2
  echo "FAIL unreachable production code (delete it, or move test-only helpers into _test.go)" >&2
  exit 1
fi
