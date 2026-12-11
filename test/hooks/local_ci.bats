#!/usr/bin/env bats

setup() {
  REPO="$(cd "$BATS_TEST_DIRNAME/../.." && pwd)"
  MOCK_BIN="$BATS_TEST_TMPDIR/bin"
  mkdir -p "$MOCK_BIN"
  for name in go uv golangci-lint deadcode; do
    printf '#!/usr/bin/env bash\nexit 0\n' > "$MOCK_BIN/$name"
    chmod +x "$MOCK_BIN/$name"
  done
  printf '#!/usr/bin/env bash\necho "fetching vulnerabilities: network is unreachable" >&2\nexit 1\n' > "$MOCK_BIN/govulncheck"
  chmod +x "$MOCK_BIN/govulncheck"
}

@test "local acceptance refuses an explicit skip" {
  run env CERTCONV_SKIP_HOOKS=1 bash "$REPO/scripts/hooks/run-local-ci.sh"
  [ "$status" -ne 0 ]
  [[ "$output" == *"refusing gate"* ]]
}

@test "local acceptance refuses recursion" {
  run env CERTCONV_SKIP_HOOKS=0 CERTCONV_LOCAL_CI_IN_PROGRESS=1 bash "$REPO/scripts/hooks/run-local-ci.sh"
  [ "$status" -ne 0 ]
  [[ "$output" == *"recursive local CI is not acceptance"* ]]
}

@test "unavailable vulnerability database cannot produce a passing gate" {
  run env PATH="$MOCK_BIN:$PATH" CERTCONV_SKIP_HOOKS=0 CERTCONV_LOCAL_CI_IN_PROGRESS=0 CERTCONV_PINNED_TOOLS=1 bash "$REPO/scripts/hooks/run-local-ci.sh"
  [ "$status" -ne 0 ]
  [[ "$output" == *"vulnerability database unavailable; acceptance is inconclusive"* ]]
}

# AGENTS.md: "The gate refuses LEFTHOOK=0, CERTCONV_SKIP_HOOKS=1 and nested runs."
# check-local.sh is what the pre-push hook and `make check-local` run, so the
# refusal has to happen there, before any check starts.
@test "the pre-push entry point refuses LEFTHOOK=0, a skip request and a nested run" {
  # No bats, go or shellcheck on PATH: if a refusal is ever lost, the gate
  # stops at its first check here and cannot start this suite again.
  BASE_BIN="$BATS_TEST_TMPDIR/base"
  mkdir -p "$BASE_BIN"
  for name in cat dirname mktemp rm; do
    ln -s "$(command -v "$name")" "$BASE_BIN/$name"
  done
  BASH_BIN="$(command -v bash)"
  for disabled in LEFTHOOK=0 CERTCONV_SKIP_HOOKS=1 CERTCONV_LOCAL_CI_IN_PROGRESS=1; do
    run env -u LEFTHOOK -u CERTCONV_SKIP_HOOKS -u CERTCONV_LOCAL_CI_IN_PROGRESS PATH="$BASE_BIN" "$disabled" \
      "$BASH_BIN" "$REPO/scripts/agent/check-local.sh"
    [ "$status" -ne 0 ] || { echo "$disabled was accepted"; false; }
    [[ "$output" == *"Refusing disabled or recursive acceptance gate"* ]] || { echo "$disabled: $output"; false; }
  done
}

# AGENTS.md: "A missing tool ... fails the gate; it does not skip it."
@test "each missing gate tool fails the gate by name" {
  BASE_BIN="$BATS_TEST_TMPDIR/base"
  mkdir -p "$BASE_BIN"
  for name in cat dirname; do
    ln -s "$(command -v "$name")" "$BASE_BIN/$name"
  done
  BASH_BIN="$(command -v bash)"
  for missing in uv go govulncheck golangci-lint deadcode; do
    TOOLS="$BATS_TEST_TMPDIR/tools-$missing"
    mkdir -p "$TOOLS"
    for name in uv go govulncheck golangci-lint deadcode; do
      [ "$name" = "$missing" ] && continue
      printf '#!/bin/sh\nexit 0\n' > "$TOOLS/$name"
      chmod +x "$TOOLS/$name"
    done
    run env PATH="$TOOLS:$BASE_BIN" CERTCONV_SKIP_HOOKS=0 CERTCONV_LOCAL_CI_IN_PROGRESS=0 CERTCONV_PINNED_TOOLS=1 \
      "$BASH_BIN" "$REPO/scripts/hooks/run-local-ci.sh"
    [ "$status" -ne 0 ] || { echo "gate passed without $missing"; false; }
    [[ "$output" == *"FAIL $missing not found in PATH"* ]] || { echo "without $missing: $output"; false; }
    [[ "$output" != *"pre-push gate passed"* ]]
  done
}

@test "the gate fails when mise cannot supply the pinned tools" {
  BASE_BIN="$BATS_TEST_TMPDIR/base"
  mkdir -p "$BASE_BIN"
  for name in cat dirname; do
    ln -s "$(command -v "$name")" "$BASE_BIN/$name"
  done
  run env -u CERTCONV_PINNED_TOOLS PATH="$BASE_BIN" CERTCONV_SKIP_HOOKS=0 CERTCONV_LOCAL_CI_IN_PROGRESS=0 \
    "$(command -v bash)" "$REPO/scripts/hooks/run-local-ci.sh"
  [ "$status" -ne 0 ]
  [[ "$output" == *"mise not found"* ]]
}
