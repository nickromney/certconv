# certconv agent guide

## Verify

- Setup: `make hooks` (installs lefthook). The pre-push hook runs `make check-local`, which runs `scripts/agent/check-local.sh`: bats hook tests, the pre-push gate, shellcheck, gofmt and `git diff --check`.
- The pre-push gate needs `go`, `uv` (runs `yamllint`), `govulncheck`, `golangci-lint`, `deadcode`, `shellcheck` and `bats`. A missing tool, or a vulnerability database that cannot be reached, fails the gate; it does not skip it.
- The gate refuses `LEFTHOOK=0`, `CERTCONV_SKIP_HOOKS=1` and nested runs. Verified by: `test/hooks/local_ci.bats`, which also proves each missing tool fails the gate.
- Focused checks: `make test` (race detector) and `make test-domain` (two named engine tests and the hook bats suite).
- `make check` runs fmt, vet, lint, deadcode, test and vuln. `fmt` rewrites source files, and `vuln` needs network access.
- `make build` writes `bin/certconv`.
- `make mutation` prints the mutation-testing plan for `internal/cert` and `internal/config`; `make mutation-execute` runs it with the pinned `gremlins` (one worker, a memory watchdog, and a private build cache deleted on exit; verified by `test/hooks/mutation_script.bats`) and fails on a surviving mutant that is not recorded, with its reason, in `scripts/mutation-equivalents.tsv`. It is not part of the pre-push gate.
- `test/arch/invariants_test.go` holds the checks behind the promises in `SECURITY.md` and `docs/INTERNALS.md` (no network, no key generation, no overwriting, layering). Each "Verified by" line in those files names its test; change the two together.
- To prove CLI or TUI behaviour in the real binary, use `skills/verify-certconv/SKILL.md`. It uses a sandbox HOME, generated fixture certs and a private tmux server. `make verify` runs the full cycle (`make verify-dry-run` previews it, `make verify-test` runs its BATS contract tests). The pre-push gate also shellchecks `skills/*/scripts` and runs `skills/verify-*/tests`.
