#!/usr/bin/env bash
set -euo pipefail

# Mutation testing for the engine and config packages, driven by gremlins
# (pinned in mise.toml).
#
# Gremlins mutates a private copy of the module, so the working tree is never
# touched. Every mutant the tests reach must be killed. A mutant that cannot
# change observable behaviour is recorded in scripts/mutation-equivalents.tsv
# with the reason; a survivor that is not recorded there fails the run, and so
# does a recorded line that no longer matches a survivor.
#
# A run is kept from hurting the machine it runs on:
#   - One worker and a short timeout by default. A mutant that turns a loop
#     into an endless one is common here (INVERT_LOOPCTRL), and some of those
#     allocate on every pass: one such test process reached over 1 GB and
#     held it for five minutes under the old settings (4 workers, timeout 30x).
#   - A watchdog kills any mutant test process whose memory passes
#     --memory-limit-mb. GOMEMLIMIT is set too, but it only makes the garbage
#     collector work harder; it cannot stop live memory growing. `ulimit -v` is
#     not used: macOS does not enforce it, and where it is enforced it breaks
#     the Go toolchain itself, which reserves far more address space than it uses.
#   - The Go build cache and every temporary file live in a private work
#     directory that is deleted when the script exits, however it exits. Each
#     mutant is a fresh build, and a run would otherwise leave 4-5 GB in the
#     user's shared build cache.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

DEFAULT_PACKAGES=(internal/cert internal/config)
EQUIVALENTS_FILE="${SCRIPT_DIR}/mutation-equivalents.tsv"
REPORT_DIR="${REPO_ROOT}/tmp/mutation"
EXECUTE=0
FROM_REPORTS=0
NO_FAIL=0
WORKERS=1
TIMEOUT_COEFFICIENT=3
MEMORY_LIMIT_MB=768
WORK_PARENT="${TMPDIR:-/tmp}"
declare -a PACKAGES=()
declare -a ONLY_FILES=()

usage() {
  cat <<'EOF'
Usage: mutation-test.sh [--package DIR [--file NAME]...]... [--execute | --from-reports]
                        [--no-fail] [--workers N] [--timeout-coefficient N]
                        [--memory-limit-mb N] [--report-dir DIR] [--work-dir DIR]

Mutation-test Go packages with gremlins. The default is a dry-run plan that
lists every mutant and whether the tests reach it; --execute runs the tests
against each reachable mutant.

Default packages: internal/cert internal/config
The CLI and TUI packages are out of scope: pass --package to try one.

Mutators: gremlins defaults (arithmetic, conditional boundary and negation,
increment/decrement, negatives) plus INVERT_LOGICAL and INVERT_LOOPCTRL.

A mutant that times out or is stopped for using too much memory counts as
killed. Survivors must be killed by a test,
removed as dead code, or recorded in scripts/mutation-equivalents.tsv.

Options:
  --package DIR            Package directory to mutate; repeatable
  --file NAME              Mutate only this file of the one --package given;
                           repeatable. For a quick check of what you changed:
                           a full run takes one to two hours.
  --execute                Run the mutation cycle (default is a dry-run plan)
  --from-reports           Judge the reports of the last --execute again without
                           running anything, after editing the equivalents file.
                           Stale once the mutated source changes.
  --no-fail                Exit 0 even when unrecorded mutants survive
  --workers N              Parallel gremlins workers (default 1)
  --timeout-coefficient N  Multiplier on the measured test time (default 3)
  --memory-limit-mb N      Kill a mutant's test process above this much memory
                           (default 768)
  --report-dir DIR         Where reports are written (default tmp/mutation)
  --work-dir DIR           Parent for the private build cache and temp files,
                           deleted on exit (default $TMPDIR)
  -h, --help               Show this message
EOF
}

fail() {
  echo "FAIL $*" >&2
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --package)
      [[ $# -ge 2 ]] || fail "--package needs a directory"
      PACKAGES+=("${2#./}")
      shift 2
      ;;
    --file)
      [[ $# -ge 2 ]] || fail "--file needs a file name"
      ONLY_FILES+=("$(basename "$2")")
      shift 2
      ;;
    --execute) EXECUTE=1; shift ;;
    --from-reports) EXECUTE=1; FROM_REPORTS=1; shift ;;
    --no-fail) NO_FAIL=1; shift ;;
    --workers)
      [[ $# -ge 2 ]] || fail "--workers needs a number"
      WORKERS="$2"
      shift 2
      ;;
    --timeout-coefficient)
      [[ $# -ge 2 ]] || fail "--timeout-coefficient needs a number"
      TIMEOUT_COEFFICIENT="$2"
      shift 2
      ;;
    --memory-limit-mb)
      [[ $# -ge 2 ]] || fail "--memory-limit-mb needs a number"
      MEMORY_LIMIT_MB="$2"
      shift 2
      ;;
    --work-dir)
      [[ $# -ge 2 ]] || fail "--work-dir needs a directory"
      WORK_PARENT="$2"
      shift 2
      ;;
    --report-dir)
      [[ $# -ge 2 ]] || fail "--report-dir needs a directory"
      REPORT_DIR="$2"
      shift 2
      ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; fail "unknown argument: $1" ;;
  esac
done

if [[ ${#ONLY_FILES[@]} -gt 0 && ${#PACKAGES[@]} -ne 1 ]]; then
  fail "--file needs exactly one --package"
fi
if [[ ${#PACKAGES[@]} -eq 0 ]]; then
  PACKAGES=("${DEFAULT_PACKAGES[@]}")
fi

for tool in gremlins jq go; do
  command -v "${tool}" >/dev/null 2>&1 || fail "${tool} not found in PATH (run make prereqs)"
done

cd "${REPO_ROOT}"
mkdir -p "${REPORT_DIR}"

# Everything a run creates outside the report directory goes under WORK and
# leaves with it.
mkdir -p "${WORK_PARENT}"
WORK="$(cd "${WORK_PARENT}" && pwd -P)/certconv-mutation.$$"
mkdir -p "${WORK}/tmp" "${WORK}/gocache"
watchdog_pid=""
gremlins_pid=""

# Mutant test binaries are built under TMPDIR, so their command line starts
# with WORK. Nothing else on the machine does.
mutant_processes() {
  ps -axo pid=,rss=,command= | awk -v work="${WORK}/" '{ cmd = $3 } index(cmd, work) == 1 { print $1, $2 }'
}

# shellcheck disable=SC2329 # run by the EXIT trap
cleanup() {
  [[ -n "${watchdog_pid}" ]] && kill "${watchdog_pid}" 2>/dev/null
  [[ -n "${gremlins_pid}" ]] && kill "${gremlins_pid}" 2>/dev/null
  mutant_processes | while read -r pid _; do kill -9 "${pid}" 2>/dev/null; done
  rm -rf "${WORK}"
  return 0
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

memory_watchdog() {
  local limit_kb=$((MEMORY_LIMIT_MB * 1024)) pid rss
  while :; do
    mutant_processes | while read -r pid rss; do
      if [[ "${rss}" -gt "${limit_kb}" ]]; then
        echo "mutation-test: killed test process ${pid} at $((rss / 1024)) MB (limit ${MEMORY_LIMIT_MB} MB)" >&2
        kill -9 "${pid}" 2>/dev/null
      fi
    done
    sleep 2
  done
}

# only_file reports whether a file of the package is being mutated.
only_file() {
  local name
  [[ ${#ONLY_FILES[@]} -eq 0 ]] && return 0
  for name in "${ONLY_FILES[@]}"; do
    [[ "${name}" == "$1" ]] && return 0
  done
  return 1
}

# With --file, every other source file of the package is excluded by name.
declare -a SCOPE_ARGS=()
if [[ ${#ONLY_FILES[@]} -gt 0 ]]; then
  for name in "${ONLY_FILES[@]}"; do
    [[ -f "${PACKAGES[0]}/${name}" ]] || fail "no such file: ${PACKAGES[0]}/${name}"
  done
  excluded=""
  for path in "${PACKAGES[0]}"/*.go; do
    name="$(basename "${path}")"
    [[ "${name}" == *_test.go ]] && continue
    only_file "${name}" || excluded+="${excluded:+|}${name//./[.]}"
  done
  [[ -z "${excluded}" ]] || SCOPE_ARGS=(--exclude-files "(^|/)(${excluded})\$")
fi

# run_gremlins runs gremlins under the limits above, in the background so that
# a signal to this script is acted on at once.
run_gremlins() {
  if [[ -z "${watchdog_pid}" ]]; then
    memory_watchdog &
    watchdog_pid=$!
  fi
  GOCACHE="${WORK}/gocache" TMPDIR="${WORK}/tmp" GOMEMLIMIT="${GOMEMLIMIT:-512MiB}" \
    gremlins unleash "$@" ${SCOPE_ARGS[@]+"${SCOPE_ARGS[@]}"} &
  gremlins_pid=$!
  local status=0
  wait "${gremlins_pid}" || status=$?
  gremlins_pid=""
  return "${status}"
}

report_for() {
  printf '%s/%s.json' "${REPORT_DIR}" "${1//\//-}"
}

# Emit one line per mutant with the given status:
#   file<TAB>MUTATOR<TAB>occurrence:ordinal<TAB>line:column<TAB>source text
# A mutant is identified by its source line's text, not its line number, so a
# record survives edits elsewhere in the file. occurrence says which line
# reading exactly that text is meant, counting from the top of the file;
# ordinal says which mutant of that mutator on the line, counting from the left.
mutants_with_status() {
  local package="$1" status="$2" file mutator ordinal line column text occurrence
  jq -r --arg status "${status}" '
    .files[]? | .file_name as $file
    | (.mutations // []) as $all
    | $all[] | select(.status == $status) | . as $m
    | ([$all[] | select(.line == $m.line and .type == $m.type and .column < $m.column)] | length + 1) as $ordinal
    | [$file, $m.type, $ordinal, $m.line, $m.column] | @tsv
  ' "$(report_for "${package}")" | while IFS=$'\t' read -r file mutator ordinal line column; do
    text="$(trimmed_line "${package}/${file}" "${line}")"
    # ENVIRON, not -v: awk would rewrite the backslashes in Go source.
    occurrence="$(WANT="${text}" awk -v last="${line}" '
      NR > last { exit }
      { sub(/^[[:space:]]+/, ""); sub(/[[:space:]]+$/, "") }
      $0 == ENVIRON["WANT"] { n++ }
      END { print n + 0 }
    ' "${package}/${file}")"
    printf '%s\t%s\t%s\t%s\t%s\n' "${package}/${file}" "${mutator}" "${occurrence}:${ordinal}" "${line}:${column}" "${text}"
  done
}

trimmed_line() {
  sed -n "${2}p" "$1" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//'
}

if [[ "${EXECUTE}" -ne 1 ]]; then
  echo "Mutation plan (dry run). Nothing is executed; use --execute (make mutation-execute) to run it."
  for package in "${PACKAGES[@]}"; do
    [[ -d "${package}" ]] || fail "no such package directory: ${package}"
    echo
    echo "== ${package}"
    run_gremlins "./${package}" --dry-run --silent \
      --invert-logical --invert-loopctrl \
      --output "$(report_for "${package}.plan")"
    jq -r '
      [.files[]?.mutations[]?] as $m
      | "  reachable by tests: \([$m[] | select(.status == "RUNNABLE")] | length)",
        "  not reached:        \([$m[] | select(.status == "NOT COVERED")] | length)"
    ' "$(report_for "${package}.plan")"
    echo "  mutants per file (reachable / not reached):"
    jq -r '
      .files[]? | [.file_name,
        ([.mutations[]? | select(.status == "RUNNABLE")] | length),
        ([.mutations[]? | select(.status == "NOT COVERED")] | length)] | @tsv
    ' "$(report_for "${package}.plan")" | sort | awk -F'\t' '{printf "    %-24s %4d / %d\n", $1, $2, $3}'
  done
  echo
  echo "Reports: ${REPORT_DIR}"
  exit 0
fi

survivors="${WORK}/survivors"
unrecorded="${WORK}/unrecorded"
stale="${WORK}/stale"
: >"${survivors}"
: >"${unrecorded}"
: >"${stale}"

total_killed=0
total_lived=0
total_timed_out=0
total_not_covered=0
total_not_viable=0

for package in "${PACKAGES[@]}"; do
  [[ -d "${package}" ]] || fail "no such package directory: ${package}"
  echo "== ${package}"
  # Thresholds are not used: the survivor check below is stricter and knows
  # about recorded equivalents.
  if [[ "${FROM_REPORTS}" -eq 1 ]]; then
    [[ -f "$(report_for "${package}")" ]] || fail "no report for ${package}; run with --execute first"
    grep -q '"KILLED"' "$(report_for "${package}")" || fail "the report for ${package} is a dry-run plan; run with --execute first"
    echo "(judging the existing report: $(report_for "${package}"))"
  else
    run_gremlins "./${package}" \
      --invert-logical --invert-loopctrl \
      --workers "${WORKERS}" --timeout-coefficient "${TIMEOUT_COEFFICIENT}" \
      --output-statuses lt \
      --output "$(report_for "${package}")"
  fi

  count() {
    jq --arg status "$1" '[.files[]?.mutations[]? | select(.status == $status)] | length' "$(report_for "${package}")"
  }
  total_killed=$((total_killed + $(count KILLED)))
  total_lived=$((total_lived + $(count LIVED)))
  total_timed_out=$((total_timed_out + $(count "TIMED OUT")))
  total_not_covered=$((total_not_covered + $(count "NOT COVERED")))
  total_not_viable=$((total_not_viable + $(count "NOT VIABLE")))
  mutants_with_status "${package}" LIVED >>"${survivors}"
done

# A record is file, mutator, occurrence:ordinal and source text; the reason is column 5.
recorded_keys() {
  [[ -f "${EQUIVALENTS_FILE}" ]] || return 0
  grep -v -e '^#' -e '^[[:space:]]*$' "${EQUIVALENTS_FILE}" | awk -F'\t' '
    NF < 5 || $5 == "" { printf "malformed record (need 5 tab-separated fields, reason last): %s\n", $0 > "/dev/stderr"; bad = 1; next }
    { printf "%s\t%s\t%s\t%s\n", $1, $2, $3, $4 }
    END { exit bad }
  '
}

keys="$(recorded_keys)" || fail "fix ${EQUIVALENTS_FILE}"

equivalent=0
while IFS=$'\t' read -r file mutator ordinal position text; do
  [[ -n "${file}" ]] || continue
  if grep -Fxq -- "${file}"$'\t'"${mutator}"$'\t'"${ordinal}"$'\t'"${text}" <<<"${keys}"; then
    equivalent=$((equivalent + 1))
  else
    printf 'at %s:%s\n  %s\t%s\t%s\t%s\n' "${file}" "${position}" "${file}" "${mutator}" "${ordinal}" "${text}" >>"${unrecorded}"
  fi
done <"${survivors}"

# A record whose package ran but which matches no survivor is out of date.
while IFS=$'\t' read -r file mutator ordinal text; do
  [[ -n "${file}" ]] || continue
  in_scope=0
  for package in "${PACKAGES[@]}"; do
    [[ "$(dirname "${file}")" == "${package}" ]] && in_scope=1
  done
  [[ "${in_scope}" -eq 1 ]] || continue
  only_file "$(basename "${file}")" || continue
  if ! grep -Fq -- "${file}"$'\t'"${mutator}"$'\t'"${ordinal}"$'\t' "${survivors}" ||
    ! WANT="${text}" awk -F'\t' -v f="${file}" -v m="${mutator}" -v o="${ordinal}" \
      '$1 == f && $2 == m && $3 == o && $5 == ENVIRON["WANT"] { found = 1 } END { exit !found }' "${survivors}"; then
    printf '%s\t%s\t%s\t%s\n' "${file}" "${mutator}" "${ordinal}" "${text}" >>"${stale}"
  fi
done <<<"${keys}"

real_survivors=$((total_lived - equivalent))
echo
echo "Mutation summary"
echo "  killed:      ${total_killed}"
echo "  timed out:   ${total_timed_out} (counted as killed)"
echo "  survived:    ${real_survivors}"
echo "  equivalent:  ${equivalent} (recorded in scripts/mutation-equivalents.tsv)"
echo "  not reached: ${total_not_covered} (no test executes the line)"
echo "  not viable:  ${total_not_viable}"
echo "  reports:     ${REPORT_DIR}"

status=0
if [[ -s "${unrecorded}" ]]; then
  echo
  echo "Surviving mutants. Kill each with a test or remove the dead code; if it cannot"
  echo "change behaviour, add its record line plus a tab and the reason to"
  echo "scripts/mutation-equivalents.tsv:"
  sed 's/^/  /' "${unrecorded}"
  status=1
fi
if [[ -s "${stale}" ]]; then
  echo
  echo "Out-of-date records in scripts/mutation-equivalents.tsv (no such survivor):"
  sed 's/^/  /' "${stale}"
  status=1
fi

if [[ "${status}" -ne 0 && "${NO_FAIL}" -eq 1 ]]; then
  echo
  echo "--no-fail: reporting only"
  exit 0
fi
exit "${status}"
