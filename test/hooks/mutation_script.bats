#!/usr/bin/env bats

# scripts/mutation-test.sh must not hurt the machine it runs on: a mutation run
# builds every mutant afresh and some mutants loop forever while allocating.
# These tests put a stand-in gremlins on PATH and look at how it is run.

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  STUB="${BATS_TEST_TMPDIR}/bin"
  RECORD="${BATS_TEST_TMPDIR}/record"
  mkdir -p "${STUB}" "${RECORD}" "${BATS_TEST_TMPDIR}/work"
  cat >"${STUB}/gremlins" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"${RECORD}/args"
printf 'GOCACHE=%s\nTMPDIR=%s\nGOMEMLIMIT=%s\n' "${GOCACHE}" "${TMPDIR}" "${GOMEMLIMIT}" >"${RECORD}/env"
touch "${GOCACHE}/left-by-the-build" "${TMPDIR}/left-by-a-test"
if [[ -n "${STUB_HOG:-}" ]]; then
  # A mutant test binary: built under TMPDIR, and never finishing.
  ln -s "$(command -v sleep)" "${TMPDIR}/mutant.test"
  "${TMPDIR}/mutant.test" 30 &
  echo $! >"${RECORD}/hog.pid"
  wait
fi
while [[ $# -gt 0 ]]; do
  if [[ "$1" == "--output" ]]; then
    echo '{"files":[{"file_name":"x.go","mutations":[{"line":1,"column":1,"type":"CONDITIONALS_NEGATION","status":"KILLED"}]}]}' >"$2"
  fi
  shift
done
STUB
  chmod +x "${STUB}/gremlins"
  export RECORD
  PATH="${STUB}:${PATH}"
}

run_script() {
  run "${REPO_ROOT}/scripts/mutation-test.sh" --package internal/config \
    --report-dir "${BATS_TEST_TMPDIR}/reports" --work-dir "${BATS_TEST_TMPDIR}/work" "$@"
}

@test "a run uses one worker and a short timeout unless told otherwise" {
  run_script --execute
  [ "${status}" -eq 0 ]
  grep -q -- '--workers 1 --timeout-coefficient 3 ' "${RECORD}/args"
}

@test "the build cache and temp files are private to the run and deleted with it" {
  run_script --execute
  [ "${status}" -eq 0 ]
  work="$(cd "${BATS_TEST_TMPDIR}/work" && pwd -P)"
  grep -q "^GOCACHE=${work}/certconv-mutation\.[0-9]*/gocache$" "${RECORD}/env"
  grep -q "^TMPDIR=${work}/certconv-mutation\.[0-9]*/tmp$" "${RECORD}/env"
  grep -q '^GOMEMLIMIT=512MiB$' "${RECORD}/env"
  [ -z "$(ls -A "${BATS_TEST_TMPDIR}/work")" ]
}

@test "the plan is run under the same limits" {
  run_script
  [ "${status}" -eq 0 ]
  grep -q "^GOCACHE=.*/certconv-mutation\.[0-9]*/gocache$" "${RECORD}/env"
  [ -z "$(ls -A "${BATS_TEST_TMPDIR}/work")" ]
}

@test "a mutant test process over the memory limit is killed" {
  # Every process is over a limit of 0 MB.
  STUB_HOG=1 run_script --execute --memory-limit-mb 0
  [[ "${output}" == *"killed test process $(cat "${RECORD}/hog.pid")"* ]]
  ! kill -0 "$(cat "${RECORD}/hog.pid")" 2>/dev/null
  [ -z "$(ls -A "${BATS_TEST_TMPDIR}/work")" ]
}

@test "stopping the script stops its mutants and removes its work directory" {
  STUB_HOG=1 "${REPO_ROOT}/scripts/mutation-test.sh" --package internal/config --execute \
    --report-dir "${BATS_TEST_TMPDIR}/reports" --work-dir "${BATS_TEST_TMPDIR}/work" 3>&- &
  script_pid=$!
  for _ in $(seq 1 50); do
    [[ -s "${RECORD}/hog.pid" ]] && break
    sleep 0.1
  done
  [[ -s "${RECORD}/hog.pid" ]]
  kill -TERM "${script_pid}"
  wait "${script_pid}" || true
  ! kill -0 "$(cat "${RECORD}/hog.pid")" 2>/dev/null
  [ -z "$(ls -A "${BATS_TEST_TMPDIR}/work")" ]
}

@test "--file mutates only the named files of the package" {
  run "${REPO_ROOT}/scripts/mutation-test.sh" --package internal/cert --file verify.go --file internal/cert/chain.go \
    --report-dir "${BATS_TEST_TMPDIR}/reports" --work-dir "${BATS_TEST_TMPDIR}/work"
  [ "${status}" -eq 0 ]
  excluded="$(sed -n 's/.*--exclude-files \(.*\)$/\1/p' "${RECORD}/args")"
  [[ "${excluded}" == *"|convert[.]go|"* ]]
  [[ "${excluded}" != *"verify"* && "${excluded}" != *"chain[.]go"* && "${excluded}" != *"_test"* ]]

  run "${REPO_ROOT}/scripts/mutation-test.sh" --package internal/cert --file no-such.go
  [ "${status}" -ne 0 ]
  run "${REPO_ROOT}/scripts/mutation-test.sh" --file verify.go
  [ "${status}" -ne 0 ]
}
