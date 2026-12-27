#!/usr/bin/env bash
# Runs certconv inside a built image, against that image's own openssl.
# Usage: scripts/docker-smoke.sh IMAGE [VERSION]
#
# The image's openssl comes from Alpine, not from the machine the tests run on,
# so an Alpine bump can change what certconv does with a PFX and no Go test
# would notice.
set -euo pipefail

image="${1:?usage: $0 IMAGE [VERSION]}"
version="${2:-}"

docker run --rm -i --network none --env EXPECTED_VERSION="${version}" --entrypoint sh "${image}" -s <<'EOS'
set -eu
fail() { echo "FAIL: $*" >&2; exit 1; }
expect() { # LABEL PATTERN COMMAND...
  label="$1" pattern="$2"
  shift 2
  out="$("$@" 2>&1)" || fail "${label}: exit $?: ${out}"
  echo "${out}" | grep -q -- "${pattern}" || fail "${label}: no '${pattern}' in: ${out}"
  echo "ok   ${label}"
}

echo "alpine $(cat /etc/alpine-release), $(openssl version)"
work="$(mktemp -d)"
cd "${work}"
openssl req -x509 -nodes -newkey rsa:2048 -days 30 -keyout site.key -out site.pem -subj /CN=docker.example >/dev/null 2>&1
printf 'secret' > password
openssl pkcs12 -export -in site.pem -inkey site.key -out modern.pfx -passout file:password
openssl pkcs12 -export -legacy -in site.pem -inkey site.key -out legacy.pfx -passout file:password \
  || fail "this image's openssl cannot write a legacy PFX to test with"
openssl crl2pkcs7 -nocrl -certfile site.pem -outform DER -out site.p7b

expect "version" "certconv ${EXPECTED_VERSION}" certconv version
expect "openssl is found" '"found": true' certconv doctor --json
expect "show, PEM" docker.example certconv show site.pem
expect "show-full, PEM" 'Public-Key: (2048 bit)' certconv show-full site.pem
expect "show, DER PKCS#7" docker.example certconv show site.p7b
# The legacy PFX is unreadable without openssl's legacy provider, which is a
# separate module that an image can lack.
if openssl pkcs12 -in legacy.pfx -nokeys -passin file:password >/dev/null 2>&1; then
  fail "openssl opened the legacy PFX without -legacy, so it tests nothing"
fi
for pfx in modern legacy; do
  expect "show, ${pfx} PFX" docker.example certconv show "${pfx}.pfx" --password-file password
  expect "show-full, ${pfx} PFX" docker.example certconv show-full "${pfx}.pfx" --password-file password
  expect "from-pfx, ${pfx} PFX" "${pfx}.key" certconv from-pfx "${pfx}.pfx" "out-${pfx}" --password-file password
  expect "match, ${pfx} PFX" match certconv match "out-${pfx}/${pfx}.crt" "out-${pfx}/${pfx}.key"
done
expect "to-pfx" new.pfx certconv to-pfx site.pem site.key new.pfx --password-file password
expect "to-pfx output opens" 'BEGIN CERTIFICATE' openssl pkcs12 -in new.pfx -nokeys -passin file:password
echo "docker smoke passed"
EOS
