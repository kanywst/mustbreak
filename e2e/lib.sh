# shellcheck shell=bash disable=SC2034  # sourced: runner and curl_image are used by the scripts
# Shared by the e2e scripts that run an authorization server in docker.
#
# The target and mustbreak run in containers on two docker networks:
# 11.250.0.0/24 stands in for the internet (no special-use address, RFC 6890,
# so a compliant AS fetches from it) and 10.250.0.0/24 is the private network
# MB-05 points at. The target is .2 and mustbreak .3 on both.
#
# A script sets name (the target container) and work, calls mb_setup, starts
# its target with mb_target, then mb_run with the cases and mb_compare.

MB_CONTAINERS=${MB_CONTAINERS:-}
runner=alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
curl_image=curlimages/curl:8.23.0@sha256:3fb7e13e5d179a845c97d78204f3f1064d1907037f26a3ebf91710571151fd93

mb_setup() {
  expect=${EXPECT:?set EXPECT to a file under e2e/expect}
  work=${WORK:-$(mktemp -d)}
  mkdir -p "$work"
  # The binaries run in the runner image, so build them static for linux.
  CGO_ENABLED=0 GOOS=linux go build -o "$work/mustbreak" .
  CGO_ENABLED=0 GOOS=linux go build -o "$work/login" ./e2e/login
  trap mb_cleanup EXIT
  docker network create --subnet 11.250.0.0/24 --ip-range 11.250.0.128/25 mustbreak-public >/dev/null
  docker network create --subnet 10.250.0.0/24 mustbreak-private >/dev/null
}

mb_cleanup() {
  for c in $MB_CONTAINERS; do
    docker logs "$c" >"$work/$c.log" 2>&1 || true
  done
  # shellcheck disable=SC2086
  docker rm -f $MB_CONTAINERS mustbreak-run >/dev/null 2>&1 || true
  docker network rm mustbreak-public mustbreak-private >/dev/null 2>&1 || true
}

# mb_target NAME [docker create args...]: create NAME at .2 on both networks
# and start it.
mb_target() {
  local n=$1
  shift
  MB_CONTAINERS="$MB_CONTAINERS $n"
  docker create --name "$n" --network mustbreak-public --ip 11.250.0.2 "$@" >/dev/null
  docker network connect --ip 10.250.0.2 mustbreak-private "$n"
  docker start "$n" >/dev/null
}

# mb_sidecar NAME [docker run args...]: a helper container (a database) on
# the public network only, at .10, so it does not take the target's address.
mb_sidecar() {
  local n=$1
  shift
  MB_CONTAINERS="$MB_CONTAINERS $n"
  docker run -d --name "$n" --network mustbreak-public --ip 11.250.0.10 "$@" >/dev/null
}

# mb_wait URL [seconds]: wait until URL answers 200 from the public network.
mb_wait() {
  for _ in $(seq 1 "${2:-300}"); do
    if docker run --rm --network mustbreak-public "$runner" wget -q -O /dev/null "$1" 2>/dev/null; then
      return 0
    fi
    sleep 1
  done
  echo "$1 did not answer" >&2
  for c in $MB_CONTAINERS; do docker logs "$c" 2>&1 | tail -30; done
  return 1
}

# mb_run CASES [mustbreak flags...]: run `mustbreak as` with $work/profile.yaml.
mb_run() {
  local cases=$1
  shift
  docker create --name mustbreak-run --network mustbreak-public --ip 11.250.0.3 \
    -v "$work:/w" -w /w "$runner" ./mustbreak as --profile profile.yaml \
    --case "$cases" --timeout 30s --json "$@" >/dev/null
  docker network connect --ip 10.250.0.3 mustbreak-private mustbreak-run
  docker start -a mustbreak-run >"$work/as.json"
}

mb_compare() {
  jq -r '.results[] | "\(.id) \(.status)"' "$work/as.json" >"$work/got.txt"
  if ! diff -u "$expect" "$work/got.txt"; then
    jq -r '.results[] | select(.status != "skip") | "\(.id) \(.status): \(.detail)\n  \(.evidence // [] | join("\n  "))"' "$work/as.json"
    return 1
  fi
  echo "e2e: $(wc -l <"$work/got.txt" | tr -d ' ') cases as expected"
}
