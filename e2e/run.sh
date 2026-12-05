#!/usr/bin/env bash
# Runs mustbreak against a real dex and compares each case's status with the
# expected file. dex runs from DEX_IMAGE in docker with host networking
# (Linux), or from a local DEX_BIN.
#
#   DEX_IMAGE=ghcr.io/dexidp/dex:v2.46.1 EXPECT=e2e/expect/dex-v2.46.1.txt e2e/run.sh
set -euo pipefail
cd "$(dirname "$0")/.."

expect=${EXPECT:?set EXPECT to a file under e2e/expect}
bin=${MUSTBREAK:-./mustbreak}
work=$(mktemp -d)
config="$PWD/e2e/dex.yaml"

if [ -n "${DEX_BIN:-}" ]; then
  "$DEX_BIN" serve "$config" >"$work/dex.log" 2>&1 &
  pid=$!
  trap 'kill $pid 2>/dev/null || true' EXIT
else
  image=${DEX_IMAGE:?set DEX_IMAGE or DEX_BIN}
  docker run -d --rm --name mustbreak-dex --network host \
    -v "$config:/etc/dex/config.yaml:ro" "$image" dex serve /etc/dex/config.yaml >/dev/null
  trap 'docker logs mustbreak-dex >"$work/dex.log" 2>&1 || true; docker rm -f mustbreak-dex >/dev/null 2>&1 || true' EXIT
fi

for _ in $(seq 1 60); do
  curl -fsS http://127.0.0.1:5556/dex/.well-known/openid-configuration >/dev/null 2>&1 && break
  sleep 1
done

# MB-12 and MB-13 are left out: what dex does there is about which optional
# RFCs it implements, not something to pin here. MB-09 fails with dex's
# default config (oauth2.pkce.enforce is off); it is pinned so the interop
# table in docs/interop.md stays checked.
"$bin" as --profile e2e/dex-as.yaml --case MB-05,MB-06,MB-07,MB-08,MB-09,MB-10,MB-11,MB-19 --json >"$work/as.json"
login='http://127.0.0.1:5556/dex/auth?client_id=mb-confidential&redirect_uri=https%3A%2F%2Fclient.mustbreak.invalid%2Fcallback&response_type=code&scope=openid+email+profile&connector_id=mustbreak&state=mb-e2e'
"$bin" client --profile e2e/dex-client.yaml --login-url "$login" --case MB-17 --json >"$work/client.json"

jq -r '.results[] | "\(.id) \(.status)"' "$work/as.json" "$work/client.json" >"$work/got.txt"
if ! diff -u "$expect" "$work/got.txt"; then
  jq -r '.results[] | select(.status != "skip") | "\(.id) \(.status): \(.detail)\n  \(.evidence // [] | join("\n  "))"' "$work/as.json" "$work/client.json"
  exit 1
fi
echo "e2e: $(wc -l <"$work/got.txt" | tr -d ' ') cases as expected"
