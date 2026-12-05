#!/usr/bin/env bash
# Runs the authorization server cases against rauthy and compares each status
# with the expected file. Ephemeral clients (rauthy's CIMD) and dynamic client
# registration are on; e2e/login logs in through rauthy's JSON login.
#
#   RAUTHY_IMAGE=ghcr.io/sebadob/rauthy:0.38.0 EXPECT=e2e/expect/rauthy-0.38.0.txt e2e/rauthy.sh
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=e2e/lib.sh
. e2e/lib.sh

image=${RAUTHY_IMAGE:?set RAUTHY_IMAGE}
mb_setup
cp e2e/rauthy-as.yaml "$work/profile.yaml"

mb_target mustbreak-rauthy \
  -v "$PWD/e2e/rauthy-config.toml:/app/config.toml:ro" \
  -v "$PWD/e2e/rauthy-bootstrap:/app/bootstrap:ro" \
  "$image"
mb_wait http://11.250.0.2:8080/auth/v1/.well-known/openid-configuration

mb_run MB-05,MB-06,MB-07,MB-08,MB-09,MB-10,MB-11,MB-14,MB-15,MB-16,MB-19
mb_compare
