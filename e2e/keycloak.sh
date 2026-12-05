#!/usr/bin/env bash
# Runs the authorization server cases against Keycloak and compares each
# status with the expected file. The experimental CIMD and Identity Assertion
# JWT features are on; e2e/login logs in through Keycloak's login form.
#
#   KEYCLOAK_IMAGE=quay.io/keycloak/keycloak:26.8.2 EXPECT=e2e/expect/keycloak-26.8.2.txt e2e/keycloak.sh
#
# Both of mustbreak's addresses are in the realm's trusted domains, so a
# refusal of the private one comes from the address check and not from the
# allow list. The realm turns on http client_id URLs; that is separate from
# the address check.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=e2e/lib.sh
. e2e/lib.sh

image=${KEYCLOAK_IMAGE:?set KEYCLOAK_IMAGE}
mb_setup
cp e2e/keycloak-as.yaml "$work/profile.yaml"

# --hostname fixes the issuer, so the initial access token made through
# 127.0.0.1 below is for the same issuer mustbreak talks to.
mb_target mustbreak-keycloak \
  -v "$PWD/e2e/keycloak-realm.json:/opt/keycloak/data/import/mb.json:ro" \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
  "$image" start-dev --hostname=http://11.250.0.2:8080 \
  --features=cimd,identity-assertion-jwt --import-realm
mb_wait http://11.250.0.2:8080/realms/mb/.well-known/openid-configuration "${KEYCLOAK_WAIT:-300}"

# MB-19 registers with an initial access token.
kcadm() { docker exec mustbreak-keycloak /opt/keycloak/bin/kcadm.sh "$@"; }
kcadm config credentials --server http://127.0.0.1:8080 --realm master \
  --user admin --password admin >/dev/null
iat=$(kcadm create clients-initial-access -r mb -s count=10 -s expiration=3600 -o | jq -r .token)
printf 'registration:\n  initial_access_token: %s\n' "$iat" >>"$work/profile.yaml"

mb_run MB-05,MB-06,MB-07,MB-08,MB-09,MB-10,MB-11,MB-14,MB-15,MB-16,MB-19
mb_compare
