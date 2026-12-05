#!/usr/bin/env bash
# Runs the authorization server cases against ZITADEL and compares each
# status with the expected file. The built-in login (v1, server-rendered
# forms) is used so that e2e/login can drive it, without the prompt to set
# up a second factor; ZITADEL has no CIMD,
# dynamic registration or ID-JAG, so only the PKCE and redirect_uri cases
# apply.
#
#   ZITADEL_IMAGE=ghcr.io/zitadel/zitadel:v4.21.0 EXPECT=e2e/expect/zitadel-v4.21.0.txt e2e/zitadel.sh
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=e2e/lib.sh
. e2e/lib.sh

image=${ZITADEL_IMAGE:?set ZITADEL_IMAGE}
postgres=${POSTGRES_IMAGE:-postgres:17-alpine@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73}
mb_setup
mkdir -p "$work/pat" && chmod 777 "$work/pat"

mb_sidecar mustbreak-zitadel-db -e POSTGRES_USER=postgres -e POSTGRES_PASSWORD=postgres "$postgres"
for _ in $(seq 1 60); do
  docker exec mustbreak-zitadel-db pg_isready -q -U postgres && break
  sleep 1
done

mb_target mustbreak-zitadel \
  -e ZITADEL_MASTERKEY=MustbreakE2EMasterkey0123456789a \
  -e ZITADEL_EXTERNALDOMAIN=11.250.0.2 -e ZITADEL_EXTERNALPORT=8080 -e ZITADEL_EXTERNALSECURE=false \
  -e ZITADEL_TLS_ENABLED=false \
  -e ZITADEL_DATABASE_POSTGRES_HOST=mustbreak-zitadel-db -e ZITADEL_DATABASE_POSTGRES_PORT=5432 \
  -e ZITADEL_DATABASE_POSTGRES_DATABASE=zitadel \
  -e ZITADEL_DATABASE_POSTGRES_USER_USERNAME=zitadel -e ZITADEL_DATABASE_POSTGRES_USER_PASSWORD=zitadel \
  -e ZITADEL_DATABASE_POSTGRES_USER_SSL_MODE=disable \
  -e ZITADEL_DATABASE_POSTGRES_ADMIN_USERNAME=postgres -e ZITADEL_DATABASE_POSTGRES_ADMIN_PASSWORD=postgres \
  -e ZITADEL_DATABASE_POSTGRES_ADMIN_SSL_MODE=disable \
  -e ZITADEL_DEFAULTINSTANCE_FEATURES_LOGINV2_REQUIRED=false \
  -e ZITADEL_DEFAULTINSTANCE_LOGINPOLICY_MFAINITSKIPLIFETIME=0s \
  -e ZITADEL_FIRSTINSTANCE_ORG_HUMAN_USERNAME=mb-user \
  -e ZITADEL_FIRSTINSTANCE_ORG_HUMAN_PASSWORD=Mb-password-Secure-1! \
  -e ZITADEL_FIRSTINSTANCE_ORG_HUMAN_PASSWORDCHANGEREQUIRED=false \
  -e ZITADEL_FIRSTINSTANCE_ORG_MACHINE_MACHINE_USERNAME=mb-admin \
  -e ZITADEL_FIRSTINSTANCE_ORG_MACHINE_MACHINE_NAME=mb-admin \
  -e ZITADEL_FIRSTINSTANCE_ORG_MACHINE_PAT_EXPIRATIONDATE=2099-01-01T00:00:00Z \
  -e ZITADEL_FIRSTINSTANCE_PATPATH=/pat/admin.pat \
  -v "$work/pat:/pat" \
  "$image" start-from-init --masterkeyFromEnv --tlsMode disabled
issuer=http://11.250.0.2:8080
mb_wait "$issuer/.well-known/openid-configuration" "${ZITADEL_WAIT:-300}"

# A project with a public (PKCE) app and a confidential (web, basic) app.
pat=$(cat "$work/pat/admin.pat")
api() {
  docker run --rm --network mustbreak-public "$curl_image" -fsS --retry 30 --retry-all-errors --retry-delay 2 \
    -H "Authorization: Bearer $pat" -H 'Content-Type: application/json' -d "$2" "$issuer$1"
}
project=$(api /management/v1/projects '{"name":"mustbreak"}' | jq -r .id)
app='"redirectUris":["https://client.mustbreak.invalid/callback"],"responseTypes":["OIDC_RESPONSE_TYPE_CODE"],"grantTypes":["OIDC_GRANT_TYPE_AUTHORIZATION_CODE"]'
public=$(api "/management/v1/projects/$project/apps/oidc" \
  "{\"name\":\"mb-public\",$app,\"appType\":\"OIDC_APP_TYPE_USER_AGENT\",\"authMethodType\":\"OIDC_AUTH_METHOD_TYPE_NONE\"}")
confidential=$(api "/management/v1/projects/$project/apps/oidc" \
  "{\"name\":\"mb-confidential\",$app,\"appType\":\"OIDC_APP_TYPE_WEB\",\"authMethodType\":\"OIDC_AUTH_METHOD_TYPE_BASIC\"}")

cat >"$work/profile.yaml" <<YAML
issuer: $issuer
public_client:
  id: $(jq -r .clientId <<<"$public")
  redirect_uri: https://client.mustbreak.invalid/callback
confidential_client:
  id: $(jq -r .clientId <<<"$confidential")
  secret: $(jq -r .clientSecret <<<"$confidential")
  redirect_uri: https://client.mustbreak.invalid/callback
authorize:
  login:
    run: ./login -user mb-user@zitadel.11.250.0.2 -password 'Mb-password-Secure-1!' form {url}
YAML

mb_run MB-05,MB-06,MB-07,MB-08,MB-09,MB-10,MB-11,MB-14,MB-15,MB-16,MB-19
mb_compare
