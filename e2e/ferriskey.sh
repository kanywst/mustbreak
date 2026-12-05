#!/usr/bin/env bash
# Runs the authorization server cases against ferriskey and compares each
# status with the expected file. CIMD and dynamic client registration are on
# in the master realm; e2e/login logs in through ferriskey's JSON login.
#
#   FERRISKEY_IMAGE=ghcr.io/ferriskey/ferriskey-api:0.12.0 EXPECT=e2e/expect/ferriskey-0.12.0.txt e2e/ferriskey.sh
#
# ferriskey fetches client documents from public addresses over https only,
# so mustbreak's listener serves TLS with a certificate from a CA made here,
# and that CA is the only one in ferriskey's trust store.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=e2e/lib.sh
. e2e/lib.sh

image=${FERRISKEY_IMAGE:?set FERRISKEY_IMAGE}
postgres=${POSTGRES_IMAGE:-postgres:17-alpine@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73}
mb_setup
cp e2e/ferriskey-as.yaml "$work/profile.yaml"

# A CA and a certificate for both of mustbreak's addresses.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
  -subj /CN=mustbreak-e2e-ca -keyout "$work/ca.key" -out "$work/ca.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -subj /CN=mustbreak -keyout "$work/tls.key" -out "$work/tls.csr" 2>/dev/null
printf 'subjectAltName=IP:11.250.0.3,IP:10.250.0.3\n' >"$work/san.ext"
openssl x509 -req -in "$work/tls.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" \
  -CAcreateserial -days 2 -extfile "$work/san.ext" -out "$work/tls.pem" 2>/dev/null
chmod 644 "$work/tls.key"

mb_sidecar mustbreak-ferriskey-db -e POSTGRES_USER=ferriskey -e POSTGRES_PASSWORD=ferriskey \
  -e POSTGRES_DB=ferriskey "$postgres"
psql() { docker exec -i mustbreak-ferriskey-db psql -q -v ON_ERROR_STOP=1 -U ferriskey ferriskey; }
for _ in $(seq 1 60); do
  docker exec mustbreak-ferriskey-db pg_isready -q -U ferriskey -d ferriskey && break
  sleep 1
done
docker run --rm --network mustbreak-public --entrypoint sqlx "$image" migrate run \
  --source /usr/local/src/ferriskey/migrations \
  --database-url postgresql://ferriskey:ferriskey@mustbreak-ferriskey-db/ferriskey >/dev/null

mb_target mustbreak-ferriskey \
  -e SERVER_HOST=0.0.0.0 -e SERVER_PORT=3333 -e ENV=development \
  -e DATABASE_HOST=mustbreak-ferriskey-db -e DATABASE_NAME=ferriskey \
  -e DATABASE_USER=ferriskey -e DATABASE_PASSWORD=ferriskey \
  -e ADMIN_USERNAME=admin -e ADMIN_PASSWORD=admin -e ADMIN_EMAIL=admin@mustbreak.invalid \
  -e WEBAPP_URL=http://webapp.mustbreak.invalid -e ALLOWED_ORIGINS=http://webapp.mustbreak.invalid \
  -v "$work/ca.pem:/etc/ssl/certs/ca-certificates.crt:ro" \
  "$image"
issuer=http://11.250.0.2:3333/realms/master
mb_wait "$issuer/.well-known/openid-configuration"

# Test clients with PKCE required, as the admin API creates them, and CIMD and dynamic registration for the master realm with
# both of mustbreak's addresses allowed, so a refusal of the private one
# comes from the address check and not from the allow list.
psql <<'SQL'
UPDATE realm_settings SET cimd_enabled = true, dcr_enabled = true,
  cimd_allowed_hosts = '{11.250.0.3,10.250.0.3}'
  WHERE realm_id = (SELECT id FROM realms WHERE name = 'master');
INSERT INTO clients (id, realm_id, name, client_id, secret, enabled, protocol, public_client,
  service_account_enabled, direct_access_grants_enabled, client_type, require_pkce, created_at, updated_at)
SELECT gen_random_uuid(), id, c.client_id, c.client_id, c.secret, true, 'openid-connect', c.public,
  false, false, CASE WHEN c.public THEN 'public' ELSE 'confidential' END, true, now(), now()
FROM realms, (VALUES ('mb-public', NULL, true), ('mb-confidential', 'mb-confidential-secret', false))
  AS c(client_id, secret, public)
WHERE realms.name = 'master';
INSERT INTO redirect_uris (id, client_id, value, enabled)
SELECT gen_random_uuid(), id, 'https://client.mustbreak.invalid/callback', true
FROM clients WHERE client_id IN ('mb-public', 'mb-confidential');
SQL
# ferriskey caches realm settings: restart it to read the new ones.
docker restart mustbreak-ferriskey >/dev/null
mb_wait "$issuer/.well-known/openid-configuration"

# The test user, through the admin API so the password is hashed by ferriskey.
curl() { docker run --rm --network mustbreak-public "$curl_image" -fsS "$@"; }
token=$(curl -d grant_type=password -d client_id=admin-cli -d username=admin -d password=admin \
  "$issuer/protocol/openid-connect/token" | jq -r .access_token)
uid=$(curl -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  -d '{"username":"mb-user","firstname":"mb","lastname":"user","email":"mb-user@mustbreak.invalid","email_verified":true}' \
  "http://11.250.0.2:3333/realms/master/users" | jq -r .data.id)
curl -X PUT -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  -d '{"value":"mb-password-Secure-1!","temporary":false,"credential_type":"password"}' \
  "http://11.250.0.2:3333/realms/master/users/$uid/reset-password" >/dev/null

mb_run MB-05,MB-06,MB-07,MB-08,MB-09,MB-10,MB-11,MB-14,MB-15,MB-16,MB-19
mb_compare
