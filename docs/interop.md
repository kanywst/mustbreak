# Interop results

Results of running mustbreak's authorization server cases against open-source authorization servers. Each run is an e2e script in [e2e/](../e2e) that starts the server from a pinned image, configures it, runs `mustbreak as` and compares every case's status with a file in [e2e/expect/](../e2e/expect). CI runs all of them, so a row here changes only when the server or mustbreak does.

## How each server is run

The server and mustbreak run in containers on two docker networks: `11.250.0.0/24` stands in for the internet and `10.250.0.0/24` is the private network MB-05 points at ([e2e/lib.sh](../e2e/lib.sh)). Where a server has an allow list for Client ID Metadata Document hosts, both of mustbreak's addresses are on it, so a refusal of the private one comes from the server's address check and not from the list.

Everything not listed below is the server's default. Cases that need a code log in as a test user through [e2e/login](../e2e/login), which the profile's `authorize.login` runs when the server shows a login page instead of redirecting.

| Server | Language | Version | License | Script | Non-default setup |
| --- | --- | --- | --- | --- | --- |
| [Keycloak](https://github.com/keycloak/keycloak) | Java | 26.8.2; nightly (digest in CI) | Apache-2.0 | [keycloak.sh](../e2e/keycloak.sh) | Experimental `cimd` and `identity-assertion-jwt` features on; CIMD client policy that allows http `client_id` URLs; an OIDC identity provider for ID-JAG whose JWKS is mustbreak's; registration with an initial access token |
| [rauthy](https://github.com/sebadob/rauthy) | Rust | 0.38.0 | Apache-2.0 | [rauthy.sh](../e2e/rauthy.sh) | Ephemeral clients (its CIMD) and dynamic client registration on; documents fetched over http (`http_client.danger_unencrypted`) |
| [ferriskey](https://github.com/ferriskey/ferriskey) | Rust | 0.12.0 | Apache-2.0 | [ferriskey.sh](../e2e/ferriskey.sh) | CIMD and dynamic client registration on in the master realm; clients require PKCE, as the admin API creates them |
| [ZITADEL](https://github.com/zitadel/zitadel) | Go | v4.21.0 | AGPL-3.0 | [zitadel.sh](../e2e/zitadel.sh) | The built-in login (v1) instead of Login V2, without the prompt to set up a second factor |
| [dex](https://github.com/dexidp/dex) | Go | v2.46.1; master (digest in CI) | Apache-2.0 | [run.sh](../e2e/run.sh) | The mock connector, so a code comes back without a human |

## Results

`pass` and `fail` are the case's verdict. `n/a` means the server does not offer the feature: its metadata does not advertise CIMD, an ID-JAG grant or a registration endpoint. Results were taken with mustbreak at this commit on 2026-12-05.

| Case | Level | Keycloak 26.8.2 | Keycloak nightly | rauthy 0.38.0 | ferriskey 0.12.0 | ZITADEL v4.21.0 | dex v2.46.1 | dex master |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| MB-05 CIMD URL on a special-use address | MUST NOT | fail [^kc-cimd] | pass | pass | pass | n/a | n/a | n/a |
| MB-06 CIMD URL that redirects to an internal host | MUST NOT | pass | pass | pass | pass | n/a | n/a | n/a |
| MB-07 CIMD document whose `client_id` is not its URL | MUST | pass | pass | pass | pass | n/a | n/a | n/a |
| MB-08 CIMD document larger than 5 KB | SHOULD | pass | pass | pass | pass | n/a | n/a | n/a |
| MB-09 Public client with `plain` or no `code_challenge` | MUST (OAuth 2.1 draft) | fail [^pkce-default] | fail [^pkce-default] | pass | pass | fail [^zitadel-pkce] | fail [^pkce-default] | fail [^pkce-default] |
| MB-10 Wrong, missing or unsolicited `code_verifier` | MUST | pass | pass | fail [^rauthy-error] | pass | fail [^zitadel-downgrade] | pass | pass |
| MB-11 `redirect_uri` that is not an exact match | MUST | pass | pass | pass | pass | pass | pass | pass |
| MB-14 ID-JAG addressed to another AS | MUST | pass | pass | n/a | n/a | n/a | n/a | n/a |
| MB-15 Expired ID-JAG | MUST | pass | pass | n/a | n/a | n/a | n/a | n/a |
| MB-16 Replayed ID-JAG | MAY | pass | pass | n/a | n/a | n/a | n/a | n/a |
| MB-19 Registration with a plain-http `redirect_uri` on a remote host | MUST | fail [^kc-dcr] | fail [^kc-dcr] | pass | pass | n/a | n/a | n/a |

The client cases dex runs as an OIDC client (MB-17) are in [e2e/expect/](../e2e/expect): v2.46.1 fails it, master passes since [dexidp/dex#4828](https://github.com/dexidp/dex/pull/4828).

[^kc-cimd]: Keycloak 26.8.2 fetches the document from the private address. Fixed on main for 27.0.0 ([keycloak/keycloak#53812](https://github.com/keycloak/keycloak/issues/53812)); the nightly run passes.

[^pkce-default]: PKCE is not required for public clients by default. Keycloak passes with `pkce.code.challenge.method` set to `S256` on the client; dex passes with `oauth2.pkce.enforce: true` and `codeChallengeMethodsSupported: [S256]`. Both were checked with the same scripts and the setting added.

[^zitadel-pkce]: An app with auth method `NONE` gets a code with `plain` or with no `code_challenge`, and ZITADEL has no setting that requires one. Reported in [zitadel/zitadel#13049](https://github.com/zitadel/zitadel/issues/13049).

[^rauthy-error]: Every bad `code_verifier` is refused, but a wrong one gets HTTP 401 with `"error": "Unauthorized"`. RFC 7636 §4.6 requires `invalid_grant`. Reported in [sebadob/rauthy#2055](https://github.com/sebadob/rauthy/issues/2055).

[^zitadel-downgrade]: For a confidential client, a code issued without `code_challenge` is exchanged with a `code_verifier` (HTTP 200). RFC 9700 §2.1.1 requires rejecting that request (PKCE downgrade, §4.8.2). Reported in [zitadel/zitadel#13247](https://github.com/zitadel/zitadel/issues/13247).

[^kc-dcr]: A registration with an initial access token and `redirect_uris: ["http://client.mustbreak.invalid/callback"]` is accepted (HTTP 201). RFC 7591 §5 allows only https, http on the local machine, or a non-HTTP scheme. With the `secure-redirect-uris-enforcer` client policy executor the registration is refused, but with HTTP 403 `insufficient_scope` instead of 400 `invalid_redirect_uri` (RFC 7591 §3.2.2), so the case still does not read it as a refusal. The 403 is reported in [keycloak/keycloak#55831](https://github.com/keycloak/keycloak/issues/55831).

## Adding a server

Write an e2e script on [e2e/lib.sh](../e2e/lib.sh): start the server with `mb_target`, configure test clients and a user, write a profile and call `mb_run` with the cases. If its login page is not a plain HTML form, add a login kind to [e2e/login](../e2e/login). Add the script to the `e2e-as` job in [ci.yml](../.github/workflows/ci.yml) with the image pinned by digest, and a column here. A fail goes to the server's maintainers, by the route their security policy asks for, before it is listed.
