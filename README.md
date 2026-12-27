# Fikua Sign

**State:** Sandbox · running for the test environments of Fikua Ohvea and other systems. What anyone can see: [trust.fikua.com](https://trust.fikua.com/en/).

> **Sandbox project.** Fikua is not a trust service provider. The certificates it signs with are test certificates and have no legal validity.

Spring Boot service implementing the [Cloud Signature Consortium (CSC) API](https://cloudsignatureconsortium.org/resources/), exposing both **CSC v1 (1.0.3.0)** and **CSC v2 (2.1.0.1)** as strict, version-conformant surfaces in parallel (`/csc/v1/...` and `/csc/v2/...`). Initial mode is a **mock Trust Service Provider (TSP)** for local development and CI testing of remote signing flows used by Issuer/EBW components in the EUDI Wallet stack. It signs with the European Commission's DSS libraries.

> [!NOTE]
> **Two things are called DSS.** *Fikua Sign*, formerly *Fikua DSS*, is this service. Its repository is `fikua-sign-service` (formerly `fikua-digital-signature-service`); its image, hostname and configuration still say `fikua-digital-signature-service` and `dss`. *EU DSS* is the European Commission's library and demonstrations ([esig/dss](https://github.com/esig/dss)). Fikua Sign uses the EU DSS libraries; a relying system may also run the EU DSS demonstrations on its own to validate trust. They are different deployments.

> [!WARNING]
> **Mock mode is for development and testing only.** It accepts static client secrets and signs with test certificates. **Never deploy this as a real (qualified) TSP** and never feed it a production e-seal certificate.

## Users and credentials

The model is CSC v2's: a **user** is an OAuth2 client (`client_credentials`) and owns one or more **credentials**, each a certificate with its private key, unlocked with its own password. A user's access token only ever lists, inspects, authorizes or signs with **its own** credentials: every call resolves the user from the token, and a credential is used only when it belongs to that user and a SAD for it was issued to that user. See `UserIsolationTest`.

One user per calling system (the Lab issuer, verifier and Wallet Provider are three users), so a leaked token cannot sign with another system's key.

## Keys and certificates

- **Credentials of the database** (since 0.12.0, [#9](https://github.com/fikua/fikua-sign-service/issues/9)): Fikua Sign creates the key of each credential, gives a CSR, and activates the credential when it receives the certificate a CA issued for that key. Private keys are never imported or returned. A credential waiting for its certificate does not sign, and revoking one destroys its key. See [Key store](#key-store).
- **Credentials of the configuration** (`DSS_USERS_<n>_*`): certificate and key are files mounted at `/certs/`, until they are replaced.

Architecture, decisions (PKI, users and Keycloak, key custody) and status: [fikua-docs, Fikua Trust](https://github.com/fikua/fikua-docs/tree/main/docs/fikua-trust) (Sandbox project).

## Endpoints

Both CSC versions are exposed side-by-side; pick the path prefix that matches your client's CSC version.

### CSC v1 API (1.0.3.0)

| Method | Path                            | Description                                |
| ------ | ------------------------------- | ------------------------------------------ |
| POST   | `/oauth2/token`                 | OAuth2 `client_credentials` token endpoint (shared) |
| GET    | `/csc/v1/info?lang=`            | Service information (GET in v1)            |
| POST   | `/csc/v1/credentials/list`      | List available credentials                 |
| POST   | `/csc/v1/credentials/info`      | Credential and certificate info (`authMode`/`PIN`/`OTP`/`multisign`/`lang`) |
| POST   | `/csc/v1/credentials/authorize` | Get SAD using `PIN` + `OTP` strings        |
| POST   | `/csc/v1/signatures/signHash`   | Sign pre-computed hash(es) (`hash` + `hashAlgo`) |

v1 has no `signDoc` endpoint — it is not defined by the 1.0.3.0 spec.

### CSC v2 API (2.1.0.1)

| Method | Path                            | Description                                |
| ------ | ------------------------------- | ------------------------------------------ |
| POST   | `/oauth2/token`                 | OAuth2 `client_credentials` token endpoint (shared) |
| POST   | `/csc/v2/info`                  | Service information (POST in v2)           |
| POST   | `/csc/v2/credentials/list`      | List available credentials                 |
| POST   | `/csc/v2/credentials/info`      | Credential and certificate info (`auth` object) |
| POST   | `/csc/v2/credentials/authorize` | Get SAD using `authData: [{id, value}]` array |
| POST   | `/csc/v2/signatures/signHash`   | Sign pre-computed hash(es) (`hashes` + `hashAlgorithmOID`) |
| POST   | `/csc/v2/signatures/signDoc`    | Sign document(s) — v2 only: JAdES (`J`), CAdES (`C`) or XAdES (`X`), baseline B |

### CSC v1 vs v2 contract divergences

| Concern                                    | v1 (1.0.3.0)                                      | v2 (2.1.0.1)                                  |
| ------------------------------------------- | -------------------------------------------------- | ---------------------------------------------- |
| `signatures/signHash` hash field            | `hash: List<String>`                              | `hashes: List<String>`                        |
| `signatures/signHash` algorithm OID field   | `hashAlgo: String`                                | `hashAlgorithmOID: String`                    |
| `credentials/authorize` auth secret         | `PIN: String` + `OTP: String`                     | `authData: [{id, value}]` array               |
| `credentials/info` response auth model      | `authMode` + `PIN` + `OTP` + `multisign` + `lang` | `auth: {mode, expression, objects[]}` object  |
| `info` HTTP method                          | `GET ?lang=`                                      | `POST` body                                   |
| `signatures/signDoc` endpoint               | Not defined                                       | Defined (supports `documents` or `documentDigests`) |

### Signatures (EU DSS 6.5)

Signing uses the European Commission's DSS libraries (`dss-token`, `dss-jades`, `dss-cades`).

- **ES256 only** (ECDSA P-256 with SHA-256, the algorithm HAIP requires): every credential's key must be EC P-256, or the service does not start.
- **signHash**: the credential's key signs the client's SHA-256 digest (`SignatureTokenConnection.signDigest`); the signature is ASN.1 DER. `hashAlgorithmOID` (v2) or `hashAlgo` (v1) must be SHA-256 (`2.16.840.1.101.3.4.2.1`) or absent; anything else, or a hash that is not 32 bytes, answers 400.
- **signDoc**, `documents` mode: `signature_format` `J` returns an enveloping JAdES-B-B (compact JWS) in `DocumentWithSignature`; `C` a detached CAdES-B-B in `SignatureObject`; `X` an enveloped XAdES-B-B of an XML document in `DocumentWithSignature`. An ETSI TS 119 612 Trusted List (root `TrustServiceStatusList`) gets the signature that clause B.1 of the TS requires (EU DSS's Trusted List profile: whole-document reference with the enveloped-signature and exclusive canonicalization transforms); any other XML a plain enveloped signature, and a document that is not well-formed XML or has a DOCTYPE answers 400. Only `AdES-B-B` is produced (no timestamps). Without `signature_format`, the raw signature of the document in both fields (the pre-0.7.0 behaviour). `P` answers 400.
- **signDoc**, `documentDigests` mode: signed as in signHash.
- **Certificate in force**: `credentials/authorize`, `signHash` and `signDoc` answer 400 `invalid_request` when the credential's certificate has expired or is not yet valid, also with a SAD issued before. The password is checked first: a wrong one says nothing about the certificate. A credential of the database signs again as soon as its renewed certificate is installed; one of the configuration needs the new PEM file and a restart.

The reference OpenAPI specs are bundled in this repo at [`csc_openapi_1.0.3.0.json`](csc_openapi_1.0.3.0.json) and [`csc_openapi_2.1.0.1.yaml`](csc_openapi_2.1.0.1.yaml). The published v2.1.0.1 spec has internal inconsistencies between `required` lists and `properties` blocks (e.g. `input-signatures-signhash.required` lists `hash` but `properties` only defines `hashes`); this implementation follows `properties` consistently.

### Observability and operations

| Method | Path                | Description                                                            |
| ------ | ------------------- | ---------------------------------------------------------------------- |
| GET    | `/health`           | Spring Boot Actuator health (cert validity + signing key + readiness)  |
| GET    | `/health/liveness`  | Kubernetes-style liveness probe                                        |
| GET    | `/health/readiness` | Readiness probe (includes the `certificate` indicator)                 |
| GET    | `/info`             | Build, Java and OS metadata                                            |
| GET    | `/v3/api-docs`      | OpenAPI 3 specification (only with `SPRINGDOC_ENABLED=true`)           |
| GET    | `/swagger-ui.html`  | Swagger UI (only with `SPRINGDOC_ENABLED=true`)                        |

## Configuration

All settings via environment variables. The container does **not** ship with any certificate inside — you must mount your own at `/certs/`.

| Variable      | Default | Description |
| ------------- | ------- | ----------- |
| `SERVER_PORT` | `9090`  | HTTP port |
| `TOKEN_TTL`   | `3600`  | Access token lifetime (seconds) |
| `SAD_TTL`     | `300`   | SAD lifetime (seconds) |
| `DSS_OAUTH_ISSUER` | | Issuer of the authorization server whose access tokens (JWT, ES256) are accepted besides the service's own; empty, none |
| `DSS_OAUTH_JWKS_URI` | | Its JWK set (required with an issuer) |
| `DSS_OAUTH_AUDIENCE` | | The audience those tokens must carry (required with an issuer) |
| `DSS_DATABASE_URL` | | JDBC URL of the PostgreSQL database of users and credentials; unset, only the users of the configuration |
| `DSS_DATABASE_USERNAME`, `DSS_DATABASE_PASSWORD` | | Its role, owner of the schema |
| `DSS_KEYS_PKCS11_LIBRARY` | | PKCS#11 library of the token that keeps the keys; in the image, `/usr/lib/softhsm/libsofthsm2.so`. Unset, the keys are in the database |
| `DSS_KEYS_PKCS11_PIN` | | The token's user PIN (required with the library) |
| `DSS_KEYS_PKCS11_SLOT_LIST_INDEX` | `0` | The token's position in the library's slot list |
| `DSS_KEYS_MASTER_KEY` | | Master key of the keys in the database, 32 random bytes in Base64 (`openssl rand -base64 32`). Without it and without a PKCS#11 library, no key store |
| `DSS_KEYS_PREVIOUS_MASTER_KEY` | | The one it replaces, while it is being changed |
| `DSS_KEYS_ACCEPTED_CAS_<n>` | | PEM files with the CAs whose certificates are installed (`file:/certs/...`) |

A token of the authorization server acts as the user whose `client-id` is its `azp`.

Users and credentials come from indexed variables, which replace the whole `dss.users` list (the default is one local development user, `mock-client` with `mock-credential-001`):

```bash
DSS_USERS_0_CLIENT_ID=fikua-issuer
DSS_USERS_0_CLIENT_SECRET=<secret>
DSS_USERS_0_CREDENTIALS_0_ID=fikua-credential-001
DSS_USERS_0_CREDENTIALS_0_PASSWORD=<password>
DSS_USERS_0_CREDENTIALS_0_CERTIFICATE_CERT_PATH=file:/certs/fikua/fikua-eseal-chain.pem
DSS_USERS_0_CREDENTIALS_0_CERTIFICATE_KEY_PATH=file:/certs/fikua/fikua-eseal.key
```

Credential ids are unique across users. Every credential key must be EC P-256 (ES256 only).

Every credential's certificate and key must be mounted read-only into the container; the image never bakes in any cert material (see [Certificates — never bake into the image](CLAUDE.md)). Secrets (`*_CLIENT_SECRET`, `*_CREDENTIAL_PASSWORD`) are only ever supplied via environment variables backed by a gitignored `.env` file (or the platform's secret store) — never hardcoded in source or compose defaults.

## Quick start

### Generate a mock certificate (local development only)

```bash
mkdir -p certs
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
    -keyout certs/mock-eseal.key -out certs/mock-eseal.crt \
    -sha256 -days 3650 -nodes \
    -subj "/C=ES/O=Fikua/CN=Fikua Mock e-Seal (test only)"
```

### Run with Docker (published image)

```bash
docker run --rm -p 9090:9090 \
    -v "$(pwd)/certs:/certs:ro" \
    fikua/fikua-digital-signature-service:latest
```

### Run with Docker Compose (local build)

```bash
docker compose up --build
```

Service listens at `http://localhost:9090`.

### Build locally

```bash
./gradlew bootJar
java -jar build/libs/fikua-digital-signature-service-0.3.1.jar \
    --dss.certificate.cert-path=file:./certs/mock-eseal.crt \
    --dss.certificate.key-path=file:./certs/mock-eseal.key
# (the boot JAR name follows rootProject.name + version in settings.gradle / build.gradle)
```

## Issuer / client configuration

Configure the calling service (Issuer, EBW…) to use this DSS via its runtime signing config:

```bash
curl -X PUT http://localhost:8080/internal/signing/config \
    -H "Content-Type: application/json" \
    -d '{
      "provider": "csc-sign-hash",
      "remoteSignature": {
        "type": "cloud",
        "url": "http://localhost:9090",
        "clientId": "mock-client",
        "clientSecret": "mock-secret",
        "credentialId": "mock-credential-001",
        "credentialPassword": "mock-password"
      }
    }'
```

## Key store

The service creates the keys of the credentials and they never leave it (fikua-docs ADR 0022): there is no import and no export. They are in a PKCS#11 token (SoftHSM2, fikua-docs ADR 0023) when `DSS_KEYS_PKCS11_LIBRARY` is set, and in the database otherwise.

### PKCS#11 token

Each key is generated in the token, sensitive and not extractable, and only signs there. The service uses the JDK's PKCS#11 provider; a real HSM replaces SoftHSM2 by changing the library and the PIN. SoftHSM2 keeps the token in `/var/lib/softhsm/tokens`: a volume, in the backup, with files encrypted with a key derived from the PIN. Without the PIN **no key can be recovered**: keep a copy of it apart from the backup.

The token is created once, with a user PIN and a security officer PIN (only to change the user PIN):

```bash
docker compose run --rm --entrypoint softhsm2-util dss \
  --init-token --free --label fikua-sign --pin <user PIN> --so-pin <SO PIN>
```

Each key has a placeholder certificate, self-signed in the token, because the provider finds keys only through one. It names the key with the credential id and nobody trusts it; the credential's certificate is in the database.

**Moving the keys from the database**, once, with the service stopped and a copy of the database made before. With both `DSS_KEYS_MASTER_KEY` and the token configured:

```bash
docker compose run --rm -e DSS_COMMAND=migrate-keys-to-pkcs11 \
  -e DSS_TRUSTED_LISTS_ENABLED=false -e SPRING_MAIN_WEB_APPLICATION_TYPE=none dss
```

Each key is imported as not extractable, checked against its public key, and deleted from the database after a test signature. It can run again after a failure. While any key is left in the database, the service refuses to start with the token. Then remove `DSS_KEYS_MASTER_KEY`; a copy of the database from before still needs it.

### Keys in the database

Encrypted with a data key each, and the data keys with the master key. A copy of the database is useless without the master key, and without the master key no key can be recovered: keep a copy of it apart from both.

To change the master key without stopping: set the new one as `DSS_KEYS_MASTER_KEY` and the old one as `DSS_KEYS_PREVIOUS_MASTER_KEY`, and restart. At start the data keys are encrypted again with the new one (the log says how many); the credentials' keys do not change. Then remove the old one and restart. Backups made before still need the old one.

### List signers

The only credentials with a self-signed certificate (ETSI TS 119 612, 5.7.1; fikua-docs ADR 0022) are created by the operator on the server, never by the API. The user must exist. The command prints the public certificate and, only then, the credential's password:

```bash
docker compose run --rm -e DSS_COMMAND=create-list-signer \
  -e DSS_TRUSTED_LISTS_ENABLED=false -e SPRING_MAIN_WEB_APPLICATION_TYPE=none \
  -e DSS_LIST_SIGNER_USER=<client id> -e DSS_LIST_SIGNER_CREDENTIAL=<credential id> \
  -e DSS_LIST_SIGNER_COUNTRY=ES -e DSS_LIST_SIGNER_ORGANISATION="<scheme operator>" \
  -e DSS_LIST_SIGNER_COMMON_NAME="<name>" dss
```

## Administration API

On its own port, with nothing else there and nowhere else, only when `DSS_ADMIN_PORT` is set. It needs the database, the key store and:

| Variable | Description |
| --- | --- |
| `DSS_ADMIN_PORT` | Its port; never routed to the public |
| `DSS_ADMIN_ISSUER`, `DSS_ADMIN_JWKS_URI`, `DSS_ADMIN_AUDIENCE` | Whose tokens it accepts, and for which audience |
| `DSS_ADMIN_GROUP` | The group of the token's `groups` that gets in (`dss-admins`) |
| `DSS_ADMIN_KEYCLOAK_URL`, `DSS_ADMIN_KEYCLOAK_CLIENT_SECRET` | The Keycloak whose clients it manages, with the service account `fikua-sign-admin` (`manage-clients`) of realm `dss` |

| | `/admin/v1` |
| --- | --- |
| `GET /me`, `/users`, `/users/{id}`, `/credentials` | Read |
| `POST /users` | A user: its client, its first credential and its key. Answers the four values, once |
| `PUT /users/{id}` | Takes a user of the configuration under administration |
| `PATCH /users/{id}` | `{"active": false}`: refused at once, also with the tokens it has |
| `POST /users/{id}/secret` | A new client secret; the old one stops at once |
| `POST /users/{id}/credentials` | Another credential, with a new key |
| `GET /credentials/{id}/csr`, `PUT /credentials/{id}/certificate` | The CSR and the certificate; the same key again is a renewal |
| `POST /credentials/{id}/password` | A new password; `{"overlapHours": 24}` keeps the old one that long |
| `DELETE /credentials/{id}` | Revokes it and destroys its key |

## Signing flow

```text
Client                                  DSS
  │                                      │
  ├─ POST /oauth2/token ────────────────►│  Basic auth, client_credentials
  │◄─── access_token ────────────────────┤
  │                                      │
  ├─ POST /csc/v2/credentials/info ─────►│  Bearer token
  │◄─── certificate chain + key info ────┤
  │                                      │
  ├─ POST /csc/v2/credentials/authorize ►│  hash + password
  │◄─── SAD ─────────────────────────────┤
  │                                      │
  ├─ POST /csc/v2/signatures/signHash ──►│  SAD + hash
  │◄─── signature ───────────────────────┤
```

## Production readiness

- **Health** at `GET /health` in `application/health+json` (fikua-docs OBS-17), statuses only. The Actuator, with its details, is on the internal management port 9091. A custom `certificate` component of the configuration reports `warn` (200) when a certificate has expired or is not yet valid: only that credential stops signing, and the container stays healthy for the other clients.
- **Structured logging**: `logstash-logback-encoder` emits JSON in production and a human-readable line in `local` / `dev` profiles. Bootstrap noise from autoconfigure, Tomcat, OpenTelemetry and Springdoc is demoted to WARN; the Spring banner is off.
- **Correlation**: every response carries an `X-Request-Id` header (honours an incoming one or generates a UUID). The same id is in the MDC alongside OTEL `trace_id` / `span_id`.
- **OpenTelemetry** (fikua-docs conv-observability.md): the OpenTelemetry Spring Boot starter exports traces, metrics and logs over OTLP/HTTP with semantic-convention names. Exporters default to `none`; the deployment sets `OTEL_EXPORTER_OTLP_ENDPOINT` and `OTEL_{TRACES,METRICS,LOGS}_EXPORTER=otlp`. `service.version` is the build's version (build-info). Log values are SLF4J key-value pairs (`log.atWarn().addKeyValue(...)`): each one becomes a log attribute. Audit events and the `dss.business.operations` counter: `AuditEvents`.
- **Security headers**: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Strict-Transport-Security` and `Cache-Control: no-store` on every response.
- **Graceful shutdown** (30 s phase) plus a global `@RestControllerAdvice` that maps known framework exceptions and unexpected errors to a typed `ErrorResponse`.

## EU trusted lists

A local copy of the EU List of Trusted Lists and the national lists (ETSI TS 119 612, `TrustedLists`), the base for validating certificates (fikua-docs ADR 0021). After the start a background thread loads the copy from `/var/lib/dss/trusted-lists` and then downloads what changed, every 6 hours; the first full load takes a few minutes with 1 CPU. The lists are verified one at a time, so signing keeps its turn on that CPU. A list is downloaded only when the SHA-256 its publisher puts next to it (`.sha2`, clause 6.1) differs from the copy, or the copy is a day old; about a third of the lists have no usable `.sha2` and are downloaded every time. The LoTL signature is checked against the signers announced in the Official Journal (`src/main/resources/trust/eu-lotl-signers.p12`, public certificates from the EU DSS demonstrations, OJ C/2026/1944); a list with an invalid signature or expired is not trusted. `/health` reports `trustedLists` as `warn` while the copy is missing or older than 26 h.

| Property | Default |
| --- | --- |
| `dss.trusted-lists.enabled` | `true` |
| `dss.trusted-lists.lotl-url` | `https://ec.europa.eu/tools/lotl/eu-lotl.xml` |
| `dss.trusted-lists.official-journal-url` | `https://eur-lex.europa.eu/eli/C/2026/1944/oj` |
| `dss.trusted-lists.cache-directory` | `/var/lib/dss/trusted-lists` |
| `dss.trusted-lists.refresh` | `PT6H` |
| `dss.trusted-lists.max-age` | `PT26H` |

When the Commission announces new LoTL signers in a new OJ publication, update the URL and the keystore (from the EU DSS demonstrations).

## OpenAPI / Swagger

Off by default, so production never publishes them; set `SPRINGDOC_ENABLED=true` to turn them on locally.
Spec is at [`/v3/api-docs`](http://localhost:9090/v3/api-docs); the interactive UI is at [`/swagger-ui.html`](http://localhost:9090/swagger-ui.html). The OAuth2 `client_credentials` flow is declared, so you can use the "Authorize" button in the UI to mint a token against `/oauth2/token` and call the rest of the endpoints from the browser.

## Tech stack

- Java 25 (Gradle toolchain)
- Spring Boot 4.2 + Spring Boot Actuator
- EU DSS 6.5.1 (signatures: token, JAdES, CAdES, XAdES)
- BouncyCastle 1.87 (key loading, through DSS)
- Nimbus JOSE+JWT 10.10 (access token validation)
- springdoc-openapi 3.2 (OpenAPI + Swagger UI)
- OpenTelemetry Java instrumentation 2.34 (Spring Boot starter)
- Logback + logstash-logback-encoder 9.0 (JSON logs)

## Releases

- **Image:** `ghcr.io/fikua/fikua-digital-signature-service`.
- **CI:** `.github/workflows/ci.yml` (shared workflows) publishes `latest` and `sha-<short>` on every push to `main`, and `X.Y.Z` on every `vX.Y.Z` tag.
- **Version:** the `vX.Y.Z` tag is the release. The image build passes it to Gradle (`VERSION` → `-PreleaseVersion`); other builds are `0.0.0-dev`.
- **Scheduled release:** `.github/workflows/release.yml` runs every Monday. It releases the next patch version when `main` changed since the last tag, or when that image has fixable HIGH/CRITICAL OS findings (fikua-platform-ci-workflows, "Scheduled release"). A minor or major release is still a tag pushed by hand.
- **Deploy:** not from this repository. `fikua-platform-iac/projects/fikua-digital-signature-service/compose.yaml` pins a release and Renovate merges each new patch, which deploys it (fikua-docs ADR 0019).
- Multi-arch: `linux/amd64` + `linux/arm64`.

## Contributing

Conventional Commits, squash-merge to `main`. PRs welcome — please keep mock-mode and (future) real-TSP paths cleanly separated.

## License

Proprietary, source available. You may read the code; any other use needs prior written permission. See [LICENSE](LICENSE) and, for third-party software, [NOTICE](NOTICE). Versions published under Apache-2.0 keep that licence.

Licensing contact: <hola@fikua.com>.

## References

- CSC API v2.0 specification: <https://cloudsignatureconsortium.org/resources/>
- DSS (European Commission): <https://github.com/esig/dss>
