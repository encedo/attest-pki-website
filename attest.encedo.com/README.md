# attest.encedo.com

Stateless validation of Encedo HEM attestation tokens (`POST /api/system/config/attestation`, design: Jira DEV-498) and of Encedo firmware releases.
Two branches of the Encedo Root CA, two path prefixes: `/v1/device/*` (Attestation CA -> Custody CAs) and `/v1/firmware/*` (Signer CA). Neither accepts a certificate of the other.

| Method / path | Answer |
|---|---|
| `GET /` | Form: paste a JWT (or the whole `{"attestation": "..."}` reply) and optionally the device certificate, Validate |
| `POST /` | Status + tables of the JWT content (+ the device certificate) |
| `POST /v1/device/validate` | `{"jwt": "...", "crt": "...", "challenge": "..."}` (`crt`, `challenge` optional; see Challenge mode) → `{"status": "valid" \| "valid_unverified" \| "invalid", "expired": bool, "assurance": "hard" \| "soft", "scope": [...], "host": {...}}` (`assurance` with `valid`; `scope` when the token has one, DEV-542; `host` when granted, DEV-544) |
| `POST /v1/device/challenge` | `{"aud", "kid"?, "pop"?: "sig" \| "ecdh" \| "kem" \| "hpke", "type"?, "pubkey"?, "bind"?}` → `{"challenge", "expires", "request": {...}}` - see Challenge mode |
| `GET /v1/device/skid/<hex>` | `{"known": bool}` - SHA-1 (40 hex) or SHA-256 (64 hex) of `04‖x‖y` of the device key |
| `GET /v1/device/pki` | `{"certificates": [{subject, issuer, not_after, sha256, pem}]}` - root, Attestation CA, Custody CA, EPA Custody CA |
| `POST /v1/firmware/verify` | `{"cid": "Qm..."}` → `{"status": "valid" \| "invalid" \| "unavailable"}`; with `valid` also `name`, `variant`, `filename`, `signed`, `block`, `block_cid`, `user1`, `user2`, `publisher` (common names), `fws` and `app_pubkey` (base64 of the footer signature and application key) |
| `GET /v1/firmware/skid/<hex>` | `{"known": bool, "role": "User1" \| "User2" \| "Publisher"}` - keyid (SHA-256 of the DER public key, 64 hex, as in the ledger) or SKID (SHA-1 of the key, 40 hex) |
| `GET /v1/firmware/pki` | root and Signer CA (the release key certificates are not served) |

Device certificate (`crt` of `GET /api/system/config/attestation`: base64 DER, PEM, or the whole reply): when it is sent, it alone decides the device part.
It must chain device → issuing CA → Encedo Attestation CA → Encedo Root CA (pinned: SHA-256 of the DER `b28f4ee4…6e9c`), pass the CRLs of all four CAs,
and its key must be the `jwk` of the token; otherwise the status is `invalid`. The certificate date does not limit validity (a HEM cannot renew its certificate;
`openssl verify -no_check_time`). Without `crt` the SKID index below is used.
The issuing CA tells the HEM model: Encedo Custody CA for a HEM PPA, Encedo EPA Custody CA for a HEM EPA. With `valid` the answer carries `assurance`, decided by the certificate path or the index, never by the token claim: `hard` for a HEM PPA (a secure element in every HEM), `soft` for a HEM EPA (one secure element for the module).

**EPA HEM certificate (DEV-509).** On an EPA the HEM attestation certificate (`crt` of `GET /api/system/config/attestation`) is signed by ATECC slot 0 of the module, the key of the **board certificate** issued by the EPA Custody CA: issuer = board subject, AKID = board SKID. The board certificate is `CA:FALSE`, so the X.509 path is broken on purpose and `openssl verify` refuses the HEM certificate. The service checks the link itself: the board is found by the AKID in `issued/`, the HEM certificate signature verifies with the board key, the board chains to the EPA Custody CA with CRLs, and neither the board nor the HEM SKID is revoked. A revoked board (CRL or `revoked.txt`) cuts off every HEM certificate it signed. HEM certificates are not registered: an EPA token without `crt` stays `valid_unverified`.

**Reduced tokens (HEM FW 1.4.0, DEV-542).** A token asked with `scope` carries a `scope` claim: the items the HEM granted, of `key`, `assurance`, `device`, `auth`, `metadata`. The service then requires exactly those blocks: `device` = the full device block (`hwv`, `fwv`, ...), `assurance` = `device` holding only `{"assurance": "hard" | "soft"}` (never both), neither = no `device` block; `auth` listed = the `auth` block present; `key` may be listed without a key block (a generic or unknown kid). A block, or `key.label` / `key.descr` (`metadata`), present but not granted makes the token `invalid`. A `device.assurance` claim must equal the assurance of the certificate path or the index, otherwise `invalid`. The answer echoes the granted `scope`. A token without `scope` is checked as before (full `device` block).

**Host block (DEV-544).** A sixth scope item, `host`, for the bridge gateway (it registers a module from one signed token). `host` listed = a `host` block present (and a `host` block needs a `scope` claim): `hostname` (string), `allow_bridge` (bool), `bridge` present exactly when `allow_bridge` is `true`, and then the hostname is `<label>.ence.do` and `bridge` is `<label>.go.ence.do`, and `tls` when the attestation was asked over TLS: the certificate served on that connection, `names` (its SAN DNS names, at most 8, may be empty) and `spki_sha256` (standard base64 of SHA-256 over the SubjectPublicKeyInfo DER, 32 B). The answer echoes the `host` block.

**Challenge mode (attest as the verifier of a key PoP).** In the one-way mode attest checks what the token alone proves: the JWT, the device and a PoP signature. A PoP MAC (ECDH, ML-KEM keys) or export (HPKE keys, FW DEV-503) can only be checked with the secret of whoever built the HEM request, so there it is accepted unchecked (`pop.mac`, `pop.export`, 32 B). With `POST /v1/device/challenge` attest builds the request itself and keeps that secret (`lib/challenge.php`, the PoP computations of the firmware and of hem-api-tester test_13; HPKE: `lib/hpke.php`, vendored from hem-api-tester). The flow with a sequence diagram, for integrators: [docs/challenge-flow.md](docs/challenge-flow.md).

- Request: `aud` (1..64 printable ASCII); `kid` (32 hex, needed with `pop`); `pop` `sig` | `ecdh` | `kem` | `hpke`; `type` (the HEM key type) for `ecdh` (SECP256R1/384R1/521R1/256K1, CURVE25519, CURVE448), `kem` (MLKEM512/768/1024) and `hpke` (SECP256R1/384R1/521R1, CURVE25519, CURVE448, MLKEM512/768/1024); `pubkey` (base64, the `key.pubkey.primary` form) for `kem` and `hpke`; `bind` (base64, 1..64 B, caller data bound into the nonce, e.g. a WireGuard public key: nonce = SHA-256(cn("encedo-attest-challenge:v1") ‖ cn(r) ‖ cn(bind))).
- Answer: `challenge` (32 hex), `expires`, `request` = the body for the HEM `POST /api/system/config/attestation`: `nonce`, `aud`, `kid`, `pop_args` (`{}`, `verifier_eph_pub`, `ciphertext` or `enc`); the caller may add `scope` / `include_metadata`. 400 on a bad field, 503 `busy` with too many open challenges (5000), 429 from nginx (10 a minute per IP, burst 5).
- `validate` with `challenge`: the challenge is used up by the call, whatever the outcome (unknown, used or older than 300 s → `{"status": "invalid", "challenge": "unknown"}`). On top of the usual checks the token must carry the challenge `nonce` and `aud`, the asked `kid`, and the asked PoP, which must check out (for `kem` / `hpke` on the key of the challenge `pubkey`). The fresh nonce proves freshness, so a token past its `exp` (a device clock not set) is not made invalid; `expired` is still reported. The answer adds `pop` (`signature` | `mac` | `export` | `none`), `skid` (SHA-1 of the device key), `key` (`kid`, `type`, `pubkey`) and `bind`.
- Open challenges live in SQLite on the container tmpfs (`ATTEST_CHALLENGES`, default `/tmp/attest_challenges.sqlite`); a restart drops them.

Status:
- `valid`: the JWT is intact (ES256 by its `jwk`, header `kid` = hash of `jwk`, claims, signature PoP if present) and the device key belongs to a not revoked Encedo device certificate (the `crt` sent, or the index).
- `valid_unverified`: the JWT is intact, the device key is not known.
- `expired: true` next to either: past `exp` (the token says so itself).
- `invalid`: anything else, including a revoked device. No reason is given.

A `pop.mac` (ECDH / KEM PoP) needs the verifier's ephemeral secret and is not checked here; [`attest_verify`](../attest_verify/) does it on the verifier side.

Nothing is stored and no JWT is logged. Body limit 24 KB. Every answer carries `Content-Length`. CORS (`*`, with preflight) on every `/v1/` path, so the SDK can call them from a page.

## Firmware releases (`/v1/firmware/verify`)

The image is read from IPFS through the gateway (`ATTEST_IPFS_GATEWAY`, default `https://ipfs.encedo.com/ipfs/`) and its CIDv0 is
recomputed here (UnixFS, dag-pb, 256 KiB chunks, as `ipfs add` makes it), so the gateway is not trusted. Then:
1. the footer (128 KiB bootloader or 1 MiB firmware) and its Ed25519 publisher signature over `sha512(body || footer[0:192])`;
2. the publisher key holds a certificate of the Encedo Signer CA with `OU=Publisher` and the publisher EKU;
3. the ledger block named by the footer `CID` (under the publisher signature) is read the same way, its CID recomputed;
   its `publisher_keyid` is the footer key;
4. its `user1_keyid` and `user2_keyid` hold Signer CA certificates with `OU=User1` / `OU=User2` and the operator EKU, two different keys.

Every certificate chains to the pinned root through the Signer CA, passes the root and Signer CA CRLs, and carries the policy
`2.25.295977715113280988002148314551091508392.1`. As for devices, certificate dates do not limit validity (`-no_check_time`);
revocation does, so revoking a release key invalidates the releases it approved or signed. `invalid` gives no reason;
`unavailable` means the gateway or the synced PKI is missing.

## Data (read-only)

```
pki/*.pem        Encedo CA certificates (root-ca, attestation-ca, custody-ca, epa-custody-ca, signer-ca from tools/sync_pki.php)
crl/*.crl.pem    CRLs of the five CAs (tools/sync_pki.php)
issued/*.pem     issued device certificates (input of the index)
revoked.txt      revoked SKIDs, one hex per line (device, board, or an EPA HEM certificate key)
signer/*.pem     certificates of the firmware release keys (Signer CA; copied from the CA, never served)
data/index.sqlite  built by tools/build_index.php, the only thing the service reads for lookups
```

`php tools/sync_pki.php [https://pki.encedo.com]` fetches the CA certificates and CRLs into `ATTEST_DATA` (default: the project root): every file is checked
against `SHA256SUMS`, the root against the pinned fingerprint, the chain and CRLs with `openssl verify`, and only then replaced. Run it daily from cron.

`php -d extension=pdo_sqlite tools/build_index.php [issued_dir] [revoked.txt] [out.sqlite]` rebuilds the index (written to a temp file, then renamed). DEV-509: the index has the HEM model of each certificate and a table of the revoked SKIDs; the service needs an index built by this version (`deploy.sh attest` / `refresh` rebuilds it).
The SKID is computed from the certificate public key, not taken from the subjectKeyIdentifier extension.

## Run locally (Windows, PHP 8.4)

```
php tools/make_test_pki.php [--jwt <token file>]          # TEST ONLY: throw-away CA + device certificates (+ one for the jwk of a real token)
php -d extension=pdo_sqlite tools/build_index.php
php -d extension=pdo_sqlite -S localhost:8080 public/index.php
php tools/sync_pki.php
php -d extension=pdo_sqlite tests/run.php [real-token-file [real-crt-file]]
```

`pdo_sqlite` is shipped with PHP but not enabled in the default `php.ini`; `-d extension=pdo_sqlite` loads it for one run.
Ed448 / ML-DSA PoP checks use the openssl CLI ≥ 3.5 (`ENCEDO_OPENSSL`, default: Git for Windows ucrt64, then `openssl` in PATH).

## Docker

```
docker build -t attest-service .
docker run -p 8080:8080 -v /srv/attest:/data:ro attest-service      # /srv/attest/pki/*.pem, /srv/attest/data/index.sqlite
```

## Offline validation in an SDK

1. Read `crt` from the device (`GET /api/system/config/attestation`) and `/v1/device/pki` (cache it).
2. Check the JWT signature with `jwk`, that `jwk` is the public key of `crt`, and the chain `crt` → intermediate → root.
3. Optionally `GET /v1/device/skid/<hex>` (known, not revoked). Only the SKID leaves the client.
