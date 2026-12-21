# attest.encedo.com: challenge mode

In challenge mode attest.encedo.com acts as a third party that both sides trust. It builds the attestation request for an Encedo HEM and keeps the verifier secret. Later it checks the token the HEM returned, including the key's proof of possession (PoP).

The plain one-way mode (`POST /v1/device/validate` with only `jwt` and `crt`) can check the token, the device and a PoP signature. Two kinds of PoP are different:

- a MAC, for ECDH and ML-KEM keys;
- an HPKE export, for HPKE keys.

Only whoever built the request holds the secret needed to check these two. In challenge mode attest builds the request, so attest can check them.

## Flow

```mermaid
sequenceDiagram
    autonumber
    participant C as Client<br/>(your app or SDK)
    participant A as attest.encedo.com<br/>(trusted third party)
    participant H as Encedo HEM<br/>(device key, attested key)

    C->>A: POST /v1/device/challenge<br/>{aud, kid, pop, type, pubkey, bind}
    Note over A: nonce: 32 random bytes, or bound to bind<br/>pop_args: ephemeral ECDH key, ML-KEM ciphertext<br/>or HPKE enc for the attested key<br/>keeps the verifier secret (300 s, used once)
    A-->>C: {challenge, expires, request}
    C->>H: POST /api/system/config/attestation<br/>body: request (scope may be added)
    Note over H: signs the token with the device key (ES256)<br/>nonce and aud inside<br/>PoP with the key kid: signature, MAC or HPKE export
    H-->>C: {"attestation": JWT}
    opt device certificate
        C->>H: GET /api/system/config/attestation
        H-->>C: {"crt": ...}
    end
    C->>A: POST /v1/device/validate<br/>{jwt, crt, challenge}
    Note over A: takes the challenge (gone after this call)<br/>JWT signature, crt chain to Encedo Root CA, CRLs<br/>nonce, aud and kid as in the challenge<br/>PoP checked with the kept secret
    A-->>C: {status, assurance, pop, skid, key, bind}
```

The examples below follow one case end to end: an X25519 key on the HEM, proven with ECDH, with a WireGuard public key bound into the nonce. Long base64 values are shortened with `…`.

## 1. Ask for a challenge

`POST https://attest.encedo.com/v1/device/challenge`

```json
{
  "aud": "wg.example",
  "kid": "9a1e4c7b0d2f48e6a3b5c19d7e0f2a64",
  "pop": "ecdh",
  "type": "CURVE25519",
  "bind": "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="
}
```

Request fields (a JSON object, at most 24 KB):

| field | type | required | meaning |
|---|---|---|---|
| `aud` | string | yes | 1..64 printable ASCII. The audience the HEM puts into the token. |
| `kid` | string | with `pop` | The HEM key to attest (32 hex). The token must carry this key. |
| `pop` | string | no | `sig`, `ecdh`, `kem` or `hpke`. The PoP the token must carry. |
| `type` | string | with `ecdh`, `kem`, `hpke` | The HEM key type, see the table below. Ignored for `sig`. |
| `pubkey` | string | with `kem`, `hpke` | The key's public key in base64, as `key.pubkey.primary` of `keymgmt/get` (NIST keys: SEC1 compressed 33/49/67 B; X25519/X448 raw 32/56 B; ML-KEM raw). The token must carry this key. |
| `bind` | string | no | 1..64 B of your data in base64, for example a WireGuard public key. It is bound into the nonce: `nonce = SHA-256(cn("encedo-attest-challenge:v1") ‖ cn(r) ‖ cn(bind))`, where `cn(x)` = uint16 BE length ‖ x. |

| `pop` | key types (`type`) | `pop_args` attest puts into the request | what the HEM returns |
|---|---|---|---|
| `sig` | any signing key | `{}` | `pop.signature` |
| `ecdh` | SECP256R1, SECP384R1, SECP521R1, SECP256K1, CURVE25519, CURVE448 | `verifier_eph_pub` | `pop.mac` |
| `kem` | MLKEM512, MLKEM768, MLKEM1024 | `ciphertext` | `pop.mac` |
| `hpke` | SECP256R1, SECP384R1, SECP521R1, CURVE25519, CURVE448, MLKEM512, MLKEM768, MLKEM1024 | `enc` | `pop.export` |

Requests for the other PoP types:

```json
{ "aud": "app.example", "kid": "5c03e1a9f7b24d68c0e2a4b6d8f01357", "pop": "sig" }
```

```json
{ "aud": "app.example", "kid": "7d24f0b8e6a13c59d1f3b5a7c9e02468", "pop": "kem", "type": "MLKEM768", "pubkey": "base64… (1184 B)" }
```

```json
{ "aud": "app.example", "kid": "2b8e6f04a1c35d97e2b4f6a8c0d13579", "pop": "hpke", "type": "SECP256R1", "pubkey": "A3x1…(33 B, compressed point, as the HEM returns it)" }
```

Without `pop` (only `aud`, or `aud` and `kid`) the token is checked for nonce, aud and kid, and no PoP is asked.

Answer:

```json
{
  "challenge": "3f0c9e2d7a4b41f8b6c5d0e1a2f39b74",
  "expires": 1798000300,
  "request": {
    "nonce": "q9Xz1v3k7mJ0cY2tRb8LwS4eP6uN5aHd0fGiK2jVxQo=",
    "aud": "wg.example",
    "kid": "9a1e4c7b0d2f48e6a3b5c19d7e0f2a64",
    "pop_args": { "verifier_eph_pub": "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=" }
  }
}
```

Answer fields (200):

| field | type | meaning |
|---|---|---|
| `challenge` | string | The challenge id, 32 hex. Pass it to `validate`. |
| `expires` | int | Unix time when the challenge is dropped (now + 300 s). |
| `request` | object | The body for the HEM, see step 2. |
| `request.nonce` | string | base64, 32 B: random, or derived from `bind`. |
| `request.aud` | string | `aud` as asked. |
| `request.kid` | string | `kid` as asked (lower case). Only when `kid` was given. |
| `request.pop_args` | object | Only when `pop` was given: `{}` for `sig`, `{"verifier_eph_pub": "base64…"}` for `ecdh` (attest's ephemeral key on the curve of `type`), `{"ciphertext": "base64…"}` for `kem` (ML-KEM encapsulation to `pubkey`), `{"enc": "base64…"}` for `hpke` (HPKE encapsulation to `pubkey`). |

Errors:

| HTTP | body | when |
|---|---|---|
| 400 | `{"error": "expected a JSON object"}` | The body is not a JSON object. |
| 400 | `{"error": "aud: 1..64 printable ASCII"}` | A bad field. The message names the field: `aud`, `kid: 32 hex`, `pop: sig \| ecdh \| kem \| hpke`, `pop needs kid`, `type for <pop>: <allowed types>`, `pubkey (base64, key.pubkey.primary) required for <pop>`, `pubkey: not a <type> public key`, `bind: base64, 1..64 B`. |
| 405 | `{"error": "method"}` | Not `POST`. |
| 413 | `{"error": "too large"}` | The body is over 24 KB. |
| 429 | (nginx) | More than 10 challenges a minute from one IP (burst 5). |
| 500 | `{"error": "key generation"}` | attest could not make the ephemeral key. Try again. |
| 503 | `{"error": "busy"}` | Too many open challenges (5000). Try again later. |

## 2. Let the HEM attest

Send `request` as is to the HEM `POST /api/system/config/attestation`. The HEM call needs an auth token: any scope without `kid`; with `kid` the scope `keymgmt:use:<kid>` and TLS (see the HEM API reference).

HEM request fields:

| field | type | from | meaning |
|---|---|---|---|
| `nonce` | string | `request` | Copied into the token. |
| `aud` | string | `request` | Copied into the token. |
| `kid` | string | `request` | Adds the `key` block for this key. |
| `pop_args` | object | `request` | Makes the PoP mandatory; its content picks the PoP type. Send it unchanged. |
| `scope` | list of strings | you, optional | HEM FW 1.4: disclose only these blocks, of `key`, `assurance`, `device`, `auth`, `metadata`, `host`. The token then carries a `scope` claim. |
| `include_metadata` | bool | you, optional | `true` adds `key.label` and `key.descr`. |

```json
{
  "nonce": "q9Xz1v3k7mJ0cY2tRb8LwS4eP6uN5aHd0fGiK2jVxQo=",
  "aud": "wg.example",
  "kid": "9a1e4c7b0d2f48e6a3b5c19d7e0f2a64",
  "pop_args": { "verifier_eph_pub": "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=" }
}
```

The HEM answers:

```json
{ "attestation": "eyJhbGciOiJFUzI1NiIsInR5cCI6ImVuY2Vkby1hdHRlc3Qrand0Ii…" }
```

To get the hard device check, also take `crt` from `GET /api/system/config/attestation` (`{"crt": "MIIC…"}`, base64 DER).

> **Keep `pop_args` an object.** For `sig` it is the empty object `{}`. PHP `json_decode(..., true)` turns `{}` into `[]`, and the HEM answers 400. Decode the challenge answer without `true`, or re-encode `pop_args` as an object.

## 3. Validate with the challenge

`POST https://attest.encedo.com/v1/device/validate`

```json
{
  "jwt": "eyJhbGciOiJFUzI1NiIsInR5cCI6ImVuY2Vkby1hdHRlc3Qrand0Ii…",
  "crt": "MIIC…",
  "challenge": "3f0c9e2d7a4b41f8b6c5d0e1a2f39b74"
}
```

Request fields (a JSON object, at most 24 KB):

| field | type | required | meaning |
|---|---|---|---|
| `jwt` | string | yes | The attestation JWT. It may also be the HEM reply `{"attestation": "..."}` passed as a string. |
| `crt` | string | no | The device certificate (`crt` of `GET /api/system/config/attestation`: base64 DER, PEM, or the whole reply `{"crt": "..."}` passed as a string). Checked against the Encedo PKI: chain, CRLs, and its key equal to the token's `jwk`. |
| `challenge` | string | no | The id from step 1. Without it, `validate` works in the one-way mode. |

attest takes the challenge before any check, so each challenge works for one call only. On top of the one-way checks, the token must carry:

- the challenge `nonce` and `aud`;
- the asked `kid`;
- the asked PoP, which must check out. For `kem` and `hpke` it must be on the key of the challenge `pubkey`.

The fresh nonce proves freshness. A token past its `exp` (a HEM clock not set) is therefore not invalid; `expired` is still reported.

Answer:

```json
{
  "status": "valid",
  "expired": false,
  "assurance": "hard",
  "pop": "mac",
  "skid": "16019ba7…(40 hex)",
  "key": { "kid": "9a1e4c7b0d2f48e6a3b5c19d7e0f2a64", "type": "CURVE25519", "pubkey": "base64…" },
  "bind": "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="
}
```

| `status` | meaning |
|---|---|
| `valid` | Everything checks out. `assurance` is `hard` for a HEM PPA and `soft` for a HEM EPA. |
| `valid_unverified` | The token (and the challenge) check out, but the device was not proven: no `crt` was given and the device key is not in the Encedo index. |
| `invalid` | Something failed; attest never says what. `{"status": "invalid", "challenge": "unknown"}` means the challenge was unknown, already used or older than 300 s. |

Answer fields (200):

| field | type | when | meaning |
|---|---|---|---|
| `status` | string | always | `valid`, `valid_unverified` or `invalid`, see below. |
| `expired` | bool | not `invalid` | The token is past its `exp`. With a challenge it does not make the token invalid. |
| `assurance` | string | `valid` | `hard`: HEM PPA, a secure element in every module. `soft`: HEM EPA, one secure element for the board. |
| `scope` | list of strings | the token has a `scope` claim | The blocks the HEM disclosed (FW 1.4), of `key`, `assurance`, `device`, `auth`, `metadata`, `host`. |
| `host` | object | `scope` has `host` | The module's `hostname`, `allow_bridge` (bool), `bridge` (only with `allow_bridge`: `<label>.go.ence.do`) and optional `tls` (`names`: up to 8 names, `spki_sha256`: base64 SHA-256 of the TLS key). |
| `pop` | string | with a challenge, not `invalid` | The PoP in the token: `signature` (challenge `pop: sig`), `mac` (`pop: ecdh` or `kem`), `export` (`pop: hpke`), `none` (no PoP asked and none in the token). |
| `skid` | string | with a challenge, not `invalid` | SHA-1 of the device key (40 hex), the SKID of its certificate. |
| `key` | object | with a challenge, the token has a key | The attested key: `kid`, `type`, `pubkey` (`primary`, and `derived` for an Ed25519 key with ECDH). |
| `bind` | string | with a challenge that had `bind` | `bind` as given in step 1. |
| `challenge` | string | `invalid` only | `unknown`: the challenge was unknown, already used or older than 300 s. |

Errors:

| HTTP | body | when |
|---|---|---|
| 400 | `{"error": "expected {\"jwt\": ...}"}` | No `jwt` string, or `crt` / `challenge` not a string. |
| 405 | `{"error": "method"}` | Not `POST`. |
| 413 | `{"error": "too large"}` | The body is over 24 KB. |
| 429 | (nginx) | More than 1 validate a second from one IP (burst 10). |

## Without attest

attest only adds convenience. A client can take its role itself:

1. build the request and keep the secret;
2. send the request to the HEM;
3. check the token, the PoP and the `crt` against the Encedo CAs of `GET /v1/device/pki` (or [pki.encedo.com](https://pki.encedo.com/)).

The SDKs do this:

- hem-sdk-js: `attest.prepare` and `attest.verify`;
- hem-sdk-go: `PrepareAttestation` and `VerifyAttestation`.

Both SDKs can also use challenge mode through `attest.challenge` / `attest.validate` (JS) and `AttestService.Challenge` / `Validate` (Go).

The PoP formats are in the HEM API reference (`encedo-attest-pop:v1:sig|ecdh|kem|hpke`). The server code is [`lib/challenge.php`](../lib/challenge.php).
