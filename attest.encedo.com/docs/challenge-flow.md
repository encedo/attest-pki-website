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

## 1. Ask for a challenge

`POST https://attest.encedo.com/v1/device/challenge`

| field | | |
|---|---|---|
| `aud` | required | 1..64 printable ASCII. The audience the HEM puts into the token. |
| `kid` | optional, needed with `pop` | The HEM key to attest (32 hex). |
| `pop` | optional | `sig`, `ecdh`, `kem` or `hpke`. The PoP the token must carry. |
| `type` | with `ecdh`, `kem`, `hpke` | The HEM key type, see the table below. |
| `pubkey` | with `kem`, `hpke` | The key's public key in base64, as `key.pubkey.primary` of `keymgmt/get`. |
| `bind` | optional | 1..64 B of your data in base64, for example a WireGuard public key. It is bound into the nonce: `nonce = SHA-256(cn("encedo-attest-challenge:v1") ‖ cn(r) ‖ cn(bind))`, where `cn(x)` = uint16 BE length ‖ x. |

| `pop` | key types (`type`) | `pop_args` attest puts into the request | what the HEM returns |
|---|---|---|---|
| `sig` | any signing key | `{}` | `pop.signature` |
| `ecdh` | SECP256R1, SECP384R1, SECP521R1, SECP256K1, CURVE25519, CURVE448 | `verifier_eph_pub` | `pop.mac` |
| `kem` | MLKEM512, MLKEM768, MLKEM1024 | `ciphertext` | `pop.mac` |
| `hpke` | SECP256R1, SECP384R1, SECP521R1, CURVE25519, CURVE448, MLKEM512, MLKEM768, MLKEM1024 | `enc` | `pop.export` |

Answer:

```json
{
  "challenge": "3f0c…(32 hex)",
  "expires": 1798000000,
  "request": {
    "nonce": "base64…",
    "aud": "wg.example",
    "kid": "9a1e…(32 hex)",
    "pop_args": { "verifier_eph_pub": "base64…" }
  }
}
```

Errors:

- 400 `{"error": "..."}`: a bad field.
- 503 `busy`: too many open challenges (5000).
- 429 from nginx: more than 10 challenges a minute from one IP (burst 5).

## 2. Let the HEM attest

Send `request` as is to the HEM `POST /api/system/config/attestation`. You may add `scope` or `include_metadata` (HEM FW 1.4). The HEM answers `{"attestation": "<JWT>"}`. To get the hard device check, also take `crt` from `GET /api/system/config/attestation`.

> **Keep `pop_args` an object.** For `sig` it is the empty object `{}`. PHP `json_decode(..., true)` turns `{}` into `[]`, and the HEM answers 400. Decode the challenge answer without `true`, or re-encode `pop_args` as an object.

## 3. Validate with the challenge

`POST https://attest.encedo.com/v1/device/validate` `{"jwt": "...", "crt": "...", "challenge": "..."}`

attest takes the challenge before any check, so each challenge works for one call only. On top of the one-way checks, the token must carry:

- the challenge `nonce` and `aud`;
- the asked `kid`;
- the asked PoP, which must check out. For `kem` and `hpke` it must be on the key of the challenge `pubkey`.

The fresh nonce proves freshness. A token past its `exp` (a HEM clock not set) is therefore not invalid; `expired` is still reported.

```json
{
  "status": "valid",
  "expired": false,
  "assurance": "hard",
  "pop": "mac",
  "skid": "16019ba7…",
  "key": { "kid": "9a1e…", "type": "CURVE25519", "pubkey": "base64…" },
  "bind": "base64…"
}
```

| `status` | meaning |
|---|---|
| `valid` | Everything checks out. `assurance` is `hard` for a HEM PPA and `soft` for a HEM EPA. |
| `valid_unverified` | The token checks out, but the device was not proven: no `crt` was given and the device key is not known. |
| `invalid` | Something failed; attest never says what. `{"status": "invalid", "challenge": "unknown"}` means the challenge was unknown, already used or older than 300 s. |

`pop` is `signature`, `mac`, `export` or `none`. `skid` is the SHA-1 of the device key. `key` is the attested key from the token. `bind` is echoed when the challenge had one.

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
