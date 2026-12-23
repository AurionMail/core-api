## Shared Data Models

### `KDFParams`

Key derivation function parameters (e.g., `argon2id`).

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `m` | `integer` (`uint32`) | Yes (if KDF) | Memory cost in KiB (e.g., `65536`) |
| `t` | `integer` (`uint32`) | Yes (if KDF) | Time cost / iterations (e.g., `3`) |
| `p` | `integer` (`uint8`) | Yes (if KDF) | Parallelism degree (e.g., `1`) |

### `EncryptedMasterKey`

AEAD envelope containing the HKDF master key encrypted with recovery key `R`.

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `version` | `integer` | Yes | Envelope format version |
| `alg` | `string` | Yes | AEAD algorithm (e.g., `AES-256-GCM`) |
| `iv` | `string` | Yes | Initialization vector / nonce (base64) |
| `ciphertext` | `string` | Yes | Encrypted master key (base64) |
| `aad` | `string` | No | Optional additional authenticated data |

### `RecoveryKeyEntry`

Envelope entry for recovery key `R`.

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `id` | `string` | No | Optional entry identifier (e.g., `rec-words-1`) |
| `type` | `string` | Yes | `words` | `pass` | `user` |
| `alg` | `string` | Yes | Algorithm (`AES-256-GCM`, `PGP`, etc.) |
| `kdf` | `string` | No | KDF name (e.g., `argon2id`) |
| `kdf_params` | `KDFParams` | No | KDF configuration parameters |
| `salt` | `string` | Conditional | Required for `pass` and `words` (base64) |
| `iv` | `string` | Conditional | Required for `pass` and `words` (base64) |
| `user_mail` | `string` | Conditional | Required for `user` |
| `key_fingerprint` | `string` | No | Optional public key fingerprint |
| `ciphertext` | `string` | Yes | Encrypted `R` key (base64 or armored PGP) |
| `hash` | `string` | Conditional |  Required for `words` |

---

## User Endpoints

### 1. Add or Replace Recovery Keys

`POST /api/recovery-vault/keys`

Inserts or replaces one or more entries in `recovery_keys`. Matching entries are replaced when:

* `id` is non-empty and matches an existing entry, or
* `type` is `pass` or `words` and matches an existing entry's `type`, or
* `type` is `user` and matches both `type` and `user_mail` (case-insensitive).
* **Auth:** User token
* **Request Body (`AddRecoveryKeysRequest`):**

```json
{
  "format": "aurionmail-recovery-data",
  "keys": [
    {
      "id": "rec-pass-1",
      "type": "pass",
      "alg": "AES-256-GCM",
      "kdf": "argon2id",
      "kdf_params": { "m": 65536, "t": 3, "p": 1 },
      "salt": "<base64>",
      "iv": "<base64>",
      "ciphertext": "<base64>"
    },
    {
      "id": "rec-user-1",
      "type": "user",
      "alg": "PGP",
      "user_mail": "successor@example.com",
      "key_fingerprint": "<optional_hex>",
      "ciphertext": "-----BEGIN PGP MESSAGE-----..."
    }
  ]
}

```

* **Response `200 OK`:**

```json
{
  "status": "saved",
  "recovery_keys": [
    {
      "id": "rec-pass-1",
      "type": "pass",
      "alg": "AES-256-GCM",
      "kdf": "argon2id",
      "kdf_params": { "m": 65536, "t": 3, "p": 1 },
      "salt": "<base64>",
      "iv": "<base64>",
      "ciphertext": "<base64>"
    }
  ]
}

```

* **Errors:** `400 Bad Request` (invalid JSON, empty `keys`, validation error), `401 Unauthorized`, `500 Internal Server Error`.

---

### 2. List Recovery Keys

`GET /api/recovery-vault/keys`

Returns all `recovery_keys` envelopes stored for the authenticated user.

* **Auth:** User token
* **Response `200 OK`:**

```json
{
  "recovery_keys": [
    {
      "id": "rec-words-1",
      "type": "words",
      "alg": "AES-256-GCM",
      "kdf": "argon2id",
      "kdf_params": { "m": 65536, "t": 3, "p": 1 },
      "salt": "<base64>",
      "iv": "<base64>",
      "ciphertext": "<base64>",
      "hash" : "shshshsbr7f8r2fc1f5r"
    }
  ],
  "updated_at": "2026-12-19T10:00:00Z"
}

```

* **Note:** Returns `recovery_keys: []` with `200 OK` if no recovery vault row exists yet.
* **Errors:** `401 Unauthorized`, `500 Internal Server Error`.

---

### 3. Add or Replace Encrypted HKDF Master Key

`PUT /api/recovery-vault/master-key`

Creates or updates `encrypted_master_key` (along with vault `format` and `version`).

* **Auth:** User token
* **Request Body (`UpsertMasterKeyRequest`):**

```json
{
  "format": "aurionmail-recovery-data",
  "version": 1,
  "encrypted_master_key": {
    "version": 1,
    "alg": "AES-256-GCM",
    "iv": "<base64>",
    "ciphertext": "<base64>",
    "aad": "aurionmail-recovery-data:v1:master-key"
  }
}

```

* **Response `200 OK`:**

```json
{
  "status": "updated",
  "version": 1
}

```

* **Errors:** `400 Bad Request` (invalid JSON, missing `iv` or `ciphertext`), `401 Unauthorized`, `500 Internal Server Error`.

---

## Internal Endpoints

### 4. Get Trusted User Recovery Key + Master Key

`POST /internal/recovery-vault/trusted-user`

Returns the `user` recovery key matching `user_mail` (and optional `key_id`) together with `encrypted_master_key`.

* **Auth:** Internal token
* **Request Body (`InternalTrustedUserRequest`):**

```json
{
  "username": "550e8400-e29b-41d4-a716-446655440000",
  "trusted_user_mail": "successor@example.com",
  "key_id": "rec-user-1"
}

```

* **Response `200 OK`:**

```json
{
  "format": "aurionmail-recovery-data",
  "version": 1,
  "recovery_key": {
    "id": "rec-user-1",
    "type": "user",
    "alg": "PGP",
    "user_mail": "successor@example.com",
    "ciphertext": "-----BEGIN PGP MESSAGE-----..."
  },
  "encrypted_master_key": {
    "version": 1,
    "alg": "AES-256-GCM",
    "iv": "<base64>",
    "ciphertext": "<base64>",
    "aad": "aurionmail-recovery-data:v1:master-key"
  }
}

```

* **Errors:** `400 Bad Request`, `401 Unauthorized`, `404 Not Found` (vault or `user` key not found), `500 Internal Server Error`.

---

### 5. Get Words Recovery Key + Master Key

`POST /internal/recovery-vault/words`

Returns the `words` recovery key (matching optional `key_id`) together with `encrypted_master_key`.

* **Auth:** Internal token
* **Request Body (`InternalWordsRecoveryRequest`):**

```json
{
  "username": "550e8400-e29b-41d4-a716-446655440000",
  "hash" : "aa78dss5ssdd5ds21c5ef8ee8",
}

```

* **Response `200 OK`:**

```json
{
  "format": "aurionmail-recovery-data",
  "version": 1,
  "recovery_key": {
    "id": "rec-words-1",
    "type": "words",
    "alg": "AES-256-GCM",
    "kdf": "argon2id",
    "kdf_params": { "m": 65536, "t": 3, "p": 1 },
    "salt": "<base64>",
    "iv": "<base64>",
    "ciphertext": "<base64>"
  },
  "encrypted_master_key": {
    "version": 1,
    "alg": "AES-256-GCM",
    "iv": "<base64>",
    "ciphertext": "<base64>",
    "aad": "aurionmail-recovery-data:v1:master-key"
  }
}

```

* **Errors:** `400 Bad Request`, `401 Unauthorized`, `404 Not Found` (vault or `words` key not found), `500 Internal Server Error`.