## Overview and Authentication

All endpoints live under `/api/internal/validation-chains` and require the internal middleware (`middleware.InternalMiddleware(cfg.InternalSecret)`).

* **Authentication**: Include the secret expected by `middleware.InternalMiddleware` : header Authorization with Bearer YourToken.
* **Media type**: Request payloads and responses use `application/json`.
* **Object schema (`ValidationChain`)**:

| Field | Type | Description |
|  |  |  |
| `id` | `string` (UUID) | Unique identifier |
| `validation_chain` | `string` | Unique validation or referral chain string |
| `comment` | `string` | Optional comment or internal note (default: `""`) |
| `usage_count` | `integer` | Number of recorded usages (default: `0`) |
| `enabled` | `boolean` | Whether the chain is active (default: `true`) |
| `max_usage` | `integer | null` | Optional usage cap (must be greater than `0` when set; `null` means unlimited) |
| `created_at` | `string` (RFC3339) | Creation timestamp |
| `updated_at` | `string` (RFC3339) | Last update timestamp |



## Endpoints

### 1. List Validation Chains

Returns all validation chains ordered by creation date descending.

* **Method & path**: `GET /api/internal/validation-chains`
* **Response `200 OK**`:

```json
{
  "items": [
    {
      "id": "550e8400-e29b-41d4-a716-446655440000",
      "validation_chain": "PARTNER-2026-VIP",
      "comment": "Referral chain for partner campaign",
      "usage_count": 3,
      "enabled": true,
      "max_usage": 100,
      "created_at": "2026-12-09T18:00:00Z",
      "updated_at": "2026-12-09T19:15:00Z"
    }
  ]
}

```

* **Error responses**:
* `500 Internal Server Error`: `{"error": "failed to list validation chains"}`

### 2. Create a Validation Chain

Creates a new validation or referral chain with `usage_count` initialized to `0`.

* **Method & path**: `POST /api/internal/validation-chains`
* **Request body**:

| Field | Type | Required | Description |
|  |  |  |  |
| `validation_chain` | `string` | Yes | Non-empty unique chain value |
| `comment` | `string` | No | Optional comment (default: `""`) |
| `enabled` | `boolean` | No | Initial enabled state (default: `true`) |
| `max_usage` | `integer` | No | Optional usage limit (must be greater than `0`) |

* **Example request**:

```bash
curl -X POST http://localhost:8080/api/internal/validation-chains \
  -H "Content-Type: application/json" \
  -d '{
    "validation_chain": "INVITE-ALPHA-01",
    "comment": "Early access referral chain",
    "enabled": true,
    "max_usage": 50
  }'

```

* **Response `201 Created**`: Returns the created `ValidationChain` object.
* **Error responses**:
* `400 Bad Request`: Invalid JSON, missing/blank `validation_chain`, or `max_usage` less than or equal to `0`.
* `409 Conflict`: `{"error": "validation chain already exists"}`
* `500 Internal Server Error`: `{"error": "failed to create validation chain"}`

### 3. Verify and Increment Usage

Checks that the chain exists, is enabled, and has not reached `max_usage`, then increments `usage_count` by `1` atomically.

* **Method & path**: `POST /api/internal/validation-chains/verify`
* **Request body**:

```json
{
  "validation_chain": "INVITE-ALPHA-01"
}

```

* **Example request**:

```bash
curl -X POST http://localhost:8080/api/internal/validation-chains/verify \
  -H "Content-Type: application/json" \
  -d '{
    "validation_chain": "INVITE-ALPHA-01"
  }'

```

* **Response `200 OK**`:

```json
{
  "valid": true,
  "chain": {
    "id": "550e8400-e29b-41d4-a716-446655440000",
    "validation_chain": "INVITE-ALPHA-01",
    "comment": "Early access referral chain",
    "usage_count": 1,
    "enabled": true,
    "max_usage": 50,
    "created_at": "2026-12-09T18:00:00Z",
    "updated_at": "2026-12-09T20:00:00Z"
  }
}

```

* **Error responses**:
* `400 Bad Request`: Invalid JSON or empty `validation_chain`.
* `404 Not Found`: `{"error": "validation chain not found"}`
* `409 Conflict`: `{"error": "validation chain is disabled"}` or `{"error": "validation chain max usage reached"}`
* `500 Internal Server Error`: `{"error": "failed to verify validation chain"}`

### 4. Disable a Validation Chain

Sets `enabled` to `false` for the specified chain ID.

* **Method & path**: `PATCH /api/internal/validation-chains/{id}/disable`
* **Path parameter**: `id` (valid UUID)
* **Example request**:

```bash
curl -X PATCH http://localhost:8080/api/internal/validation-chains/550e8400-e29b-41d4-a716-446655440000/disable

```

* **Response `200 OK**`: Returns the updated `ValidationChain` object (`"enabled": false`).
* **Error responses**:
* `400 Bad Request`: `{"error": "invalid id format"}`
* `404 Not Found`: `{"error": "validation chain not found"}`
* `500 Internal Server Error`: `{"error": "failed to disable validation chain"}`

### 5. Delete a Validation Chain

Permanently deletes the validation chain matching `id`.

* **Method & path**: `DELETE /api/internal/validation-chains/{id}`
* **Path parameter**: `id` (valid UUID)
* **Example request**:

```bash
curl -X DELETE http://localhost:8080/api/internal/validation-chains/550e8400-e29b-41d4-a716-446655440000

```

* **Response `204 No Content**`: Empty body.
* **Error responses**:
* `400 Bad Request`: `{"error": "invalid id format"}`
* `404 Not Found`: `{"error": "validation chain not found"}`
* `500 Internal Server Error`: `{"error": "failed to delete validation chain"}`