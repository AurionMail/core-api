# Proxy & Account Hold Endpoints Spec

## Auth & Conventions

* All `/api/proxies/*` endpoints require a valid JWT (`middleware.AuthMiddleware`). Current user ID comes from request context.
* `/api/internal/proxies/verify-code` is an internal endpoint (no user JWT required).
* Error responses return JSON `{"error": "<message>"}` with HTTP `400`, `401`, `403`, `404`, `409`, or `500`.
* User states: `"active"`, `"held"`, `"pending_password_reset"`.

## `GET /api/proxies`

List accounts the current user can put on hold (`proxy_for`) and users who have proxy rights on the current user (`proxies`).

* **Request:** No body.
* **Response (`200 OK`):**

```json
{
  "proxy_for": [
    {
      "id": "uuid",
      "username": "string",
      "state": "active | held | pending_password_reset",
      "created_at": "RFC3339 timestamp"
    }
  ],
  "proxies": [
    {
      "id": "uuid",
      "username": "string",
      "state": "active | held | pending_password_reset",
      "created_at": "RFC3339 timestamp"
    }
  ]
}

```

* **Errors:** `500` on DB error.



## `POST /api/proxies`

Grant proxy rights on the current user's account to another user.

* **Request body:** Provide `proxy_id` or `proxy_username` (non-empty). Cannot equal current user.

```json
{
  "proxy_id": "uuid (optional)",
  "proxy_username": "string (optional)"
}

```

* **Response (`200 OK`):**

```json
{
  "message": "Proxy added successfully",
  "proxy_id": "uuid"
}

```

* **Errors:** `400` (invalid JSON, missing/self target), `404` (proxy user not found), `500`.



## `DELETE /api/proxies`

Revoke proxy rights granted by the current user.

* **Request body:** Provide `proxy_id` or `proxy_username` (non-empty).

```json
{
  "proxy_id": "uuid (optional)",
  "proxy_username": "string (optional)"
}

```

* **Response (`200 OK`):**

```json
{
  "message": "Proxy removed successfully"
}

```

* **Errors:** `400` (invalid JSON, missing target), `404` (proxy user or `user_trust` row not found), `500`.



## `POST /api/proxies/hold`

Put a target account (where current user is proxy) into `"held"` state, increment `token_version` (invalidating existing JWTs), store SHA-256 hash of a 12-char code, and return the plaintext code once.

* **Request body:** Provide `target_user_id` or `target_username` (non-empty).

```json
{
  "target_user_id": "uuid (optional)",
  "target_username": "string (optional)"
}

```

* **Response (`200 OK`):**

```json
{
  "user_id": "uuid",
  "username": "string",
  "state": "held",
  "unlock_code": "string (12-char plaintext code)"
}

```

* **Errors:** `400` (invalid JSON, missing target), `403` (current user is not proxy for target), `404` (target user not found), `500`.



## `POST /api/proxies/regenerate-code`

Generate and store a new 12-char unlock code hash for a target account currently in `"held"` state where current user is proxy. Does not mutate state or increment `token_version`.

* **Request body:** Provide `target_user_id` or `target_username` (non-empty).

```json
{
  "target_user_id": "uuid (optional)",
  "target_username": "string (optional)"
}

```

* **Response (`200 OK`):**

```json
{
  "user_id": "uuid",
  "username": "string",
  "state": "held",
  "unlock_code": "string (new 12-char plaintext code)"
}

```

* **Errors:** `400` (invalid JSON, missing target), `404` (target user not found), `409` (account not in `"held"` state or proxy permission missing), `500`.



## `POST /api/internal/proxies/verify-code`

Check whether `unlock_code` matches the stored SHA-256 hash for a target user in `"held"` state. Does not modify DB state or consume the code.

* **Request body:** Provide `target_user_id` or `target_username`, plus non-empty `unlock_code`.

```json
{
  "target_user_id": "uuid (optional)",
  "target_username": "string (optional)",
  "unlock_code": "string (required)"
}

```

* **Response (`200 OK`):**

```json
{
  "valid": true,
  "state": "held",
  "reason": "string (omitted when valid=true)"
}

```

When `valid` is `false`, `reason` is one of `"Account is not in held state or no unlock code is active"` or `"Invalid unlock code"`.

* **Errors:** `400` (invalid JSON, missing `unlock_code` or target), `404` (target user not found), `500`.