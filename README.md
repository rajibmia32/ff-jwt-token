# FF JWT Token Generator API (OB55 / OB56)

Clean standalone JWT generator API for Free Fire (`rajibmia32/ff-jwt-token`), extracted without like-sending clutter.

## Endpoints

- `GET /` — API status & usage info
- `GET /health` — Health check
- `GET /token?uid=<UID>&password=<PASSWORD>` — Generate JWT token for a guest account
- `GET /jwt?uid=<UID>&password=<PASSWORD>` — Alias for `/token`
- `POST /batch-token` — Generate tokens for multiple accounts:
  ```json
  {
    "accounts": [
      {"uid": "123456789", "password": "PASSWORD_HASH"}
    ]
  }
  ```
