# http-har-redact audit report

**Input:** `examples/sample.har`
**Entries:** 6 total · 6 scanned · 0 dropped · 6 affected
**Sensitive findings:** 27 — locations only, no secret values are printed

## By kind

| Kind | Count |
|---|---:|
| body | 8 |
| cookie | 8 |
| query | 5 |
| auth | 2 |
| api-key | 1 |
| csrf | 1 |
| session | 1 |
| url-password | 1 |

## Findings

| # | Entry | Part | Method | Host | Path | Location | Kind | Count |
|---:|---:|---|---|---|---|---|---|---:|
| 1 | 0 | request | GET | api.example.com | `/v1/users` | `url.query[api_key]` | query | 1 |
| 2 | 0 | request | GET | api.example.com | `/v1/users` | `headers[Authorization]` | auth | 1 |
| 3 | 0 | request | GET | api.example.com | `/v1/users` | `headers[Cookie]` | cookie | 2 |
| 4 | 0 | request | GET | api.example.com | `/v1/users` | `cookies[session]` | cookie | 1 |
| 5 | 0 | request | GET | api.example.com | `/v1/users` | `cookies[theme]` | cookie | 1 |
| 6 | 0 | request | GET | api.example.com | `/v1/users` | `queryString[api_key]` | query | 1 |
| 7 | 0 | response | GET | api.example.com | `/v1/users` | `headers[Set-Cookie]` | cookie | 1 |
| 8 | 0 | response | GET | api.example.com | `/v1/users` | `cookies[session]` | cookie | 1 |
| 9 | 1 | request | POST | auth.example.com | `/oauth/token` | `headers[Authorization]` | auth | 1 |
| 10 | 1 | request | POST | auth.example.com | `/oauth/token` | `headers[X-CSRF-Token]` | csrf | 1 |
| 11 | 1 | request | POST | auth.example.com | `/oauth/token` | `postData.text.password` | body | 1 |
| 12 | 1 | request | POST | auth.example.com | `/oauth/token` | `postData.text.client_secret` | body | 1 |
| 13 | 1 | response | POST | auth.example.com | `/oauth/token` | `headers[Set-Cookie]` | cookie | 1 |
| 14 | 1 | response | POST | auth.example.com | `/oauth/token` | `content.text.access_token` | body | 1 |
| 15 | 1 | response | POST | auth.example.com | `/oauth/token` | `content.text.refresh_token` | body | 1 |
| 16 | 2 | request | GET | internal.example.com | `/status` | `url.userinfo` | url-password | 1 |
| 17 | 2 | request | GET | internal.example.com | `/status` | `headers[X-API-Key]` | api-key | 1 |
| 18 | 3 | request | POST | forms.example.com | `/submit` | `postData.params[password]` | body | 1 |
| 19 | 3 | request | POST | forms.example.com | `/submit` | `postData.params[csrf_token]` | body | 1 |
| 20 | 3 | request | POST | forms.example.com | `/submit` | `postData.text.password` | body | 1 |
| 21 | 3 | request | POST | forms.example.com | `/submit` | `postData.text.csrf_token` | body | 1 |
| 22 | 4 | request | GET | analytics.example.com | `/collect` | `url.query[session_id]` | query | 1 |
| 23 | 4 | request | GET | analytics.example.com | `/collect` | `headers[Cookie]` | cookie | 1 |
| 24 | 4 | request | GET | analytics.example.com | `/collect` | `queryString[session_id]` | query | 1 |
| 25 | 5 | request | GET | app.example.com | `/callback` | `url.fragment[access_token]` | query | 1 |
| 26 | 5 | request | GET | app.example.com | `/callback` | `headers[X-Session-Token]` | session | 1 |
