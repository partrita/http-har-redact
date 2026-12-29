# http-har-redact redact report

**Input:** `examples/sample.har` → **Output:** `examples/sample.hashed.har`
**Mode:** `hash`
**Entries:** 6 total · 5 out · 1 dropped · 5 affected
**Redacted:** 26 sensitive item(s) · **Stripped bodies:** 4

> This report lists locations only — no secret values are printed.

## Dropped entries

| Entry | Method | Host | Path |
|---:|---|---|---|
| 4 | GET | analytics.example.com | `/collect` |

## By kind

| Kind | Count |
|---|---:|
| cookie | 7 |
| body | 6 |
| ip | 3 |
| query | 3 |
| auth | 2 |
| api-key | 1 |
| csrf | 1 |
| email | 1 |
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
| 9 | 0 | entry | GET | api.example.com | `/v1/users` | `serverIPAddress` | ip | 1 |
| 10 | 1 | request | POST | auth.example.com | `/oauth/token` | `headers[Authorization]` | auth | 1 |
| 11 | 1 | request | POST | auth.example.com | `/oauth/token` | `headers[X-CSRF-Token]` | csrf | 1 |
| 12 | 1 | request | POST | auth.example.com | `/oauth/token` | `postData.text.username` | email | 1 |
| 13 | 1 | request | POST | auth.example.com | `/oauth/token` | `postData.text.password` | body | 1 |
| 14 | 1 | request | POST | auth.example.com | `/oauth/token` | `postData.text.client_secret` | body | 1 |
| 15 | 1 | response | POST | auth.example.com | `/oauth/token` | `headers[Set-Cookie]` | cookie | 1 |
| 16 | 1 | entry | POST | auth.example.com | `/oauth/token` | `serverIPAddress` | ip | 1 |
| 17 | 2 | request | GET | internal.example.com | `/status` | `url.userinfo` | url-password | 1 |
| 18 | 2 | request | GET | internal.example.com | `/status` | `headers[X-API-Key]` | api-key | 1 |
| 19 | 2 | request | GET | internal.example.com | `/status` | `headers[X-Forwarded-For]` | ip | 1 |
| 20 | 3 | request | POST | forms.example.com | `/submit` | `postData.params[password]` | body | 1 |
| 21 | 3 | request | POST | forms.example.com | `/submit` | `postData.params[csrf_token]` | body | 1 |
| 22 | 3 | request | POST | forms.example.com | `/submit` | `postData.text.password` | body | 1 |
| 23 | 3 | request | POST | forms.example.com | `/submit` | `postData.text.csrf_token` | body | 1 |
| 24 | 5 | request | GET | app.example.com | `/callback` | `url.fragment[access_token]` | query | 1 |
| 25 | 5 | request | GET | app.example.com | `/callback` | `headers[X-Session-Token]` | session | 1 |
