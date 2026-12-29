# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-30

### Added

- `http-har-redact audit <input.har>` — read-only audit of a `.har` HTTP Archive: reports sensitive
  items (entry index, phase, method, sanitised host/path, location label, kind, count) as text,
  Markdown or JSON. **Never prints raw secret values**; host/path labels drop userinfo and query
  strings and mask emails/IPs. Exits `1` when findings exist, `0` when clean.
- `http-har-redact redact <input.har> -o <output.har>` — writes a shareable copy of the HAR with
  sensitive values masked, preserving structure and non-sensitive fields. Refuses `-o` equal to the
  input; `--fail-on-findings` exits `1` when anything was masked; `--report FILE` writes the report.
- `--mode redact|hash`: `[REDACTED]` or deterministic correlation tags
  `[REDACTED:<kind>#<hex6>]` (first 6 hex chars of SHA-256 of the raw value; same value → same hex
  across locations; `#` is percent-encoded in URL query strings). Already-masked values are left
  untouched, so `redact` is idempotent and `audit` on a redacted HAR reports 0 findings.
- Sensitive catalog: Cookie / Set-Cookie / Authorization / Proxy-Authorization / X-API-Key /
  X-Goog-Api-Key / X-CSRF / X-XSRF / X-Session / X-Auth / X-Hub-Signature headers; HAR
  `cookies[]` arrays; URL query + fragment + userinfo passwords; JSON bodies (recursive),
  form (`application/x-www-form-urlencoded`) bodies and `postData.params[]`; base64-encoded
  text-like response bodies are decoded, redacted and re-encoded.
- Customization: `--keep-header NAME` (always wins), `--redact-header NAME`, `--redact-query NAME`,
  `--redact-body-key NAME` (all repeatable).
- Options: `--strip-response-body` (removes `content.text`, sets `size=0`, `_stripped=true`),
  `--drop-host HOST` (exact, subdomain or glob), `--redact-emails`, `--redact-ips`
  (incl. `serverIPAddress`).
- `http-har-redact rules [--format text|json]` — sensitive-field catalog; `version`, `--version`,
  `python -m http_har_redact`.
- Exit codes: `0` OK / audit clean, `1` findings (audit, or redact with `--fail-on-findings`),
  `2` invalid input/HAR/paths or unwritable output.
- Deterministic demo: `examples/sample.har` (6 entries, dummy secrets only),
  `examples/run_demo.sh` and committed outputs `audit.txt`, `audit.json`, `audit-report.md`,
  `audit_pii.txt`, `redact-report.txt`, `redact-report.md`, `rules.txt`, `sample.redacted.har`,
  `sample.hashed.har`.
- Test suite: 220 pytest tests (rules, masking primitives, HAR validation, engine traversal,
  renderers, CLI exit codes, demo reproducibility/leak checks) and `ruff` lint clean.
