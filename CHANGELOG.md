# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/).

## [0.2.0] - 2026-12-30

### Changed

- **Rewritten in pure Rust** — the CLI is now a single statically linked binary (x86_64 Linux musl,
  2,092,920 B / 2.0 MB, stripped) with no Python runtime, no libc and no C compiler needed. The v0.1.0
  Python implementation remains in git history at tag `v0.1.0`.
- CLI parity preserved 1:1: every command and flag (`audit`, `redact`, `rules`, `version`,
  `--mode`, `--keep-header`, `--redact-header`, `--redact-query`, `--redact-body-key`,
  `--strip-response-body`, `--drop-host`, `--redact-emails`, `--redact-ips`, `--format`,
  `--output`, `-o/--output`, `--report`, `--fail-on-findings`, `--version`, `--help`), the
  text/Markdown/JSON report formats, help/usage/error messages and exit codes (`0`/`1`/`2`) are
  byte-identical to v0.1.0 output (only the embedded version string changed to `0.2.0`) — verified
  by a 123-case Python-vs-Rust parity harness: 123/123 identical stdout, stderr, exit codes and
  generated files.
- Masking engine: the same sensitive header/query/body catalogs, PII detectors, base64 body
  handling and `--mode hash` correlation tags on the pure-Rust `regex` crate. Python's IPv4
  lookbehind/lookahead boundaries are re-implemented as explicit neighbour-character checks, so the
  same spans are accepted and rejected.
- In-crate replacements (no serde / no C build scripts): Python-compatible JSON parser/serializer
  (insertion order, float `repr`, arbitrary-size integers, `ensure_ascii=False`, pretty/tight/sorted
  dumps), SHA-256 (`src/sha256.rs`), `urllib.parse`-compatible `quote` / `unquote` / `unquote_plus` /
  `urlsplit` host/port/path parsing and lenient base64, Python `fnmatchcase`-compatible glob matching
  for `--drop-host`.
- Crate layout: `Cargo.toml`, `src/lib.rs` + `lib`/`main`, `tests/` (Rust integration tests replace
  the pytest suite), obsolete Python packaging (`pyproject.toml`, `src/http_har_redact/`, pytest
  tests, wheel/sdist) removed.
- `examples/run_demo.sh` now runs the Rust binary (`HTTP_HAR_REDACT_BIN` or `target/.../http-har-redact`)
  and all committed `examples/` outputs were regenerated for `0.2.0` (content otherwise unchanged).
- `ci/ci.yml` rewritten for Rust CI: `cargo fmt --check`, `cargo clippy --all-targets -D warnings`,
  `cargo test --locked`, release build, demo-reproducibility diff, CLI exit-code smoke tests, and a
  static `x86_64-unknown-linux-musl` build job that uploads the binary as an artifact.

### Added

- **Benchmarks (Python v0.1.0 → Rust v0.2.0, warm median of 3 runs, byte-identical output):**
  - `audit` 12,000-entry HAR (14.0 MB), text (9.3 MB output): **1.048 s → 0.475 s (2.2×)**
  - `audit` 12,000-entry HAR, JSON (18.0 MB output): **1.269 s → 0.449 s (2.8×)**
  - `audit` 12,000-entry HAR, Markdown (8.5 MB output): **0.929 s → 0.423 s (2.2×)**
  - `audit` 12,000-entry HAR `--redact-emails --redact-ips`, JSON (21.1 MB output): **1.509 s → 0.523 s (2.9×)**
  - `audit` 12,000-entry HAR `--drop-host analytics.example.com`, text: **0.889 s → 0.434 s (2.1×)**
  - `redact` 12,000-entry HAR `-o out.har` (redact mode, text report): **1.680 s → 0.631 s (2.7×)**
  - `redact` 12,000-entry HAR `--mode hash`, JSON report: **1.966 s → 0.915 s (2.1×)**
  - `redact` 12,000-entry HAR `--mode hash --strip-response-body --drop-host --redact-emails --redact-ips`: **1.637 s → 0.727 s (2.3×)**
- 170 Rust tests (144 unit: JSON parser/serializer, SHA-256, glob matching, `urllib.parse`
  compatibility, rules/catalog/policy, masking primitives, traversal engine, renderers, CLI argument
  parsing, HAR load/validate/save; 15 CLI end-to-end tests; 11 bundled demo/examples tests)
  covering every rule, masking mode, report renderer, CLI exit code and byte-for-byte reproduction
  of the committed demo outputs.
- Prebuilt static binary asset attached to the GitHub Release:
  `http-har-redact-x86_64-unknown-linux-musl`.
- `--mode hash` placeholder and PII behavior unchanged from v0.1.0 (already-masked values stay
  untouched, so `redact` is idempotent and `audit` on a redacted HAR reports 0 findings).

### Removed

- `pyproject.toml`, `src/http_har_redact/` (Python package), `tests/*.py` (pytest suite) and the Python
  wheel/sdist build artifacts — the Python v0.1.0 baseline lives at tag `v0.1.0`.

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
