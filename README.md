# http-har-redact

[![CI](https://github.com/partrita/http-har-redact/actions/workflows/ci.yml/badge.svg)](https://github.com/partrita/http-har-redact/actions/workflows/ci.yml)
[![GitHub release](https://img.shields.io/github/v/release/partrita/http-har-redact?color=blue)](https://github.com/partrita/http-har-redact/releases)
[![Rust 1.80+](https://img.shields.io/badge/rust-1.80%2B-orange.svg?logo=rust&logoColor=white)](Cargo.toml)
[![pure Rust](https://img.shields.io/badge/pure%20Rust-single%20binary-brightgreen.svg)](Cargo.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)

**You dragged a `.har` export into a bug report — and it still carries your `Authorization` header,
session cookie, API key and OAuth tokens.**

`http-har-redact` **v0.2.0 — a pure Rust rewrite (single static binary)** — reads a browser DevTools
**HTTP Archive (`.har`)** file **offline**, and does two things:

- **`audit`** — reports *where* secrets are (entry index, request host/path, part, location, kind,
  count) **without ever printing a secret value**, and without modifying the file.
- **`redact`** — writes a shareable copy of the HAR with sensitive values replaced by `[REDACTED]`
  (or deterministic correlation tags `[REDACTED:<kind>#<hex6>]` with `--mode hash`) while keeping
  the HAR structure, non-sensitive fields and headers intact.

`audit` exits `1` when it finds anything, so it works as a CI/pre-commit gate:
"do not commit/share this HAR until it is clean".

<sub>v0.2.0 is a pure Rust rewrite of the v0.1.0 Python CLI (the Python baseline is preserved at git tag `v0.1.0`).
The only dependency is the pure-Rust `regex` crate — no C compiler, no Python runtime, no libc (the release asset is a
~2.0 MB statically linked x86_64 Linux musl binary). Everything is processed offline; nothing is uploaded anywhere.</sub>

## What it redacts

| Where | What |
|---|---|
| **Request/response headers** | `Cookie`, `Set-Cookie`, `Authorization`, `Proxy-Authorization`, `X-API-Key`, `Api-Key`, `X-Goog-Api-Key`, `X-Amz-Security-Token`, `X-CSRF-Token`, `X-XSRF-Token`, `Csrf-Token`, `X-Session-Token`, `X-Session-Id`, `X-Auth-Token`, `X-Access-Token`, `X-Firebase-Token`, `X-Supabase-Auth`, `X-Hub-Signature(-256)` |
| **HAR cookie jars** | `request.cookies[]`, `response.cookies[]` values |
| **URL query & fragment** | Sensitive parameter names (`token`, `access_token`, `refresh_token`, `id_token`, `api_key`, `key`, `secret`, `client_secret`, `password`, `session_id`, `csrf_token`, `signature`, `X-Amz-*`, …) in `request.url` **and** `request.queryString[]`; OAuth `#access_token=…` fragments; `user:password@host` URL credentials |
| **Request bodies** | JSON keys (recursively, incl. arrays), `application/x-www-form-urlencoded`, and `postData.params[]` |
| **Response bodies** | JSON / form bodies in `response.content.text` (base64-encoded text-like bodies are decoded, redacted and re-encoded); non-JSON/form bodies with `--redact-emails`/`--redact-ips` |
| **Optional PII** (`--redact-emails`, `--redact-ips`) | Emails and IPv4 addresses in headers, URLs, bodies, plus `serverIPAddress` |

**Sensitive field-name matching** is normalized (lowercase, alphanumerics only — `X-API-Key` →
`xapikey`): exact names `password`, `passwd`, `pwd`, `passphrase`, `passcode`, `token`, `jwt`,
`bearer`, `secret`, `apikey`, `key`, `authorization`, `auth`, `auth_code`/`authorization_code`,
`cookie`, `set_cookie`, `session`, `session_id`, `sid`, `PHPSESSID`, `csrf(_token)`, `xsrf(_token)`,
`signature`, `sig`, `x-amz-signature`, `x-amz-credential`, `x-amz-security-token`,
`X-Goog-Signature`, `private_key`, `credential(s)` — plus anything starting with `password` or
ending with `password`, `passwd`, `secret`, `token`, `apikey`, `authorization`, `sessionid`,
`csrftoken`, `xsrftoken`, `privatekey`, `credential(s)`. `token_type` and `expires_in` are **not**
matched, so `{"token_type": "Bearer"}` survives intact.

**Customize:** `--keep-header NAME` exempts a header (wins over everything), `--redact-header NAME`,
`--redact-query NAME`, `--redact-body-key NAME` extend the catalog (all repeatable).

## Placeholders & correlation (`--mode`)

| Mode | Example output | Notes |
|---|---|---|
| `redact` (default) | `[REDACTED]` | Uniform placeholder. `Authorization: Bearer [REDACTED]`, `Cookie: session=[REDACTED]` |
| `hash` | `[REDACTED:auth#a1b2c3]` | `[REDACTED:<kind>#<hex6>]` where `hex6` = first 6 hex chars of `SHA-256(raw value)`. Same raw value → same hex everywhere, so you can still trace "this query token is the same one that appeared in the response body". In URL query strings the `#` is percent-encoded (`[REDACTED:query%23a1b2c3]`) to keep the URL valid; the hex is unchanged. |

- **Kinds:** `cookie`, `auth`, `api-key`, `csrf`, `session`, `header`, `query`, `url-password`,
  `body`, `email`, `ip`.
- **Idempotent:** values that are already `[REDACTED]` / `[REDACTED:<kind>#<hex6>]` markers are left
  untouched, so redacting twice changes nothing and `audit` on a redacted HAR reports **0 findings**.
- **Hash mode is correlation, not anonymisation.** A 24-bit digest of a low-entropy secret
  (password, PIN) can be brute-forced offline — use `redact` mode (or `--strip-response-body`)
  when the file leaves your trust boundary.

## Install

**Prebuilt static binary (Linux x86_64, musl — no libc, no Python):** download the
`http-har-redact-x86_64-unknown-linux-musl` asset from the
[v0.2.0 release](https://github.com/partrita/http-har-redact/releases/tag/v0.2.0), `chmod +x` it and run it:

```bash
curl -LO https://github.com/partrita/http-har-redact/releases/download/v0.2.0/http-har-redact-x86_64-unknown-linux-musl
chmod +x http-har-redact-x86_64-unknown-linux-musl
mv http-har-redact-x86_64-unknown-linux-musl ~/.local/bin/http-har-redact
http-har-redact audit session.har
```

**From source** (Rust 1.80+):

```bash
git clone https://github.com/partrita/http-har-redact && cd http-har-redact
cargo build --release            # target/release/http-har-redact
# or a fully static musl build:
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

## Quick start

```bash
http-har-redact audit  <input.har> [policy flags] [--format text|json|markdown] [--output FILE]
http-har-redact redact <input.har> -o <output.har> [policy flags] [--format text|json|markdown]
                                   [--report FILE] [--fail-on-findings]
http-har-redact rules [--format text|json]
http-har-redact version
```

Policy flags (both commands): `--mode redact|hash`, `--keep-header NAME`, `--redact-header NAME`,
`--redact-query NAME`, `--redact-body-key NAME`, `--strip-response-body`, `--drop-host HOST`,
`--redact-emails`, `--redact-ips`.

```bash
# 1) Audit first — where are the secrets? (exit 1 when anything is found; never prints values)
http-har-redact audit session.har

# 2) Write a shareable copy (structure preserved, sensitive values -> [REDACTED])
http-har-redact redact session.har -o session.public.har

# 3) Correlation tags instead of a flat placeholder
http-har-redact redact session.har -o session.hashed.har --mode hash

# 4) Drop noisy hosts, strip response bodies entirely, also hide emails and IPv4 addresses
http-har-redact redact session.har -o session.public.har \
  --drop-host analytics.example.com --strip-response-body --redact-emails --redact-ips

# 5) Keep a harmless header, redact a custom query parameter and body key
http-har-redact redact session.har -o session.public.har \
  --keep-header x-request-id --redact-query coupon --redact-body-key pin

# 6) Marksdown / JSON reports, and a CI gate that fails while findings exist
http-har-redact audit session.har --format markdown --output har-audit.md
http-har-redact redact session.har -o session.public.har --fail-on-findings   # exit 1 if anything was masked
http-har-redact audit session.public.har                                      # exit 0: clean
```

- `--format` defaults to `text`, or is inferred from `--output` / `--report` (`.json` → JSON,
  `.md`/`.markdown` → Markdown). An explicit `--format` wins.
- `--drop-host HOST` drops entries whose URL host **equals** `HOST`, is a **subdomain** of it
  (`a.HOST`), or matches it as an `fnmatch` glob (`*.example.com`). Dropped entries are counted in
  the report, excluded from output, and listed by index/host/path.
- `--strip-response-body` removes `response.content.text` (and `encoding`), sets `content.size = 0`
  and adds `content._stripped = true`. Audit ignores the flag and always inspects the original
  bodies.
- `redact` refuses `-o` equal to the input path and `--report` equal to either HAR path.

### Exit codes

| Code | Meaning |
|---:|---|
| `0` | Success — `redact` done; `audit` found nothing |
| `1` | `audit` found at least one sensitive item, or `redact --fail-on-findings` found at least one (the output HAR is still written) |
| `2` | Invalid input: missing file, invalid JSON, not a HAR (`log.entries` etc.), bad option, output/report path conflict, unwritable output |

### Auditing cannot leak secrets by construction

`audit` findings only store the entry index, phase, method, **sanitised** host/path (no userinfo,
no query string, emails/IPs masked even in labels), location label, kind and count. Renderers never
receive raw values. Values in `Cookie`/`Authorization`/query/body are never echoed — only their
parameter or header *names* (`url.query[api_key]`, `headers[Cookie]`, `postData.text.password`)
appear. Note that a secret that sits inside a **URL path segment** (not a query value) is shown as
part of `path`; review the audit before sharing the report itself.

## Example output (from the bundled demo)

`examples/sample.har` is a 6-entry HAR with **obvious dummy secrets** (`DUMMY_*` values,
`example.com` hosts, TEST-NET IPs). `examples/run_demo.sh` regenerates every committed output
byte-for-byte with the Rust binary; CI verifies `git diff --exit-code -- examples/`.

```text
$ http-har-redact audit examples/sample.har        # exit 1
http-har-redact 0.2.0 — audit report
Input   : examples/sample.har
Entries : 6 total · 6 scanned · 0 dropped · 6 affected
Findings: 27 sensitive item(s) — no secret values are shown

By kind
  body          8
  cookie        8
  query         5
  auth          2
  api-key       1
  csrf          1
  session       1
  url-password  1

Findings
  #   entry  part      method  host                   path          location                     kind          COUNT
  1   0      request   GET     api.example.com        /v1/users     url.query[api_key]           query         1
  2   0      request   GET     api.example.com        /v1/users     headers[Authorization]       auth          1
  3   0      request   GET     api.example.com        /v1/users     headers[Cookie]              cookie        2
  4   0      request   GET     api.example.com        /v1/users     cookies[session]             cookie        1
  5   0      request   GET     api.example.com        /v1/users     cookies[theme]               cookie        1
  6   0      request   GET     api.example.com        /v1/users     queryString[api_key]         query         1
  7   0      response  GET     api.example.com        /v1/users     headers[Set-Cookie]          cookie        1
  8   0      response  GET     api.example.com        /v1/users     cookies[session]             cookie        1
  9   1      request   POST    auth.example.com       /oauth/token  headers[Authorization]       auth          1
  10  1      request   POST    auth.example.com       /oauth/token  headers[X-CSRF-Token]        csrf          1
  11  1      request   POST    auth.example.com       /oauth/token  postData.text.password       body          1
  ... (26 rows total, 27 replacements — the Cookie header counts 2) ...
```

`examples/audit_pii.txt` — the same audit with `--redact-emails --redact-ips` adds kind `email`
and `ip` findings (34 replacements: `postData.text.username`, `content.text.owner`,
`headers[X-Forwarded-For]`, `serverIPAddress`).

`redact examples/sample.har -o examples/sample.redacted.har` (`examples/sample.redacted.har`) —
structure preserved, non-sensitive values intact (`token_type`, `expires_in`, `page=2`,
`name=Demo+User`, `theme`…):

```json
"url": "https://api.example.com/v1/users?api_key=[REDACTED]&page=2",
"headers": [
  { "name": "Accept", "value": "application/json" },
  { "name": "Authorization", "value": "Bearer [REDACTED]" },
  { "name": "Cookie", "value": "session=[REDACTED]; theme=[REDACTED]" }
]
```

```json
// response body of the OAuth token call
{"access_token":"[REDACTED]","refresh_token":"[REDACTED]","token_type":"Bearer","expires_in":3600}
// form body (postData.text) — masked values are percent-encoded; postData.params is masked too
name=Demo+User&password=%5BREDACTED%5D&csrf_token=%5BREDACTED%5D
// URL credentials
https://demo:[REDACTED]@internal.example.com/status?debug=1
// OAuth fragment
https://app.example.com/callback#access_token=[REDACTED]&token_type=Bearer&expires_in=3600
```

`redact ... --mode hash --strip-response-body --drop-host analytics.example.com --redact-emails
--redact-ips` (`examples/sample.hashed.har` + `examples/redact-report.md`):

```json
"url": "https://api.example.com/v1/users?api_key=[REDACTED:query%23b4176b]&page=2",
{ "name": "Authorization", "value": "Bearer [REDACTED:auth#2c35b2]" },
{ "name": "Cookie", "value": "session=[REDACTED:cookie#b4935d]; theme=[REDACTED:cookie#e6bb56]" },
// same DUMMY_SESSION_ABC123 -> same #b4935d in headers, cookies[], Set-Cookie and response cookies[]
// queryString entry: "[REDACTED:query#b4176b]" (same hex as the URL, without %23)
"serverIPAddress": "[REDACTED:ip#631f08]",
"content": { "size": 0, "mimeType": "application/json", "_stripped": true }
```

Round-trip checks in the demo: `audit examples/sample.redacted.har` → exit `0`, and
`audit examples/sample.hashed.har --redact-emails --redact-ips` → exit `0`.

More committed outputs: `examples/audit.json` (machine-readable: `entries_*`, `total_findings`,
`by_kind`, `dropped_entries[]`, `policy`, `findings[]`), `examples/audit-report.md` (PR-comment
ready), `examples/redact-report.txt`, `examples/redact-report.md`, `examples/rules.txt`
(sensitive-field catalog).

## In CI (GitHub Actions)

```yaml
- name: HAR privacy gate (fail if a HAR with secrets is committed)
  run: |
    curl -Ls https://github.com/partrita/http-har-redact/releases/download/v0.2.0/http-har-redact-x86_64-unknown-linux-musl \
      -o /usr/local/bin/http-har-redact && chmod +x /usr/local/bin/http-har-redact
    http-har-redact audit *.har --format markdown --output har-audit.md
    # exit 1 when findings exist; the report (locations only) is written either way
```

Use `redact --fail-on-findings` when you want to *produce* a sanitised artifact and also signal
that masking happened.

### Enabling the bundled CI workflow

GitHub Actions workflows cannot be pushed with the Pickle GitHub App token (no `workflows`
permission), so the workflow lives at [`ci/ci.yml`](ci/ci.yml). To enable it, either:

1. **GitHub web UI** — *Add file → Create new file*, path `.github/workflows/ci.yml`, paste the
   contents of `ci/ci.yml`, commit on `main`; or
2. **A token with `workflow` scope**:

```bash
mkdir -p .github/workflows
cp ci/ci.yml .github/workflows/ci.yml
git add .github/workflows/ci.yml
git commit -m "ci: enable GitHub Actions workflow"
git push
```

## Design notes & limitations

- **One traversal for both commands.** `audit` and `redact` use the same engine (`apply=False/True`),
  so the audit report is an exact preview of what `redact` changes. `audit` never mutates the HAR.
- **Header names are matched case-insensitively; field names normalized** (see above). Custom
  `--redact-query`/`--redact-body-key` names are normalized the same way.
- **Body formats:** JSON (any `+json` mime or text starting with `{`/`[`) and
  `application/x-www-form-urlencoded` (by mime or strict `k=v&k=v` shape). JSON bodies are
  re-serialised compactly (or with 2-space indent when the original spanned lines), so JSON
  whitespace/key-spacing is not preserved byte-for-byte. Multipart bodies, XML, HTML forms and
  protobuf are not parsed for field names (only optional email/IP regexes apply to text-like
  bodies). Binary `base64` bodies are skipped unless the mime is text/JSON/XML/form.
- **HAR stores form data twice** (`postData.params` and `postData.text`); both copies are masked
  and audited separately, which is why one password can show up as two findings.
- **Cookies:** Cookie headers mask every `name=value` pair; Set-Cookie headers mask only the first
  pair and keep attributes (`Path`, `Domain`, `Expires`, `HttpOnly`, `Secure`, `SameSite`,
  `Max-Age`). `request.cookies[]`/`response.cookies[]` values are masked.
- **`--strip-response-body`** removes response bodies before body redaction (so body findings for
  stripped responses disappear in `redact` output; `audit` still reports them).
- **`--redact-ips`** masks any dotted-quad that looks like IPv4 (octets 0–255) in headers, URLs,
  bodies and `serverIPAddress` — including version strings like `1.2.3.4` (documented trade-off).
  IPv6 is not covered.
- **Reports avoid raw secrets and PII by construction** (labels sanitised, no query in URLs), but a
  secret embedded in a URL *path* is still shown in the `path` column — redact/review before sharing
  reports.
- Large HARs are loaded fully into memory (JSON); files are re-serialised with `indent=2`.
- **Rust rewrite notes (v0.2.0)**: the JSON parser/serializer (insertion order, Python float `repr`,
  arbitrary-size integers, `ensure_ascii=False`), SHA-256 correlation tags, `urllib.parse`-compatible
  `quote`/`unquote_plus`/`urlsplit` host/port handling, Python `fnmatchcase` glob matching and
  base64 handling are implemented in-crate with no `serde`/`cc` build scripts. Python's IPv4
  lookbehind/lookahead boundaries are reproduced as explicit neighbour-character checks, so the same
  spans are accepted and rejected. A 123-case Python-v0.1.0-vs-Rust-v0.2.0 parity harness produces
  byte-identical stdout, stderr, exit codes and output files (only the embedded version string was
  normalised to `0.1.0`). Only long options must be spelled out (argparse's unambiguous-prefix
  abbreviation is not supported).

## Benchmarks — Python v0.1.0 vs Rust v0.2.0

Warm median of 3 runs, byte-identical output verified on every run (stdout, redacted HAR file and exit
codes; only the embedded version string is normalised). Synthetic deterministic dataset (seed 20261230):
a 12,000-entry `.har` of 14.0 MB (secrets in headers, cookies, URLs, JSON/form/base64 bodies and
`serverIPAddress`, plus emails and IPv4 addresses). Scripts and raw results live in
`work/rust-migration/benchmarks/` of the workspace that built this release.

| Workload | Python v0.1.0 | Rust v0.2.0 | Speed-up |
|---|---:|---:|---:|
| `audit` 12k-entry HAR, text (9.3 MB output) | 1.048 s | 0.475 s | **2.2×** |
| `audit` 12k-entry HAR, JSON (18.0 MB output) | 1.269 s | 0.449 s | **2.8×** |
| `audit` 12k-entry HAR, Markdown (8.5 MB output) | 0.929 s | 0.423 s | **2.2×** |
| `audit` 12k-entry HAR `--redact-emails --redact-ips`, JSON (21.1 MB output) | 1.509 s | 0.523 s | **2.9×** |
| `audit` 12k-entry HAR `--drop-host analytics.example.com`, text | 0.889 s | 0.434 s | **2.1×** |
| `redact` 12k-entry HAR `-o out.har` (redact mode, text report) | 1.680 s | 0.631 s | **2.7×** |
| `redact` 12k-entry HAR `--mode hash`, JSON report (18.0 MB) | 1.966 s | 0.915 s | **2.1×** |
| `redact` 12k-entry HAR `--mode hash --strip-response-body --drop-host --redact-emails --redact-ips` | 1.637 s | 0.727 s | **2.3×** |

## Roadmap

- [ ] `--redact-ipv6` and narrower IPv4 heuristics for version strings
- [ ] Multipart body field masking and HAR gzip (`.har.gz`) input
- [ ] `verify` command: confirm a redacted HAR contains no sensitive findings under a policy
- [ ] `--drop-entry` by index / URL regex, and `--keep-host` allow-list mode
- [ ] Streaming (ijson-free) handling for very large HARs

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test                  # 170 tests (unit + CLI + bundled demo)
bash examples/run_demo.sh   # regenerate examples/ (then `git diff --exit-code -- examples/`)
cargo build --release       # target/release/http-har-redact
```

## License

MIT © 2026 Taeyoon Kim — see [LICENSE](LICENSE).
