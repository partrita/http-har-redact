#!/usr/bin/env bash
# Regenerate the committed examples/ outputs from examples/sample.har (all dummy secrets).
# The input, flags and relative paths are fixed, so every output is byte-for-byte reproducible.
# CI verifies `git diff --exit-code -- examples/` after running.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="${HTTP_HAR_REDACT_DEMO_OUT:-$ROOT/examples}"
mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
if [ -n "${HTTP_HAR_REDACT_BIN:-}" ]; then
  BIN="$HTTP_HAR_REDACT_BIN"
elif [ -x "$ROOT/target/release/http-har-redact" ]; then
  BIN="$ROOT/target/release/http-har-redact"
elif [ -x "$ROOT/target/x86_64-unknown-linux-musl/release/http-har-redact" ]; then
  BIN="$ROOT/target/x86_64-unknown-linux-musl/release/http-har-redact"
elif command -v cargo >/dev/null 2>&1; then
  cargo build --release --quiet --manifest-path "$ROOT/Cargo.toml"
  BIN="$ROOT/target/release/http-har-redact"
else
  echo "::error::no http-har-redact binary found — set HTTP_HAR_REDACT_BIN or run 'cargo build --release'" >&2
  exit 1
fi

run() { $BIN "$@"; }

expect_exit() {
  local expected="$1"
  shift
  local status=0
  run "$@" >/dev/null 2>&1 || status=$?
  if [ "$status" -ne "$expected" ]; then
    echo "::error::expected exit $expected from '$*' but got $status" >&2
    exit 1
  fi
}

# Work from a scratch directory laid out as "examples/sample.har" so reports always show
# the same relative paths regardless of where the repository is checked out.
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/examples"
cp "$ROOT/examples/sample.har" "$WORK/examples/sample.har"
cd "$WORK"

# 1) audit — exits 1 when sensitive findings exist; reports never contain raw secret values
expect_exit 1 audit examples/sample.har --format text --output "$OUT_DIR/audit.txt"
expect_exit 1 audit examples/sample.har --format json --output "$OUT_DIR/audit.json"
expect_exit 1 audit examples/sample.har --format markdown --output "$OUT_DIR/audit-report.md"

# 2) audit with the optional email/IP detectors enabled
expect_exit 1 audit examples/sample.har --redact-emails --redact-ips --format text --output "$OUT_DIR/audit_pii.txt"

# 3) redact — default [REDACTED] mode (HAR written inside $WORK so reports keep relative paths)
expect_exit 0 redact examples/sample.har -o examples/sample.redacted.har --format text --report "$OUT_DIR/redact-report.txt"
cp examples/sample.redacted.har "$OUT_DIR/sample.redacted.har"

# 4) redact — hash correlation tags + strip response bodies + drop analytics host + PII
expect_exit 0 redact examples/sample.har -o examples/sample.hashed.har \
  --mode hash --strip-response-body --drop-host analytics.example.com --redact-emails --redact-ips \
  --format markdown --report "$OUT_DIR/redact-report.md"
cp examples/sample.hashed.har "$OUT_DIR/sample.hashed.har"

# 5) catalog
run rules > "$OUT_DIR/rules.txt"

# 6) round-trip & exit-code checks
expect_exit 0 audit examples/sample.redacted.har
expect_exit 0 audit examples/sample.hashed.har --redact-emails --redact-ips
expect_exit 1 redact examples/sample.har -o "$WORK/tmp.har" --fail-on-findings
expect_exit 0 redact examples/sample.har -o "$WORK/tmp2.har"
expect_exit 2 audit examples/missing.har
expect_exit 2 redact examples/sample.har -o examples/sample.har
printf 'not json' > bad.har
expect_exit 2 audit bad.har
printf '{"log": {}}' > not-har.har
expect_exit 2 audit not-har.har
expect_exit 2 audit examples/sample.har --format xml

echo "examples regenerated in $OUT_DIR"
