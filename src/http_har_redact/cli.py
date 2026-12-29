"""Command-line interface for http-har-redact."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .engine import process_har
from .har import HarError, load_har, save_har
from .render import FORMATS, render_audit, render_redact, render_rules, resolve_format
from .rules import MODES, Policy, normalize_key

TOOL_NAME = "http-har-redact"
EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


class CliError(RuntimeError):
    """Usage-level error mapped to exit code 2."""


def _emit(text: str, output: str | None) -> None:
    if output:
        try:
            Path(output).write_text(text, encoding="utf-8")
        except OSError as exc:
            raise CliError(f"cannot write {output}: {exc.strerror or exc}") from exc
        print(f"wrote {output}", file=sys.stderr)
    else:
        sys.stdout.write(text)


def _add_policy_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--mode",
        choices=MODES,
        default="redact",
        help="redact: replace with [REDACTED]; hash: deterministic [REDACTED:<kind>#<hex6>] tags (default: redact)",
    )
    parser.add_argument(
        "--keep-header",
        action="append",
        default=[],
        metavar="NAME",
        help="never redact this header (wins over the built-in list and --redact-header); repeatable",
    )
    parser.add_argument(
        "--redact-header",
        action="append",
        default=[],
        metavar="NAME",
        help="treat this extra header name as sensitive; repeatable",
    )
    parser.add_argument(
        "--redact-query",
        action="append",
        default=[],
        metavar="NAME",
        help="treat this extra query/fragment parameter name as sensitive; repeatable",
    )
    parser.add_argument(
        "--redact-body-key",
        action="append",
        default=[],
        metavar="NAME",
        help="treat this extra JSON/form body field name as sensitive; repeatable",
    )
    parser.add_argument(
        "--strip-response-body",
        action="store_true",
        help="redact: remove response content.text entirely (content._stripped=true, size=0); audit always inspects bodies",
    )
    parser.add_argument(
        "--drop-host",
        action="append",
        default=[],
        metavar="HOST",
        help="drop entries whose URL host equals, is a subdomain of, or glob-matches HOST (repeatable)",
    )
    parser.add_argument(
        "--redact-emails",
        action="store_true",
        help="also mask email addresses in headers, URLs, bodies and PII fields",
    )
    parser.add_argument(
        "--redact-ips",
        action="store_true",
        help="also mask IPv4 addresses (headers, URLs, bodies, serverIPAddress)",
    )


def policy_from_args(args: argparse.Namespace) -> Policy:
    keep_headers = frozenset(h.strip().lower() for h in args.keep_header if h.strip())
    extra_headers = frozenset(h.strip().lower() for h in args.redact_header if h.strip())
    extra_query = frozenset(normalize_key(q) for q in args.redact_query if normalize_key(q))
    extra_body = frozenset(normalize_key(b) for b in args.redact_body_key if normalize_key(b))
    drop_hosts = tuple(h.strip().lower() for h in args.drop_host if h.strip())
    return Policy(
        mode=args.mode,
        keep_headers=keep_headers,
        extra_headers=extra_headers,
        extra_query_keys=extra_query,
        extra_body_keys=extra_body,
        strip_response_body=args.strip_response_body,
        drop_hosts=drop_hosts,
        redact_emails=args.redact_emails,
        redact_ips=args.redact_ips,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description=(
            "Audit and redact secrets in browser-exported .har (HTTP Archive) files: cookies, "
            "Authorization, API keys, CSRF/session tokens, sensitive query/body fields, optional "
            "emails and IPs. Audit output never prints raw secret values."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    audit_p = sub.add_parser("audit", help="report sensitive findings without modifying the HAR")
    audit_p.add_argument("input", metavar="INPUT.har", help="HAR file to audit")
    _add_policy_args(audit_p)
    audit_p.add_argument("--format", choices=FORMATS, default=None, help="report format (default: text)")
    audit_p.add_argument("--output", metavar="FILE", help="write the report to FILE instead of stdout")
    audit_p.set_defaults(func=_cmd_audit)

    redact_p = sub.add_parser("redact", help="write a shareable copy of the HAR with sensitive values masked")
    redact_p.add_argument("input", metavar="INPUT.har", help="HAR file to read")
    redact_p.add_argument("-o", "--output", required=True, metavar="OUTPUT.har", help="output HAR path (must differ from input)")
    _add_policy_args(redact_p)
    redact_p.add_argument("--format", choices=FORMATS, default=None, help="report format (default: text)")
    redact_p.add_argument("--report", metavar="FILE", help="write the report to FILE instead of stdout")
    redact_p.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="exit 1 when at least one sensitive item was found (the redacted HAR is still written)",
    )
    redact_p.set_defaults(func=_cmd_redact)

    rules_p = sub.add_parser("rules", help="list the sensitive-field catalog")
    rules_p.add_argument("--format", choices=("text", "json"), default="text", help="output format (default: text)")
    rules_p.set_defaults(func=_cmd_rules)

    version_p = sub.add_parser("version", help="print the version")
    version_p.set_defaults(func=_cmd_version)

    return parser


def _cmd_audit(args: argparse.Namespace) -> int:
    har = load_har(args.input)
    policy = policy_from_args(args)
    result = process_har(har, policy, apply=False)
    fmt = resolve_format(args.format, args.output)
    _emit(render_audit(result, args.input, policy, __version__, fmt), args.output)
    return EXIT_FINDINGS if result.total_findings > 0 else EXIT_OK


def _cmd_redact(args: argparse.Namespace) -> int:
    input_path = Path(args.input)
    output_path = Path(args.output)
    if output_path.resolve() == input_path.resolve():
        raise CliError("output path must differ from the input HAR")
    if args.report:
        report_path = Path(args.report)
        if report_path.resolve() in (input_path.resolve(), output_path.resolve()):
            raise CliError("report path must differ from the input and output HAR paths")
    har = load_har(args.input)
    policy = policy_from_args(args)
    result = process_har(har, policy, apply=True)
    save_har(args.output, har)
    fmt = resolve_format(args.format, args.report)
    _emit(render_redact(result, args.input, args.output, policy, __version__, fmt), args.report)
    if args.fail_on_findings and result.total_findings > 0:
        print(
            f"{TOOL_NAME}: {result.total_findings} sensitive item(s) were redacted (--fail-on-findings)",
            file=sys.stderr,
        )
        return EXIT_FINDINGS
    return EXIT_OK


def _cmd_rules(args: argparse.Namespace) -> int:
    sys.stdout.write(render_rules(__version__, args.format))
    return EXIT_OK


def _cmd_version(_args: argparse.Namespace) -> int:
    print(f"{TOOL_NAME} {__version__}")
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    try:
        args = parser.parse_args(raw)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else EXIT_ERROR
    try:
        return args.func(args)
    except (CliError, HarError) as exc:
        print(f"{TOOL_NAME}: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
