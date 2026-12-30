//! Command-line interface for http-har-redact (argparse-compatible flags, help and exit codes).

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::engine::process_har;
use crate::har::{io_strerror, load_har, save_har};
use crate::render::{render_audit, render_redact, render_rules, resolve_format, FORMATS};
use crate::rules::{normalize_key, Policy, MODES};
use crate::{TOOL_NAME, VERSION};

pub const EXIT_OK: i32 = 0;
pub const EXIT_FINDINGS: i32 = 1;
pub const EXIT_ERROR: i32 = 2;

fn top_usage() -> String {
    format!(
        "usage: {} [-h] [--version] {{audit,redact,rules,version}} ...",
        TOOL_NAME
    )
}

fn audit_usage() -> String {
    format!(
        "usage: {} audit [-h] [--mode {{redact,hash}}] [--keep-header NAME]\n\
         \x20                            [--redact-header NAME] [--redact-query NAME]\n\
         \x20                            [--redact-body-key NAME] [--strip-response-body]\n\
         \x20                            [--drop-host HOST] [--redact-emails]\n\
         \x20                            [--redact-ips] [--format {{text,json,markdown}}]\n\
         \x20                            [--output FILE]\n\
         \x20                            INPUT.har",
        TOOL_NAME
    )
}

fn redact_usage() -> String {
    format!(
        "usage: {} redact [-h] -o OUTPUT.har [--mode {{redact,hash}}]\n\
         \x20                             [--keep-header NAME] [--redact-header NAME]\n\
         \x20                             [--redact-query NAME] [--redact-body-key NAME]\n\
         \x20                             [--strip-response-body] [--drop-host HOST]\n\
         \x20                             [--redact-emails] [--redact-ips]\n\
         \x20                             [--format {{text,json,markdown}}] [--report FILE]\n\
         \x20                             [--fail-on-findings]\n\
         \x20                             INPUT.har",
        TOOL_NAME
    )
}

fn rules_usage() -> String {
    format!("usage: {} rules [-h] [--format {{text,json}}]", TOOL_NAME)
}

fn version_usage() -> String {
    format!("usage: {} version [-h]", TOOL_NAME)
}

fn top_help() -> String {
    format!(
        concat!(
            "{usage}\n\n",
            "Audit and redact secrets in browser-exported .har (HTTP Archive) files:\n",
            "cookies, Authorization, API keys, CSRF/session tokens, sensitive query/body\n",
            "fields, optional emails and IPs. Audit output never prints raw secret values.\n",
            "\n",
            "positional arguments:\n",
            "  {{audit,redact,rules,version}}\n",
            "    audit               report sensitive findings without modifying the HAR\n",
            "    redact              write a shareable copy of the HAR with sensitive\n",
            "                        values masked\n",
            "    rules               list the sensitive-field catalog\n",
            "    version             print the version\n",
            "\n",
            "options:\n",
            "  -h, --help            show this help message and exit\n",
            "  --version             show program's version number and exit\n",
        ),
        usage = top_usage()
    )
}

fn policy_options_help() -> &'static str {
    concat!(
        "  --mode {redact,hash}  redact: replace with [REDACTED]; hash: deterministic\n",
        "                        [REDACTED:<kind>#<hex6>] tags (default: redact)\n",
        "  --keep-header NAME    never redact this header (wins over the built-in list\n",
        "                        and --redact-header); repeatable\n",
        "  --redact-header NAME  treat this extra header name as sensitive; repeatable\n",
        "  --redact-query NAME   treat this extra query/fragment parameter name as\n",
        "                        sensitive; repeatable\n",
        "  --redact-body-key NAME\n",
        "                        treat this extra JSON/form body field name as\n",
        "                        sensitive; repeatable\n",
        "  --strip-response-body\n",
        "                        redact: remove response content.text entirely\n",
        "                        (content._stripped=true, size=0); audit always\n",
        "                        inspects bodies\n",
        "  --drop-host HOST      drop entries whose URL host equals, is a subdomain of,\n",
        "                        or glob-matches HOST (repeatable)\n",
        "  --redact-emails       also mask email addresses in headers, URLs, bodies and\n",
        "                        PII fields\n",
        "  --redact-ips          also mask IPv4 addresses (headers, URLs, bodies,\n",
        "                        serverIPAddress)\n",
    )
}

fn audit_help() -> String {
    format!(
        concat!(
            "{usage}\n\n",
            "positional arguments:\n",
            "  INPUT.har             HAR file to audit\n",
            "\n",
            "options:\n",
            "  -h, --help            show this help message and exit\n",
            "{policy}",
            "  --format {{text,json,markdown}}\n",
            "                        report format (default: text)\n",
            "  --output FILE         write the report to FILE instead of stdout\n",
        ),
        usage = audit_usage(),
        policy = policy_options_help()
    )
}

fn redact_help() -> String {
    format!(
        concat!(
            "{usage}\n\n",
            "positional arguments:\n",
            "  INPUT.har             HAR file to read\n",
            "\n",
            "options:\n",
            "  -h, --help            show this help message and exit\n",
            "  -o OUTPUT.har, --output OUTPUT.har\n",
            "                        output HAR path (must differ from input)\n",
            "{policy}",
            "  --format {{text,json,markdown}}\n",
            "                        report format (default: text)\n",
            "  --report FILE         write the report to FILE instead of stdout\n",
            "  --fail-on-findings    exit 1 when at least one sensitive item was found (the\n",
            "                        redacted HAR is still written)\n",
        ),
        usage = redact_usage(),
        policy = policy_options_help()
    )
}

fn rules_help() -> String {
    format!(
        concat!(
            "{usage}\n\n",
            "options:\n",
            "  -h, --help            show this help message and exit\n",
            "  --format {{text,json}}  output format (default: text)\n",
        ),
        usage = rules_usage()
    )
}

fn version_help() -> String {
    format!(
        concat!(
            "{usage}\n\n",
            "options:\n",
            "  -h, --help  show this help message and exit\n",
        ),
        usage = version_usage()
    )
}

#[derive(Debug, Clone, Default)]
pub struct PolicyArgs {
    pub mode: String,
    pub keep_headers: Vec<String>,
    pub extra_headers: Vec<String>,
    pub extra_query: Vec<String>,
    pub extra_body: Vec<String>,
    pub strip_response_body: bool,
    pub drop_hosts: Vec<String>,
    pub redact_emails: bool,
    pub redact_ips: bool,
}

impl PolicyArgs {
    fn to_policy(&self) -> Policy {
        let keep_headers: BTreeSet<String> = self
            .keep_headers
            .iter()
            .map(|h| h.trim().to_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        let extra_headers: BTreeSet<String> = self
            .extra_headers
            .iter()
            .map(|h| h.trim().to_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        let extra_query_keys: BTreeSet<String> = self
            .extra_query
            .iter()
            .map(|q| normalize_key(q))
            .filter(|q| !q.is_empty())
            .collect();
        let extra_body_keys: BTreeSet<String> = self
            .extra_body
            .iter()
            .map(|b| normalize_key(b))
            .filter(|b| !b.is_empty())
            .collect();
        let drop_hosts: Vec<String> = self
            .drop_hosts
            .iter()
            .map(|h| h.trim().to_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        Policy {
            mode: if self.mode.is_empty() {
                "redact".to_string()
            } else {
                self.mode.clone()
            },
            keep_headers,
            extra_headers,
            extra_query_keys,
            extra_body_keys,
            strip_response_body: self.strip_response_body,
            drop_hosts,
            redact_emails: self.redact_emails,
            redact_ips: self.redact_ips,
        }
    }
}

#[derive(Debug)]
pub enum Command {
    Audit {
        input: String,
        policy: PolicyArgs,
        format: Option<String>,
        output: Option<String>,
    },
    Redact {
        input: String,
        output: String,
        policy: PolicyArgs,
        format: Option<String>,
        report: Option<String>,
        fail_on_findings: bool,
    },
    Rules {
        format: String,
    },
    Version,
}

#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum Action {
    Run(Command),
    Help(String),
    VersionFlag,
}

#[derive(Debug)]
pub struct ParseError {
    pub prog: String,
    pub usage: String,
    pub message: String,
}

impl ParseError {
    fn sub(subcommand: &str, usage: String, message: String) -> ParseError {
        ParseError {
            prog: format!("{} {}", TOOL_NAME, subcommand),
            usage,
            message,
        }
    }

    fn top(message: String) -> ParseError {
        ParseError {
            prog: TOOL_NAME.to_string(),
            usage: top_usage(),
            message,
        }
    }
}

fn split_option(arg: &str) -> (&str, Option<&str>) {
    if arg.starts_with("--") {
        if let Some((name, value)) = arg.split_once('=') {
            return (name, Some(value));
        }
    }
    (arg, None)
}

fn take_value(
    subcommand: &str,
    inline: Option<&str>,
    args: &[String],
    index: &mut usize,
    option_label: &str,
    usage: String,
) -> Result<String, ParseError> {
    if let Some(value) = inline {
        return Ok(value.to_string());
    }
    if *index + 1 < args.len() {
        // argparse refuses option-like tokens as values unless they look like negative numbers
        let next = &args[*index + 1];
        if next.starts_with('-') && next.len() > 1 {
            let looks_negative_number = next[1..].chars().all(|c| c.is_ascii_digit() || c == '.');
            if !looks_negative_number {
                return Err(ParseError::sub(
                    subcommand,
                    usage,
                    format!("argument {}: expected one argument", option_label),
                ));
            }
        }
        *index += 1;
        return Ok(args[*index].clone());
    }
    Err(ParseError::sub(
        subcommand,
        usage,
        format!("argument {}: expected one argument", option_label),
    ))
}

fn choice_error(
    subcommand: &str,
    option: &str,
    value: &str,
    choices: &[&str],
    usage: String,
) -> ParseError {
    ParseError::sub(
        subcommand,
        usage,
        format!(
            "argument {}: invalid choice: '{}' (choose from {})",
            option,
            value,
            choices.join(", ")
        ),
    )
}

fn classify_policy_option(
    sub: &str,
    name: &str,
    inline: Option<&str>,
    args: &[String],
    i: &mut usize,
    usage: &str,
    policy: &mut PolicyArgs,
) -> Result<bool, ParseError> {
    match name {
        "--mode" => {
            let value = take_value(sub, inline, args, i, "--mode", usage.to_string())?;
            if !MODES.contains(&value.as_str()) {
                return Err(choice_error(
                    sub,
                    "--mode",
                    &value,
                    &MODES,
                    usage.to_string(),
                ));
            }
            policy.mode = value;
        }
        "--keep-header" => {
            let value = take_value(sub, inline, args, i, "--keep-header", usage.to_string())?;
            policy.keep_headers.push(value);
        }
        "--redact-header" => {
            let value = take_value(sub, inline, args, i, "--redact-header", usage.to_string())?;
            policy.extra_headers.push(value);
        }
        "--redact-query" => {
            let value = take_value(sub, inline, args, i, "--redact-query", usage.to_string())?;
            policy.extra_query.push(value);
        }
        "--redact-body-key" => {
            let value = take_value(sub, inline, args, i, "--redact-body-key", usage.to_string())?;
            policy.extra_body.push(value);
        }
        "--strip-response-body" => {
            reject_inline(sub, inline, "--strip-response-body", usage)?;
            policy.strip_response_body = true;
        }
        "--drop-host" => {
            let value = take_value(sub, inline, args, i, "--drop-host", usage.to_string())?;
            policy.drop_hosts.push(value);
        }
        "--redact-emails" => {
            reject_inline(sub, inline, "--redact-emails", usage)?;
            policy.redact_emails = true;
        }
        "--redact-ips" => {
            reject_inline(sub, inline, "--redact-ips", usage)?;
            policy.redact_ips = true;
        }
        _ => return Ok(false),
    }
    Ok(true)
}

fn reject_inline(
    sub: &str,
    inline: Option<&str>,
    option: &str,
    usage: &str,
) -> Result<(), ParseError> {
    if let Some(value) = inline {
        return Err(ParseError::sub(
            sub,
            usage.to_string(),
            format!("argument {}: ignored explicit argument '{}'", option, value),
        ));
    }
    Ok(())
}

fn parse_policy_based(sub: &str, args: &[String]) -> Result<Action, ParseError> {
    let is_redact = sub == "redact";
    let usage = if is_redact {
        redact_usage()
    } else {
        audit_usage()
    };
    let mut policy = PolicyArgs {
        mode: "redact".to_string(),
        ..PolicyArgs::default()
    };
    let mut input: Option<String> = None;
    let mut output: Option<String> = None;
    let mut format: Option<String> = None;
    let mut report: Option<String> = None;
    let mut fail_on_findings = false;
    let mut unrecognized: Vec<String> = Vec::new();
    let mut only_positional = false;
    let mut i = 0usize;

    while i < args.len() {
        let arg = &args[i];
        if only_positional {
            if input.is_none() {
                input = Some(arg.clone());
            } else {
                unrecognized.push(arg.clone());
            }
            i += 1;
            continue;
        }
        if arg == "--" {
            only_positional = true;
            i += 1;
            continue;
        }
        if arg == "-h" || arg == "--help" {
            return Ok(Action::Help(if is_redact {
                redact_help()
            } else {
                audit_help()
            }));
        }
        if arg.starts_with("--") {
            let (name, inline) = split_option(arg);
            if classify_policy_option(sub, name, inline, args, &mut i, &usage, &mut policy)? {
                i += 1;
                continue;
            }
            match name {
                "--format" => {
                    let value = take_value(sub, inline, args, &mut i, "--format", usage.clone())?;
                    if !FORMATS.contains(&value.as_str()) {
                        return Err(choice_error(sub, "--format", &value, &FORMATS, usage));
                    }
                    format = Some(value);
                }
                "--output" => {
                    let value = take_value(sub, inline, args, &mut i, "--output", usage.clone())?;
                    output = Some(value);
                }
                "--report" if is_redact => {
                    let value = take_value(sub, inline, args, &mut i, "--report", usage.clone())?;
                    report = Some(value);
                }
                "--fail-on-findings" if is_redact => {
                    reject_inline(sub, inline, "--fail-on-findings", &usage)?;
                    fail_on_findings = true;
                }
                _ => unrecognized.push(arg.clone()),
            }
            i += 1;
            continue;
        }
        if is_redact && (arg == "-o" || (arg.starts_with("-o") && arg.len() > 2)) {
            if arg.len() > 2 {
                output = Some(arg[2..].to_string());
            } else {
                let value = take_value(sub, None, args, &mut i, "-o/--output", usage.clone())?;
                output = Some(value);
            }
            i += 1;
            continue;
        }
        if arg.starts_with('-') && arg.len() > 1 {
            unrecognized.push(arg.clone());
            i += 1;
            continue;
        }
        if input.is_none() {
            input = Some(arg.clone());
        } else {
            unrecognized.push(arg.clone());
        }
        i += 1;
    }

    // Required argument checks run before "unrecognized arguments" bubbling.
    if is_redact {
        let mut missing: Vec<&str> = Vec::new();
        if input.is_none() {
            missing.push("INPUT.har");
        }
        if output.is_none() {
            missing.push("-o/--output");
        }
        if !missing.is_empty() {
            return Err(ParseError::sub(
                sub,
                usage,
                format!(
                    "the following arguments are required: {}",
                    missing.join(", ")
                ),
            ));
        }
    } else if input.is_none() {
        return Err(ParseError::sub(
            sub,
            usage,
            "the following arguments are required: INPUT.har".to_string(),
        ));
    }

    if !unrecognized.is_empty() {
        return Err(ParseError::top(format!(
            "unrecognized arguments: {}",
            unrecognized.join(" ")
        )));
    }

    if is_redact {
        Ok(Action::Run(Command::Redact {
            input: input.unwrap(),
            output: output.unwrap(),
            policy,
            format,
            report,
            fail_on_findings,
        }))
    } else {
        Ok(Action::Run(Command::Audit {
            input: input.unwrap(),
            policy,
            format,
            output,
        }))
    }
}

fn parse_rules(args: &[String]) -> Result<Action, ParseError> {
    let usage = rules_usage();
    let mut format = "text".to_string();
    let mut unrecognized: Vec<String> = Vec::new();
    let mut only_positional = false;
    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        if only_positional {
            unrecognized.push(arg.clone());
            i += 1;
            continue;
        }
        if arg == "--" {
            only_positional = true;
            i += 1;
            continue;
        }
        if arg == "-h" || arg == "--help" {
            return Ok(Action::Help(rules_help()));
        }
        if arg.starts_with("--") {
            let (name, inline) = split_option(arg);
            match name {
                "--format" => {
                    let value =
                        take_value("rules", inline, args, &mut i, "--format", usage.clone())?;
                    if value != "text" && value != "json" {
                        return Err(choice_error(
                            "rules",
                            "--format",
                            &value,
                            &["text", "json"],
                            usage,
                        ));
                    }
                    format = value;
                }
                _ => unrecognized.push(arg.clone()),
            }
            i += 1;
            continue;
        }
        if arg.starts_with('-') && arg.len() > 1 {
            unrecognized.push(arg.clone());
            i += 1;
            continue;
        }
        unrecognized.push(arg.clone());
        i += 1;
    }
    if !unrecognized.is_empty() {
        return Err(ParseError::top(format!(
            "unrecognized arguments: {}",
            unrecognized.join(" ")
        )));
    }
    Ok(Action::Run(Command::Rules { format }))
}

fn parse_version(args: &[String]) -> Result<Action, ParseError> {
    let mut unrecognized: Vec<String> = Vec::new();
    for arg in args {
        if arg == "-h" || arg == "--help" {
            return Ok(Action::Help(version_help()));
        }
        if arg == "--" {
            continue;
        }
        unrecognized.push(arg.clone());
    }
    if !unrecognized.is_empty() {
        return Err(ParseError::top(format!(
            "unrecognized arguments: {}",
            unrecognized.join(" ")
        )));
    }
    Ok(Action::Run(Command::Version))
}

/// Parse argv like argparse: `http-har-redact [--help|--version] {audit,redact,rules,version} ...`
pub fn parse_args(argv: &[String]) -> Result<Action, ParseError> {
    if argv.is_empty() {
        return Err(ParseError::top(
            "the following arguments are required: command".to_string(),
        ));
    }
    // Tokens before the subcommand: -h/--help and --version act immediately; unknown
    // option-like tokens are carried into the subparser (argparse parse_known_args).
    let mut leading: Vec<String> = Vec::new();
    let mut cmd_index: Option<usize> = None;
    for (idx, token) in argv.iter().enumerate() {
        if token == "-h" || token == "--help" {
            return Ok(Action::Help(top_help()));
        }
        if token == "--version" {
            return Ok(Action::VersionFlag);
        }
        if token == "--" {
            continue;
        }
        if token.starts_with('-') && token.len() > 1 {
            leading.push(token.clone());
            continue;
        }
        cmd_index = Some(idx);
        break;
    }
    let Some(cmd_index) = cmd_index else {
        return Err(ParseError::top(
            "the following arguments are required: command".to_string(),
        ));
    };
    let first = argv[cmd_index].as_str();
    let mut rest: Vec<String> = leading;
    rest.extend(argv[cmd_index + 1..].iter().cloned());
    match first {
        "audit" | "redact" => parse_policy_based(first, &rest),
        "rules" => parse_rules(&rest),
        "version" => parse_version(&rest),
        other => Err(ParseError::top(format!(
            "argument command: invalid choice: '{}' (choose from audit, redact, rules, version)",
            other
        ))),
    }
}

/// Resolve a path like Python `Path.resolve()` (strict=False): canonicalize the existing
/// prefix and keep any non-existent tail.
pub fn resolve_path(path: &str) -> PathBuf {
    let p = Path::new(path);
    if let Ok(canon) = fs::canonicalize(p) {
        return canon;
    }
    let mut base = p.to_path_buf();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    loop {
        match base.file_name() {
            Some(name) if !base.as_os_str().is_empty() => {
                tail.push(name.to_os_string());
                let parent = base.parent().map(|x| x.to_path_buf());
                match parent {
                    Some(par) if !par.as_os_str().is_empty() => base = par,
                    _ => {
                        let rel = std::env::current_dir().unwrap_or_default();
                        base = rel;
                        if let Ok(canon) = fs::canonicalize(&base) {
                            base = canon;
                        }
                        break;
                    }
                }
                if let Ok(canon) = fs::canonicalize(&base) {
                    base = canon;
                    break;
                }
            }
            _ => break,
        }
    }
    let mut out = base;
    for part in tail.iter().rev() {
        out.push(part);
    }
    out
}

struct CliError(String);

fn emit(text: &str, output: Option<&str>) -> Result<(), CliError> {
    match output {
        Some(path) => {
            if let Err(err) = fs::write(path, text.as_bytes()) {
                return Err(CliError(format!(
                    "cannot write {}: {}",
                    path,
                    io_strerror(&err)
                )));
            }
            eprintln!("wrote {}", path);
            Ok(())
        }
        None => {
            let stdout = std::io::stdout();
            let mut lock = stdout.lock();
            let _ = lock.write_all(text.as_bytes());
            let _ = lock.flush();
            Ok(())
        }
    }
}

fn cmd_audit(
    input: &str,
    policy_args: &PolicyArgs,
    format: Option<&str>,
    output: Option<&str>,
) -> Result<i32, CliError> {
    let mut har = load_har(input).map_err(CliError)?;
    let policy = policy_args.to_policy();
    let result = process_har(&mut har, &policy, false);
    let fmt = resolve_format(format, output);
    let report = render_audit(&result, input, &policy, VERSION, &fmt);
    emit(&report, output)?;
    Ok(if result.total_findings() > 0 {
        EXIT_FINDINGS
    } else {
        EXIT_OK
    })
}

fn cmd_redact(
    input: &str,
    output: &str,
    policy_args: &PolicyArgs,
    format: Option<&str>,
    report: Option<&str>,
    fail_on_findings: bool,
) -> Result<i32, CliError> {
    if resolve_path(output) == resolve_path(input) {
        return Err(CliError(
            "output path must differ from the input HAR".to_string(),
        ));
    }
    if let Some(report_path) = report {
        let rp = resolve_path(report_path);
        if rp == resolve_path(input) || rp == resolve_path(output) {
            return Err(CliError(
                "report path must differ from the input and output HAR paths".to_string(),
            ));
        }
    }
    let mut har = load_har(input).map_err(CliError)?;
    let policy = policy_args.to_policy();
    let result = process_har(&mut har, &policy, true);
    save_har(output, &har).map_err(CliError)?;
    let fmt = resolve_format(format, report);
    let report_text = render_redact(&result, input, output, &policy, VERSION, &fmt);
    emit(&report_text, report)?;
    if fail_on_findings && result.total_findings() > 0 {
        eprintln!(
            "{}: {} sensitive item(s) were redacted (--fail-on-findings)",
            TOOL_NAME,
            result.total_findings()
        );
        return Ok(EXIT_FINDINGS);
    }
    Ok(EXIT_OK)
}

/// Run the CLI with `argv` (arguments after the program name) and return the exit code.
pub fn run(argv: &[String]) -> i32 {
    let action = match parse_args(argv) {
        Ok(action) => action,
        Err(err) => {
            eprintln!("{}\n{}: error: {}", err.usage, err.prog, err.message);
            return EXIT_ERROR;
        }
    };
    match action {
        Action::Help(text) => {
            print!("{}", text);
            EXIT_OK
        }
        Action::VersionFlag => {
            println!("{} {}", TOOL_NAME, VERSION);
            EXIT_OK
        }
        Action::Run(Command::Version) => {
            println!("{} {}", TOOL_NAME, VERSION);
            EXIT_OK
        }
        Action::Run(Command::Rules { format }) => {
            print!("{}", render_rules(VERSION, &format));
            EXIT_OK
        }
        Action::Run(Command::Audit {
            input,
            policy,
            format,
            output,
        }) => match cmd_audit(&input, &policy, format.as_deref(), output.as_deref()) {
            Ok(code) => code,
            Err(err) => {
                eprintln!("{}: error: {}", TOOL_NAME, err.0);
                EXIT_ERROR
            }
        },
        Action::Run(Command::Redact {
            input,
            output,
            policy,
            format,
            report,
            fail_on_findings,
        }) => match cmd_redact(
            &input,
            &output,
            &policy,
            format.as_deref(),
            report.as_deref(),
            fail_on_findings,
        ) {
            Ok(code) => code,
            Err(err) => {
                eprintln!("{}: error: {}", TOOL_NAME, err.0);
                EXIT_ERROR
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn top_level_help_and_version() {
        match parse_args(&args(&["--help"])).unwrap() {
            Action::Help(text) => {
                assert!(text.starts_with(
                    "usage: http-har-redact [-h] [--version] {audit,redact,rules,version} ..."
                ));
                assert!(text.contains("positional arguments:"));
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(matches!(
            parse_args(&args(&["--version"])).unwrap(),
            Action::VersionFlag
        ));
    }

    #[test]
    fn missing_command_and_invalid_choice() {
        let err = parse_args(&args(&[])).unwrap_err();
        assert_eq!(err.message, "the following arguments are required: command");
        assert_eq!(err.prog, "http-har-redact");
        let err = parse_args(&args(&["bogus"])).unwrap_err();
        assert_eq!(
            err.message,
            "argument command: invalid choice: 'bogus' (choose from audit, redact, rules, version)"
        );
    }

    #[test]
    fn audit_parsing_flags() {
        let action = parse_args(&args(&[
            "audit",
            "in.har",
            "--mode",
            "hash",
            "--keep-header",
            "cookie",
            "--redact-header=x-custom",
            "--redact-query",
            "coupon",
            "--redact-body-key",
            "pin",
            "--strip-response-body",
            "--drop-host",
            "analytics.example.com",
            "--redact-emails",
            "--redact-ips",
            "--format",
            "json",
            "--output",
            "out.json",
        ]))
        .unwrap();
        match action {
            Action::Run(Command::Audit {
                input,
                policy,
                format,
                output,
            }) => {
                assert_eq!(input, "in.har");
                assert_eq!(policy.mode, "hash");
                assert_eq!(policy.keep_headers, vec!["cookie".to_string()]);
                assert_eq!(policy.extra_headers, vec!["x-custom".to_string()]);
                assert_eq!(policy.extra_query, vec!["coupon".to_string()]);
                assert_eq!(policy.extra_body, vec!["pin".to_string()]);
                assert!(policy.strip_response_body);
                assert_eq!(policy.drop_hosts, vec!["analytics.example.com".to_string()]);
                assert!(policy.redact_emails && policy.redact_ips);
                assert_eq!(format.as_deref(), Some("json"));
                assert_eq!(output.as_deref(), Some("out.json"));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn redact_parsing_and_missing_required() {
        let action = parse_args(&args(&[
            "redact",
            "in.har",
            "-o",
            "out.har",
            "--fail-on-findings",
            "--report",
            "r.md",
        ]))
        .unwrap();
        match action {
            Action::Run(Command::Redact {
                input,
                output,
                fail_on_findings,
                report,
                ..
            }) => {
                assert_eq!(input, "in.har");
                assert_eq!(output, "out.har");
                assert!(fail_on_findings);
                assert_eq!(report.as_deref(), Some("r.md"));
            }
            other => panic!("unexpected {other:?}"),
        }
        let err = parse_args(&args(&["redact"])).unwrap_err();
        assert_eq!(
            err.message,
            "the following arguments are required: INPUT.har, -o/--output"
        );
        let err = parse_args(&args(&["redact", "in.har"])).unwrap_err();
        assert_eq!(
            err.message,
            "the following arguments are required: -o/--output"
        );
    }

    #[test]
    fn parse_errors_match_argparse_text() {
        let err = parse_args(&args(&["audit"])).unwrap_err();
        assert_eq!(
            err.message,
            "the following arguments are required: INPUT.har"
        );
        assert_eq!(err.prog, "http-har-redact audit");
        let err = parse_args(&args(&["audit", "x.har", "--format", "xml"])).unwrap_err();
        assert_eq!(
            err.message,
            "argument --format: invalid choice: 'xml' (choose from text, json, markdown)"
        );
        let err =
            parse_args(&args(&["redact", "x.har", "-o", "o.har", "--mode", "nope"])).unwrap_err();
        assert_eq!(
            err.message,
            "argument --mode: invalid choice: 'nope' (choose from redact, hash)"
        );
        let err = parse_args(&args(&["audit", "x.har", "--bogus"])).unwrap_err();
        assert_eq!(err.message, "unrecognized arguments: --bogus");
        assert_eq!(err.prog, "http-har-redact");
        let err = parse_args(&args(&["audit", "in.har", "--format"])).unwrap_err();
        assert_eq!(err.message, "argument --format: expected one argument");
        let err = parse_args(&args(&["audit", "in.har", "extra"])).unwrap_err();
        assert_eq!(err.message, "unrecognized arguments: extra");
        let err = parse_args(&args(&["rules", "--format", "yaml"])).unwrap_err();
        assert_eq!(
            err.message,
            "argument --format: invalid choice: 'yaml' (choose from text, json)"
        );
    }

    #[test]
    fn help_texts_for_subcommands() {
        for (sub, needle) in [
            (
                "audit",
                "usage: http-har-redact audit [-h] [--mode {redact,hash}]",
            ),
            (
                "redact",
                "usage: http-har-redact redact [-h] -o OUTPUT.har [--mode {redact,hash}]",
            ),
            (
                "rules",
                "usage: http-har-redact rules [-h] [--format {text,json}]",
            ),
            ("version", "usage: http-har-redact version [-h]"),
        ] {
            match parse_args(&args(&[sub, "--help"])).unwrap() {
                Action::Help(text) => assert!(text.starts_with(needle), "{sub}: {text}"),
                other => panic!("unexpected {other:?}"),
            }
        }
    }

    #[test]
    fn policy_normalisation_matches_python() {
        let policy = PolicyArgs {
            mode: "hash".to_string(),
            keep_headers: vec!["  cookie ".to_string(), "".to_string()],
            extra_headers: vec!["X-Custom".to_string()],
            extra_query: vec!["X-Coupon-Code".to_string()],
            extra_body: vec!["PIN".to_string()],
            strip_response_body: true,
            drop_hosts: vec![" Analytics.Example.com ".to_string()],
            redact_emails: true,
            redact_ips: true,
        }
        .to_policy();
        assert_eq!(policy.mode, "hash");
        assert!(policy.keep_headers.contains("cookie"));
        assert_eq!(policy.keep_headers.len(), 1);
        assert!(policy.extra_headers.contains("x-custom"));
        assert!(policy.extra_query_keys.contains("xcouponcode"));
        assert!(policy.extra_body_keys.contains("pin"));
        assert_eq!(policy.drop_hosts, vec!["analytics.example.com".to_string()]);
        assert!(policy.strip_response_body && policy.redact_emails && policy.redact_ips);
    }

    #[test]
    fn resolve_format_inference_from_output() {
        assert_eq!(resolve_format(None, Some("report.json")), "json");
        assert_eq!(resolve_format(None, Some("report.md")), "markdown");
        assert_eq!(resolve_format(Some("text"), Some("report.json")), "text");
    }

    #[test]
    fn short_output_flag_attached_and_equals_form() {
        match parse_args(&args(&["redact", "in.har", "-oout.har"])).unwrap() {
            Action::Run(Command::Redact { output, .. }) => assert_eq!(output, "out.har"),
            other => panic!("unexpected {other:?}"),
        }
        match parse_args(&args(&["redact", "in.har", "--output=out.har"])).unwrap() {
            Action::Run(Command::Redact { output, .. }) => assert_eq!(output, "out.har"),
            other => panic!("unexpected {other:?}"),
        }
    }
}
