import base64
import json
import os
import subprocess
import sys
from pathlib import Path

from helpers import hdrs, make_entry, make_har

from http_har_redact.cli import main
from http_har_redact.har import HarError, load_har, save_har


def write_har(path: Path, har: dict) -> Path:
    save_har(str(path), har)
    return path


def sample_har() -> dict:
    return make_har(
        make_entry(
            "https://api.example.com/v1/users?api_key=RAW_KEY&page=2",
            req_headers=hdrs(("Authorization", "Bearer RAW_TOKEN"), ("Cookie", "sid=RAW_SID"), ("X-Trace", "t-1")),
            req_cookies=[{"name": "sid", "value": "RAW_SID"}],
            query=[{"name": "api_key", "value": "RAW_KEY"}, {"name": "page", "value": "2"}],
            res_headers=hdrs(("Set-Cookie", "sid=RAW_SID; Path=/; HttpOnly")),
            content={"size": 42, "mimeType": "application/json", "text": '{"access_token":"RAW_ACCESS","ok":true}'},
            server_ip="198.51.100.10",
        ),
        make_entry(
            "https://analytics.example.com/collect?session_id=RAW_ANALYTICS",
            req_headers=hdrs(("Cookie", "aid=RAW_AID")),
            post={"mimeType": "application/json", "text": '{"password":"RAW_PASS"}'},
            server_ip="198.51.100.30",
        ),
    )


def test_audit_exit_1_when_findings_and_text_output(tmp_path, capsys):
    inp = write_har(tmp_path / "in.har", sample_har())
    assert main(["audit", str(inp)]) == 1
    out = capsys.readouterr().out
    assert "audit report" in out
    assert "RAW_" not in out and "198.51.100.10" not in out


def test_audit_exit_0_when_clean(tmp_path, capsys):
    inp = write_har(tmp_path / "clean.har", make_har(make_entry("https://example.com/", req_headers=hdrs(("Accept", "text/html")))))
    assert main(["audit", str(inp)]) == 0
    out = capsys.readouterr().out
    assert "No sensitive findings." in out


def test_audit_output_file_and_format_inference(tmp_path, capsys):
    inp = write_har(tmp_path / "in.har", sample_har())
    json_out = tmp_path / "audit.json"
    assert main(["audit", str(inp), "--output", str(json_out)]) == 1
    captured = capsys.readouterr()
    assert f"wrote {json_out}" in captured.err
    assert captured.out == ""
    payload = json.loads(json_out.read_text(encoding="utf-8"))
    assert payload["command"] == "audit"

    md_out = tmp_path / "audit.md"
    assert main(["audit", str(inp), "--output", str(md_out)]) == 1
    assert md_out.read_text(encoding="utf-8").startswith("# http-har-redact audit report")
    capsys.readouterr()

    txt_out = tmp_path / "audit.txt"
    assert main(["audit", str(inp), "--format", "json", "--output", str(txt_out)]) == 1
    assert json.loads(txt_out.read_text(encoding="utf-8"))["tool"] == "http-har-redact"
    capsys.readouterr()


def test_audit_unwritable_output(tmp_path, capsys):
    inp = write_har(tmp_path / "in.har", sample_har())
    assert main(["audit", str(inp), "--output", str(tmp_path / "missing" / "r.json")]) == 2
    assert "cannot write" in capsys.readouterr().err


def test_audit_missing_and_invalid_input(tmp_path, capsys):
    assert main(["audit", str(tmp_path / "nope.har")]) == 2
    assert "file not found" in capsys.readouterr().err
    bad = tmp_path / "bad.har"
    bad.write_text("{oops", encoding="utf-8")
    assert main(["audit", str(bad)]) == 2
    assert "not valid JSON" in capsys.readouterr().err
    not_har = tmp_path / "not.har"
    not_har.write_text('{"log": {}}', encoding="utf-8")
    assert main(["audit", str(not_har)]) == 2
    assert "entries" in capsys.readouterr().err


def test_redact_writes_output_and_report(tmp_path, capsys):
    inp = write_har(tmp_path / "in.har", sample_har())
    out = tmp_path / "out.har"
    assert main(["redact", str(inp), "-o", str(out)]) == 0
    report = capsys.readouterr().out
    assert "redact report" in report
    assert "RAW_" not in report
    redacted = load_har(str(out))
    blob = json.dumps(redacted)
    for secret in ("RAW_KEY", "RAW_TOKEN", "RAW_SID", "RAW_ACCESS", "RAW_ANALYTICS", "RAW_AID", "RAW_PASS"):
        assert secret not in blob
    assert "198.51.100.10" in blob  # IPs untouched without --redact-ips
    assert redacted["log"]["entries"][0]["request"]["headers"][0]["value"] == "Bearer [REDACTED]"
    assert json.loads(redacted["log"]["entries"][0]["response"]["content"]["text"]) == {"access_token": "[REDACTED]", "ok": True}


def test_redact_report_file_and_format_inference(tmp_path, capsys):
    inp = write_har(tmp_path / "in.har", sample_har())
    out = tmp_path / "out.har"
    report = tmp_path / "report.md"
    assert main(["redact", str(inp), "-o", str(out), "--report", str(report)]) == 0
    captured = capsys.readouterr()
    assert f"wrote {report}" in captured.err
    assert captured.out == ""
    text = report.read_text(encoding="utf-8")
    assert text.startswith("# http-har-redact redact report")
    assert "RAW_" not in text


def test_redact_output_path_guards(tmp_path, capsys):
    inp = write_har(tmp_path / "in.har", sample_har())
    before = inp.read_text(encoding="utf-8")
    assert main(["redact", str(inp), "-o", str(inp)]) == 2
    assert "must differ" in capsys.readouterr().err
    assert inp.read_text(encoding="utf-8") == before

    out = tmp_path / "out.har"
    assert main(["redact", str(inp), "-o", str(out), "--report", str(inp)]) == 2
    assert "report path must differ" in capsys.readouterr().err
    assert not out.exists()

    assert main(["redact", str(inp), "-o", str(out), "--report", str(out)]) == 2
    assert "report path must differ" in capsys.readouterr().err
    assert not out.exists()

    assert main(["redact", str(inp), "-o", str(tmp_path / "missing" / "out.har")]) == 2
    assert "cannot write" in capsys.readouterr().err


def test_redact_fail_on_findings(tmp_path, capsys):
    inp = write_har(tmp_path / "in.har", sample_har())
    out = tmp_path / "out.har"
    assert main(["redact", str(inp), "-o", str(out), "--fail-on-findings"]) == 1
    captured = capsys.readouterr()
    assert "sensitive item(s) were redacted" in captured.err
    assert out.exists()
    assert "RAW_KEY" not in out.read_text(encoding="utf-8")
    # clean input with --fail-on-findings exits 0
    clean = write_har(tmp_path / "clean.har", make_har(make_entry("https://example.com/")))
    assert main(["redact", str(clean), "-o", str(tmp_path / "clean.out.har"), "--fail-on-findings"]) == 0
    capsys.readouterr()


def test_policy_flags_reach_the_engine(tmp_path, capsys):
    entry = make_entry(
        "https://api.example.com/x?coupon=SAVE50&token=RAW_TOK",
        req_headers=hdrs(("Cookie", "sid=RAW_SID"), ("X-Custom", "secret"), ("Authorization", "Bearer RAW_AUTH")),
        post={"mimeType": "application/json", "text": '{"pin":"1234","password":"RAW_P"}'},
        content={"size": 28, "mimeType": "application/json", "text": '{"token":"RAW_RESP_TOK","ip":"198.51.100.9"}'},
        server_ip="198.51.100.8",
    )
    inp = write_har(tmp_path / "in.har", make_har(entry))
    out = tmp_path / "out.har"
    code = main(
        [
            "redact",
            str(inp),
            "-o",
            str(out),
            "--mode",
            "hash",
            "--keep-header",
            "cookie",
            "--redact-header",
            "x-custom",
            "--redact-query",
            "coupon",
            "--redact-body-key",
            "pin",
            "--strip-response-body",
            "--redact-ips",
            "--redact-emails",
            "--report",
            str(tmp_path / "r.json"),
        ]
    )
    assert code == 0
    capsys.readouterr()
    redacted = load_har(str(out))
    e = redacted["log"]["entries"][0]
    assert e["request"]["headers"][0]["value"] == "sid=RAW_SID"  # kept
    assert e["request"]["headers"][1]["value"].startswith("[REDACTED:header#")
    assert e["request"]["headers"][2]["value"].startswith("Bearer [REDACTED:auth#")
    assert "coupon=[REDACTED:query" in e["request"]["url"]
    assert e["request"]["postData"]["text"].startswith('{"pin":"[REDACTED:body#')
    assert "password" in json.loads(e["request"]["postData"]["text"])
    assert json.loads(e["request"]["postData"]["text"])["password"] != "RAW_P"
    assert "text" not in e["response"]["content"]
    assert e["response"]["content"]["_stripped"] is True
    assert e["serverIPAddress"].startswith("[REDACTED:ip#")
    report = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
    assert report["mode"] == "hash"
    assert report["stripped_bodies"] == 1
    assert report["policy"]["keep_headers"] == ["cookie"]
    assert report["policy"]["redact_headers"] == ["x-custom"]
    assert report["policy"]["redact_queries"] == ["coupon"]
    assert report["policy"]["redact_body_keys"] == ["pin"]
    assert report["policy"]["drop_hosts"] == []
    assert report["policy"]["redact_ips"] is True


def test_audit_policy_flags_and_drop_host(tmp_path, capsys):
    inp = write_har(tmp_path / "in.har", sample_har())
    code = main(["audit", str(inp), "--drop-host", "analytics.example.com", "--redact-ips", "--format", "json"])
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["entries_dropped"] == 1
    assert payload["dropped_entries"][0]["host"] == "analytics.example.com"
    assert payload["policy"]["drop_hosts"] == ["analytics.example.com"]
    assert payload["policy"]["redact_ips"] is True
    assert payload["by_kind"]["ip"] == 1  # serverIPAddress of entry 0 only
    assert "198.51.100.10" not in json.dumps(payload)


def test_rules_and_version_and_help(capsys):
    assert main(["rules"]) == 0
    assert capsys.readouterr().out.startswith("http-har-redact 0.1.0 — sensitive-field catalog")
    assert main(["rules", "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["tool"] == "http-har-redact"
    assert main(["version"]) == 0
    assert capsys.readouterr().out.strip() == "http-har-redact 0.1.0"
    assert main(["--help"]) == 0
    assert "usage: http-har-redact" in capsys.readouterr().out
    assert main(["--version"]) == 0
    assert "0.1.0" in capsys.readouterr().out


def test_invalid_options_exit_2(tmp_path, capsys):
    inp = write_har(tmp_path / "in.har", sample_har())
    assert main(["audit", str(inp), "--format", "xml"]) == 2
    capsys.readouterr()
    assert main(["redact", str(inp), "-o", str(tmp_path / "o.har"), "--mode", "nope"]) == 2
    capsys.readouterr()
    assert main(["redact", str(inp)]) == 2  # missing -o
    capsys.readouterr()


def test_python_module_entrypoint(tmp_path):
    inp = write_har(tmp_path / "in.har", sample_har())
    out = tmp_path / "out.har"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
    result = subprocess.run(
        [sys.executable, "-m", "http_har_redact", "redact", str(inp), "-o", str(out), "--format", "json"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["command"] == "redact"
    assert payload["entries_out"] == 2
    assert out.exists()


def test_base64_body_via_cli(tmp_path, capsys):
    payload = json.dumps({"password": "RAW_B64", "keep": 1})
    encoded = base64.b64encode(payload.encode("utf-8")).decode("ascii")
    entry = make_entry(
        "https://x.example.com/",
        content={"size": len(payload), "mimeType": "application/json", "encoding": "base64", "text": encoded},
    )
    inp = write_har(tmp_path / "in.har", make_har(entry))
    out = tmp_path / "out.har"
    assert main(["redact", str(inp), "-o", str(out)]) == 0
    capsys.readouterr()
    redacted = load_har(str(out))
    decoded = json.loads(base64.b64decode(redacted["log"]["entries"][0]["response"]["content"]["text"]).decode("utf-8"))
    assert decoded == {"password": "[REDACTED]", "keep": 1}


def test_har_error_type_is_used(tmp_path):
    import pytest

    with pytest.raises(HarError):
        load_har(str(tmp_path / "missing.har"))
