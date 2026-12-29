import json

import pytest
from helpers import make_entry, make_har

from http_har_redact.har import HarError, load_har, save_har, validate_har


def test_load_valid_har(tmp_path):
    path = tmp_path / "sample.har"
    path.write_text(json.dumps(make_har(make_entry("https://example.com/"))), encoding="utf-8")
    data = load_har(str(path))
    assert data["log"]["version"] == "1.2"
    assert len(data["log"]["entries"]) == 1


def test_load_accepts_utf8_bom(tmp_path):
    path = tmp_path / "bom.har"
    path.write_bytes(b"\xef\xbb\xbf" + json.dumps(make_har()).encode("utf-8"))
    assert load_har(str(path))["log"]["entries"] == []


def test_save_and_load_roundtrip(tmp_path):
    data = make_har(make_entry("https://example.com/"))
    out = tmp_path / "out.har"
    save_har(str(out), data)
    assert load_har(str(out)) == data
    text = out.read_text(encoding="utf-8")
    assert text.endswith("\n")
    assert "\n  " in text  # pretty-printed


def test_save_unwritable(tmp_path):
    with pytest.raises(HarError) as exc:
        save_har(str(tmp_path / "missing-dir" / "out.har"), make_har())
    assert "cannot write" in str(exc.value)


def test_load_missing_file(tmp_path):
    with pytest.raises(HarError) as exc:
        load_har(str(tmp_path / "nope.har"))
    assert "file not found" in str(exc.value)


def test_load_directory(tmp_path):
    with pytest.raises(HarError) as exc:
        load_har(str(tmp_path))
    assert "not a file" in str(exc.value)


def test_load_invalid_json(tmp_path):
    path = tmp_path / "bad.har"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(HarError) as exc:
        load_har(str(path))
    assert "not valid JSON" in str(exc.value)


def test_load_non_utf8(tmp_path):
    path = tmp_path / "bin.har"
    path.write_bytes(b"\xff\xfe\x00\x01")
    with pytest.raises(HarError) as exc:
        load_har(str(path))
    assert "UTF-8" in str(exc.value)


@pytest.mark.parametrize(
    ("payload", "fragment"),
    [
        ([], "top-level"),
        ({"log": []}, "log"),
        ({"log": {}}, "entries"),
        ({"log": {"entries": {}}}, "entries"),
        ({"log": {"entries": [1]}}, "log.entries[0]"),
        ({"log": {"entries": [{}]}}, "request"),
        ({"log": {"entries": [{"request": "x"}]}}, "request"),
        ({"log": {"entries": [{"request": {}, "response": "x"}]}}, "response"),
    ],
)
def test_validate_har_rejects_invalid_structure(payload, fragment):
    with pytest.raises(HarError) as exc:
        validate_har(payload, "demo.har")
    assert fragment in str(exc.value)
    assert "demo.har" in str(exc.value)


def test_validate_har_accepts_missing_response():
    validate_har({"log": {"entries": [{"request": {"url": "https://example.com/"}}]}})


def test_validate_har_accepts_null_response():
    validate_har({"log": {"entries": [{"request": {}, "response": None}]}})
