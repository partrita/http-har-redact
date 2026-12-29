"""HAR file loading, validation and writing."""

from __future__ import annotations

import json
from pathlib import Path


class HarError(RuntimeError):
    """Invalid/missing input or unwritable output — the CLI maps this to exit code 2."""


def validate_har(data: object, source: str = "input") -> None:
    if not isinstance(data, dict):
        raise HarError(f"{source}: top-level JSON value must be an object")
    log = data.get("log")
    if not isinstance(log, dict):
        raise HarError(f"{source}: missing 'log' object — not a HAR file")
    entries = log.get("entries")
    if not isinstance(entries, list):
        raise HarError(f"{source}: 'log.entries' must be an array")
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise HarError(f"{source}: log.entries[{index}] must be an object")
        if not isinstance(entry.get("request"), dict):
            raise HarError(f"{source}: log.entries[{index}].request must be an object")
        response = entry.get("response")
        if response is not None and not isinstance(response, dict):
            raise HarError(f"{source}: log.entries[{index}].response must be an object")


def load_har(path: str) -> dict:
    file_path = Path(path)
    if not file_path.exists():
        raise HarError(f"file not found: {path}")
    if not file_path.is_file():
        raise HarError(f"not a file: {path}")
    try:
        raw = file_path.read_bytes()
    except OSError as exc:
        raise HarError(f"cannot read {path}: {exc.strerror or exc}") from exc
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise HarError(f"{path}: not valid UTF-8 text") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise HarError(f"{path}: not valid JSON: {exc.msg} (line {exc.lineno}, column {exc.colno})") from exc
    validate_har(data, path)
    return data


def save_har(path: str, data: dict) -> None:
    try:
        payload = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
        Path(path).write_text(payload, encoding="utf-8")
    except OSError as exc:
        raise HarError(f"cannot write {path}: {exc.strerror or exc}") from exc
