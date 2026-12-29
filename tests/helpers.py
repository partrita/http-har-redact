"""Shared test helpers for building HAR fixtures."""

from __future__ import annotations

import copy


def hdrs(*pairs: tuple[str, str]) -> list[dict]:
    return [{"name": name, "value": value} for name, value in pairs]


def make_entry(
    url: str,
    *,
    method: str = "GET",
    req_headers: list[dict] | None = None,
    res_headers: list[dict] | None = None,
    req_cookies: list[dict] | None = None,
    res_cookies: list[dict] | None = None,
    query: list[dict] | None = None,
    post: dict | None = None,
    content: dict | None = None,
    server_ip: str | None = None,
) -> dict:
    request = {
        "method": method,
        "url": url,
        "httpVersion": "HTTP/1.1",
        "cookies": copy.deepcopy(req_cookies) if req_cookies is not None else [],
        "headers": copy.deepcopy(req_headers) if req_headers is not None else [],
        "queryString": copy.deepcopy(query) if query is not None else [],
        "headersSize": -1,
        "bodySize": 0,
    }
    if post is not None:
        request["postData"] = copy.deepcopy(post)
    entry = {
        "startedDateTime": "2026-12-30T09:00:00.000Z",
        "time": 10,
        "request": request,
        "response": {
            "status": 200,
            "statusText": "OK",
            "httpVersion": "HTTP/1.1",
            "cookies": copy.deepcopy(res_cookies) if res_cookies is not None else [],
            "headers": copy.deepcopy(res_headers) if res_headers is not None else [],
            "content": copy.deepcopy(content) if content is not None else {"size": 0, "mimeType": "text/plain", "text": ""},
            "redirectURL": "",
            "headersSize": -1,
            "bodySize": 0,
        },
        "cache": {},
        "timings": {},
    }
    if server_ip is not None:
        entry["serverIPAddress"] = server_ip
    return entry


def make_har(*entries: dict) -> dict:
    return {
        "log": {
            "version": "1.2",
            "creator": {"name": "pytest-fixture", "version": "1.0"},
            "pages": [],
            "entries": list(entries),
        }
    }


def find_entry(har: dict, index: int) -> dict:
    return har["log"]["entries"][index]


def header_value(entry: dict, phase: str, name: str) -> str | None:
    for header in entry[phase]["headers"]:
        if header.get("name") == name:
            return header.get("value")
    return None
