#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""生成用于测试离线 HAR 分析模式的示例文件。

用法：
    python demo/make_har.py [输出目录]

会在输出目录生成：
    demo.har       —— 从本地演示站点抓取的真实页面与响应头
    synthetic.har  —— 一个合成 HTTPS 页面，覆盖混合内容、表单、Cookie、组件版本等检查
"""
from __future__ import annotations

import base64
import datetime
import json
import sys
import threading
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from demo_server import Handler  # noqa: E402


def new_entry(url: str, status: int, headers: list[tuple[str, str]], body: bytes, mime: str,
              binary: bool = False) -> dict:
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    content: dict = {"size": len(body), "mimeType": mime}
    if binary:
        content["text"] = base64.b64encode(body).decode("ascii")
        content["encoding"] = "base64"
    else:
        content["text"] = body.decode("utf-8", errors="replace")
    return {
        "startedDateTime": now,
        "time": 0,
        "request": {
            "method": "GET",
            "url": url,
            "httpVersion": "HTTP/1.1",
            "headers": [],
            "queryString": [],
            "cookies": [],
            "headersSize": -1,
            "bodySize": 0,
        },
        "response": {
            "status": status,
            "statusText": "OK" if status < 400 else "Error",
            "httpVersion": "HTTP/1.1",
            "headers": [{"name": k, "value": v} for k, v in headers],
            "cookies": [],
            "content": content,
            "redirectURL": "",
            "headersSize": -1,
            "bodySize": len(body),
        },
        "cache": {},
        "timings": {"send": 0, "wait": 0, "receive": 0},
    }


def write_har(path: Path, entries: list[dict]) -> None:
    har = {
        "log": {
            "version": "1.2",
            "creator": {"name": "Web Audit demo HAR generator", "version": "1.0"},
            "entries": entries,
        }
    }
    path.write_text(json.dumps(har, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"已生成 {path}")


def fetch_entry(url: str) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "WebAudit-DemoHar/1.0", "Accept-Encoding": "identity"})
    with urllib.request.urlopen(req, timeout=5) as resp:
        body = resp.read()
        status = int(resp.status)
        headers = list(resp.headers.items())
        mime = resp.headers.get_content_type() or "application/octet-stream"
    binary = not (mime.startswith("text/") or "javascript" in mime or "json" in mime or "xml" in mime)
    return new_entry(url, status, headers, body, mime, binary=binary)


SYNTHETIC_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="generator" content="SynthCMS 9.0">
  <title>Synthetic Account</title>
  <link rel="stylesheet" href="http://cdn.example.invalid/site.css">
  <link rel="stylesheet" href="/static/site.css">
  <link rel="stylesheet" href="https://cdn.example.invalid/third.css">
  <script src="https://cdn.example.invalid/third-party.js"></script>
  <script src="https://shop.example.invalid/static/app.js"></script>
  <script src="/static/jquery-3.2.1.min.js"></script>
</head>
<body>
  <h1>Account</h1>
  <img src="http://cdn.example.invalid/logo.png" alt="logo">
  <a href="https://external.example.invalid/help" target="_blank">Help</a>
  <form method="POST" action="http://shop.example.invalid/login">
    <input name="username">
    <input type="password" name="password">
    <button type="submit">Sign in</button>
  </form>
  <form method="GET" action="/search">
    <input name="q">
    <input type="password" name="pin">
    <button type="submit">Search</button>
  </form>
  <!-- password = synthetic_secret_123 -->
  <script>var appConfig = { secret: "inline_secret_987654" };</script>
  <meta http-equiv="refresh" content="5;url=http://insecure.example.invalid/">
</body>
</html>
"""

SYNTHETIC_JS = (
    "/*! jQuery v3.2.1 | (c) JS Foundation */\n"
    "//# sourceMappingURL=app.js.map\n"
    "var token = 'synthetic_secret_value';\n"
    'var endpoint = "/api/orders";\n'
)

SYNTHETIC_CSS = (
    '@import url("http://cdn.example.invalid/theme.css");\n'
    'body { background: url("http://cdn.example.invalid/bg.png"); }\n'
    "/*# sourceMappingURL=site.css.map */\n"
)

SYNTHETIC_HTML_HEADERS = [
    ("Content-Type", "text/html; charset=utf-8"),
    ("Content-Security-Policy", "default-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline' http://cdn.example.invalid"),
    ("X-Frame-Options", "DENY"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
    ("Set-Cookie", "SID=abc123; Path=/; Secure; SameSite=Lax"),
    ("Set-Cookie", "pref=1; Path=/; SameSite=None"),
    ("Server", "nginx/1.18.0"),
    ("X-Powered-By", "PHP/8.1"),
]


def synthetic_entries() -> list[dict]:
    return [
        new_entry(
            "https://shop.example.invalid/account", 200, SYNTHETIC_HTML_HEADERS,
            SYNTHETIC_HTML.encode("utf-8"), "text/html",
        ),
        new_entry(
            "https://shop.example.invalid/static/app.js", 200,
            [("Content-Type", "application/javascript; charset=utf-8")],
            SYNTHETIC_JS.encode("utf-8"), "application/javascript",
        ),
        new_entry(
            "https://shop.example.invalid/static/site.css", 200,
            [("Content-Type", "text/css; charset=utf-8")],
            SYNTHETIC_CSS.encode("utf-8"), "text/css",
        ),
        new_entry(
            "https://shop.example.invalid/api/error", 500,
            [("Content-Type", "application/json; charset=utf-8")],
            b'{"error":"You have an error in your SQL syntax; check the manual"}', "application/json",
        ),
    ]


def build_real_entries() -> list[dict]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    urls = [
        base + "/",
        base + "/login.html",
        base + "/products.html",
        base + "/api/user",
        base + "/static/jquery-3.4.1.min.js",
    ]
    try:
        return [fetch_entry(u) for u in urls]
    finally:
        server.shutdown()
        server.server_close()


def main() -> int:
    out_dir = Path(sys.argv[1]).expanduser().resolve() if len(sys.argv) > 1 else HERE
    out_dir.mkdir(parents=True, exist_ok=True)
    real_entries = build_real_entries()
    write_har(out_dir / "demo.har", real_entries)
    write_har(out_dir / "synthetic.har", synthetic_entries())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
