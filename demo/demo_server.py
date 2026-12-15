#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Web Audit 演示 / 自测站点（故意包含常见安全问题，请只在本机运行）。

启动：
    python demo/demo_server.py
然后访问 http://127.0.0.1:8765/ 查看页面，并用扫描器扫描该地址。
"""
from __future__ import annotations

import html
import os
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "127.0.0.1"
PORT = 8765

JQUERY_JS = (
    "/*! jQuery v3.4.1 | (c) JS Foundation */\n"
    "(function () { /* 演示用的旧版本 jQuery 占位文件 */ })();\n"
    "//# sourceMappingURL=jquery-3.4.1.min.map\n"
)
JQUERY_MAP = '{"version":3,"file":"jquery-3.4.1.min.js","sources":["jquery.js"],"names":[],"mappings":"AAAA"}'
LODASH_JS = "/*! lodash 4.17.20 */\nwindow.__demoLodash = {};\n"
ANGULAR_JS = "/*! AngularJS v1.8.2 */\nwindow.angular = window.angular || {};\n"
BOOTSTRAP_CSS = "/*! Bootstrap v4.1.3 */\nbody { margin: 0; }\n"

INDEX_HTML = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="generator" content="DemoCMS 1.2.3">
  <title>Demo 商城 — 本地安全测试站点</title>
  <link rel="stylesheet" href="/static/bootstrap-4.1.3.min.css">
  <script src="/static/jquery-3.4.1.min.js"></script>
  <script src="/static/lodash-4.17.20.min.js"></script>
  <script src="https://cdn.example.invalid/lib.min.js"></script>
</head>
<body>
  <h1>Demo 商城</h1>
  <p>这是一个<strong>故意留有安全问题</strong>的本地演示站点，仅用于验证扫描工具，请勿部署到公网。</p>
  <ul>
    <li><a href="/index.html">首页</a></li>
    <li><a href="/products.html">商品</a></li>
    <li><a href="/login.html">登录</a></li>
    <li><a href="/search?q=shoes">搜索 Shoes</a></li>
    <li><a href="/go?url=%2Fproducts.html">跳转（链接转发）</a></li>
    <li><a href="/api/user">用户 API</a></li>
    <li><a href="/uploads/">上传目录</a></li>
    <li><a href="/debug">调试接口</a></li>
    <li><a href="/cookie-redirect">登录后跳转（Cookie 演示）</a></li>
    <li><a href="https://external.example.invalid/docs" target="_blank">外部文档</a></li>
  </ul>
  <form method="POST" action="/account/update">
    <label>显示名称 <input name="display_name"></label>
    <button type="submit">更新资料</button>
  </form>
  <!-- TODO: api_key = demo_secret_123456 -->
  <script>
    var APP_CONFIG = { api_key: "demo_api_key_123456", endpoint: "/api/user" };
  </script>
  <img src="http://cdn.example.invalid/banner.jpg" alt="banner">
</body>
</html>
"""

PRODUCTS_HTML = """<!DOCTYPE html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>商品列表</title></head>
<body>
  <h1>商品列表</h1>
  <ul>
    <li>跑鞋 ¥299</li>
    <li>运动水壶 ¥59</li>
    <li>速干 T 恤 ¥99</li>
  </ul>
  <p><a href="/login.html">去登录</a> · <a href="/">返回首页</a></p>
  <p><a href="https://external.example.invalid/spec" target="_blank">商品规格（外部）</a></p>
  <!-- 测试备注：password = demo_pass_987654 -->
  <script>var demoPassword = "demo_pass_987654";</script>
</body>
</html>
"""

LOGIN_HTML = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <title>登录 — Demo</title>
  <script src="/static/angular-1.8.2.min.js"></script>
</head>
<body>
  <h1>登录</h1>
  <form method="GET" action="/dashboard">
    <label>用户名 <input name="username"></label>
    <label>密码 <input type="password" name="password"></label>
    <button type="submit">登录</button>
  </form>
  <p><a href="/">返回首页</a></p>
</body>
</html>
"""

DEBUG_HTML = """<!DOCTYPE html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>500 Internal Server Error</title></head>
<body>
  <h1>Internal Server Error</h1>
  <pre>Traceback (most recent call last):
  File "/srv/demo/main.py", line 42, in handler
    raise RuntimeError("boom")
RuntimeError: boom</pre>
</body>
</html>
"""

UPLOADS_HTML = """<!DOCTYPE html>
<html>
<head><title>Index of /uploads</title></head>
<body>
  <h1>Index of /uploads</h1>
  <ul>
    <li><a href="../">Parent Directory</a></li>
    <li><a href="report.pdf">report.pdf</a></li>
    <li><a href="avatar.png">avatar.png</a></li>
  </ul>
</body>
</html>
"""

ROBOTS_TXT = """User-agent: *
Disallow: /admin/
Disallow: /backup.zip
Disallow: /config/
Disallow: /tmp/
"""

GIT_HEAD = "ref: refs/heads/main\n"
GIT_CONFIG = "[core]\n\trepositoryformatversion = 0\n\tbare = false\n"
DOTENV = "DB_HOST=127.0.0.1\nDB_PASSWORD=demo_super_secret\nAPP_KEY=demo-key\n"
SWAGGER_UI = "<!DOCTYPE html><html><head><title>Swagger UI</title></head><body><div id='swagger-ui'></div></body></html>"
API_DOCS_V2 = '{"swagger":"2.0","basePath":"/","paths":{"/api/user":{"get":{}}}}'
API_DOCS_V3 = '{"openapi":"3.0.1","info":{"title":"Demo API"},"paths":{}}'
ACTUATOR_ENV = '{"activeProfiles":["prod"],"propertySources":[]}'
PHPINFO = "<!DOCTYPE html><html><head><title>phpinfo()</title></head><body><h1>PHP Version 7.4.3</h1></body></html>"
SERVER_STATUS = "<!DOCTYPE html><html><head><title>Apache Status</title></head><body><h1>Apache Server Status for 127.0.0.1</h1><p>Server Version: Apache/2.4.41</p></body></html>"
NGINX_STATUS = "Active connections: 2 \nserver accepts handled requests\n 10 10 10 \n"
WEB_XML = '<?xml version="1.0"?><web-app xmlns="http://xmlns.jcp.org/xml/ns/javaee" version="4.0"></web-app>'
COMPOSER_JSON = '{"name":"demo/site","require":{"php":">=8.0"}}'
PACKAGE_JSON = '{"name":"demo-site","dependencies":{"jquery":"^3.4.1"}}'
MANIFEST_MF = "Manifest-Version: 1.0\nMain-Class: demo.Main\n"
API_USER_JSON = '{"id":1,"name":"demo","role":"admin"}'

MEMBER_LOGIN_HTML = """<!DOCTYPE html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>会员登录 — Demo</title></head>
<body>
  <h1>会员登录</h1>
  <p>本页面用于演示 Web Audit 的账号密码登录功能。</p>
  <form method="POST" action="/member-login">
    <input type="hidden" name="csrf_token" value="demo-csrf-token">
    <label>邮箱 <input type="email" name="email" autocomplete="username"></label>
    <label>密码 <input type="password" name="password" autocomplete="current-password"></label>
    <label><input type="checkbox" name="remember" value="1"> 记住我</label>
    <button type="submit">登录</button>
  </form>
  <p><a href="/">返回首页</a></p>
</body>
</html>
"""

MEMBER_HOME_HTML = """<!DOCTYPE html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>会员中心</title></head>
<body>
  <h1>会员中心</h1>
  <p>只有登录后才能看到的内容（本地演示）。</p>
  <ul>
    <li><a href="/member/profile.html">个人资料</a></li>
    <li><a href="/">返回首页</a></li>
  </ul>
</body>
</html>
"""

MEMBER_PROFILE_HTML = """<!DOCTYPE html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>个人资料</title></head>
<body>
  <h1>个人资料</h1>
  <p>会员私有资料（本地演示数据，并非真实用户信息）。</p>
  <p><a href="/member/">返回会员中心</a></p>
</body>
</html>
"""


def _encode(value: str | bytes) -> bytes:
    return value.encode("utf-8") if isinstance(value, str) else value


class Handler(BaseHTTPRequestHandler):
    server_version = "DemoShop/1.0"
    sys_version = ""
    protocol_version = "HTTP/1.0"

    def log_message(self, fmt, *args):  # 保持测试输出干净；需要日志时设置 DEMO_LOG=1
        if os.environ.get("DEMO_LOG"):
            super().log_message(fmt, *args)

    def _cookie_map(self) -> dict[str, str]:
        cookies: dict[str, str] = {}
        for part in (self.headers.get("Cookie") or "").split(";"):
            if "=" in part:
                key, value = part.split("=", 1)
                if key.strip():
                    cookies[key.strip()] = value.strip()
        return cookies

    def _send(self, status: int, body: str | bytes, ctype: str = "text/html; charset=utf-8",
              extra_headers: list[tuple[str, str]] | None = None) -> None:
        data = _encode(body)
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Powered-By", "PHP/7.4.3")
        origin = self.headers.get("Origin")
        if origin:
            # 故意配置错误：反射任意 Origin 并允许携带凭据
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Vary", "Origin")
        for name, value in (extra_headers or []):
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD" and data:
            self.wfile.write(data)

    def do_GET(self):  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        path = urllib.parse.unquote(parsed.path) or "/"
        query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

        if path in ("/", "/index.html"):
            self._send(200, INDEX_HTML, extra_headers=[
                ("Set-Cookie", "SESSIONID=demo-session-abc123; Path=/"),
                ("Set-Cookie", "theme=dark; Path=/"),
                ("Set-Cookie", "prefs=1; Path=/; SameSite=None"),
                ("Referrer-Policy", "unsafe-url"),
            ])
            return
        if path == "/products.html":
            self._send(200, PRODUCTS_HTML)
            return
        if path == "/login.html":
            self._send(200, LOGIN_HTML)
            return
        if path == "/dashboard":
            self._send(200, "<!DOCTYPE html><html><head><title>控制台</title></head><body><h1>控制台</h1><a href='/'>首页</a></body></html>")
            return
        if path == "/debug":
            self._send(500, DEBUG_HTML)
            return
        if path == "/uploads/":
            self._send(200, UPLOADS_HTML)
            return
        if path == "/api/user":
            self._send(200, API_USER_JSON, "application/json; charset=utf-8")
            return
        if path == "/search":
            q = query.get("q", [""])[0]
            # 故意不进行 HTML 转义，用于演示反射型回显（本地演示，无真实用户数据）
            body = (
                "<!DOCTYPE html><html><head><meta charset='utf-8'><title>搜索</title></head>"
                f"<body><h1>搜索：{q}</h1><p><a href='/'>返回首页</a></p></body></html>"
            )
            self._send(200, body)
            return
        if path == "/go":
            target = query.get("url", [""])[0]
            if target:
                self._send(302, "", "text/plain; charset=utf-8", extra_headers=[("Location", target)])
                return
            self._send(400, "missing url", "text/plain; charset=utf-8")
            return
        if path == "/static/jquery-3.4.1.min.js":
            self._send(200, JQUERY_JS, "application/javascript; charset=utf-8")
            return
        if path == "/static/jquery-3.4.1.min.map":
            self._send(200, JQUERY_MAP, "application/json; charset=utf-8")
            return
        if path == "/static/lodash-4.17.20.min.js":
            self._send(200, LODASH_JS, "application/javascript; charset=utf-8")
            return
        if path == "/static/angular-1.8.2.min.js":
            self._send(200, ANGULAR_JS, "application/javascript; charset=utf-8")
            return
        if path == "/static/bootstrap-4.1.3.min.css":
            self._send(200, BOOTSTRAP_CSS, "text/css; charset=utf-8")
            return
        if path == "/robots.txt":
            host = self.headers.get("Host") or f"{HOST}:{PORT}"
            self._send(200, ROBOTS_TXT + f"Sitemap: http://{host}/sitemap.xml\n", "text/plain; charset=utf-8")
            return
        if path == "/sitemap.xml":
            host = self.headers.get("Host") or f"{HOST}:{PORT}"
            base = f"http://{host}"
            body = (
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                f"<url><loc>{base}/about.html</loc></url>"
                f"<url><loc>{base}/login.html</loc></url>"
                "</urlset>"
            )
            self._send(200, body, "application/xml; charset=utf-8")
            return
        if path == "/member-login.html":
            if self._cookie_map().get("MEMBER_SESSION") == "demo-member-token":
                self._send(302, "", "text/plain; charset=utf-8", extra_headers=[("Location", "/member/")])
                return
            self._send(200, MEMBER_LOGIN_HTML, extra_headers=[("Set-Cookie", "PRELOGIN=1; Path=/")])
            return
        if path == "/member/":
            if self._cookie_map().get("MEMBER_SESSION") != "demo-member-token":
                self._send(302, "", "text/plain; charset=utf-8", extra_headers=[("Location", "/member-login.html")])
                return
            self._send(200, MEMBER_HOME_HTML)
            return
        if path == "/member/profile.html":
            if self._cookie_map().get("MEMBER_SESSION") != "demo-member-token":
                self._send(302, "", "text/plain; charset=utf-8", extra_headers=[("Location", "/member-login.html")])
                return
            self._send(200, MEMBER_PROFILE_HTML)
            return
        if path == "/cookie-redirect":
            self._send(302, "", "text/plain; charset=utf-8", extra_headers=[
                ("Location", "/products.html"),
                ("Set-Cookie", "AUTHTOKEN=demo-cookie-123; Path=/"),
            ])
            return
        if path == "/about.html":
            self._send(200, (
                "<!DOCTYPE html><html lang='zh-CN'><head><meta charset='utf-8'><title>关于 Demo</title></head>"
                "<body><h1>关于 Demo</h1>"
                "<p>这个页面只出现在 sitemap.xml 中，用于验证 Sitemap 发现能力。</p>"
                "<form method='GET' action='/search'><input name='q' value='shoes'><button>搜索</button></form>"
                "<ul><li><a href='/product.php?id=1'>热门商品</a></li><li><a href='/'>返回首页</a></li></ul>"
                "</body></html>"
            ))
            return
        if path == "/product.php":
            pid = query.get("id", ["1"])[0]
            if "'" in pid:
                self._send(500, (
                    "<!DOCTYPE html><html><head><title>数据库错误</title></head><body>"
                    "<h1>Database Error</h1><p>You have an error in your SQL syntax; check the manual that "
                    "corresponds to your MySQL server version for the right syntax to use near '' at line 1</p>"
                    "</body></html>"
                ))
                return
            safe_pid = html.escape(pid, quote=True)
            self._send(200, (
                f"<!DOCTYPE html><html lang='zh-CN'><head><meta charset='utf-8'><title>商品 {safe_pid}</title></head>"
                f"<body><h1>商品 #{safe_pid}</h1><p><a href='/'>返回首页</a></p></body></html>"
            ))
            return
        if path == "/.git/HEAD":
            self._send(200, GIT_HEAD, "text/plain; charset=utf-8")
            return
        if path == "/.git/config":
            self._send(200, GIT_CONFIG, "text/plain; charset=utf-8")
            return
        if path == "/.env":
            self._send(200, DOTENV, "text/plain; charset=utf-8")
            return
        if path == "/.DS_Store":
            self._send(200, b"Bud1" + b"\x00" * 64, "application/octet-stream")
            return
        if path == "/phpinfo.php":
            self._send(200, PHPINFO)
            return
        if path == "/server-status":
            self._send(200, SERVER_STATUS)
            return
        if path == "/nginx_status":
            self._send(200, NGINX_STATUS, "text/plain; charset=utf-8")
            return
        if path == "/swagger-ui.html":
            self._send(200, SWAGGER_UI)
            return
        if path == "/v2/api-docs":
            self._send(200, API_DOCS_V2, "application/json; charset=utf-8")
            return
        if path in ("/v3/api-docs", "/openapi.json"):
            self._send(200, API_DOCS_V3, "application/json; charset=utf-8")
            return
        if path == "/actuator/env":
            self._send(200, ACTUATOR_ENV, "application/json; charset=utf-8")
            return
        if path in ("/backup.zip", "/www.zip"):
            self._send(200, b"PK\x03\x04" + b"demo backup placeholder" + b"\x00" * 128, "application/zip")
            return
        if path == "/backup.tar.gz":
            self._send(200, b"\x1f\x8b\x08" + b"demo tar placeholder" + b"\x00" * 128, "application/gzip")
            return
        if path in ("/backup.sql", "/db.sql"):
            self._send(200, "-- MySQL dump\nCREATE TABLE users (id INT);\nINSERT INTO users VALUES (1);\n", "application/sql")
            return
        if path == "/WEB-INF/web.xml":
            self._send(200, WEB_XML, "application/xml; charset=utf-8")
            return
        if path == "/composer.json":
            self._send(200, COMPOSER_JSON, "application/json; charset=utf-8")
            return
        if path == "/package.json":
            self._send(200, PACKAGE_JSON, "application/json; charset=utf-8")
            return
        if path == "/META-INF/MANIFEST.MF":
            self._send(200, MANIFEST_MF, "text/plain; charset=utf-8")
            return
        if path == "/.env.production":
            self._send(200, "DB_HOST=127.0.0.1\nDB_PASSWORD=demo_prod_secret\nJWT_SECRET=demo_jwt_secret\n", "text/plain; charset=utf-8")
            return
        if path == "/.env.bak":
            self._send(200, "DB_USER=demo\nDB_PASSWORD=demo_old_secret\n", "text/plain; charset=utf-8")
            return
        if path == "/.git-credentials":
            self._send(200, "https://demo-user:demo-pass@example.invalid/repo.git\n", "text/plain; charset=utf-8")
            return
        if path == "/id_rsa":
            self._send(200, "-----BEGIN OPENSSH PRIVATE KEY-----\nDEMO-KEY-NOT-REAL\n-----END OPENSSH PRIVATE KEY-----\n", "text/plain; charset=utf-8")
            return
        if path == "/wp-config.php.bak":
            self._send(200, "<?php\ndefine('DB_NAME', 'demo');\ndefine('DB_USER', 'demo');\ndefine('DB_PASSWORD', 'demo_secret');\n", "text/plain; charset=utf-8")
            return
        if path == "/appsettings.json":
            self._send(200, '{"Logging":{"LogLevel":{"Default":"Information"}},"ConnectionStrings":{"Default":"Server=demo;User Id=demo;Password=demo"}}', "application/json; charset=utf-8")
            return
        if path == "/web.config":
            self._send(200, '<?xml version="1.0"?><configuration><connectionStrings><add name="demo" connectionString="Server=demo;Database=demo;User Id=demo;Password=demo" /></connectionStrings><system.web /></configuration>', "application/xml; charset=utf-8")
            return
        if path == "/Dockerfile":
            self._send(200, "FROM python:3.12-slim\nWORKDIR /app\nCOPY . .\nCMD [\"python\", \"app.py\"]\n", "text/plain; charset=utf-8")
            return
        if path == "/docker-compose.yml":
            self._send(200, "services:\n  web:\n    image: nginx:1.25\n    ports:\n      - '80:80'\n", "text/plain; charset=utf-8")
            return
        if path == "/backup.rar":
            self._send(200, b"Rar!\x1a\x07\x00" + b"demo backup placeholder", "application/vnd.rar")
            return
        if path == "/backup.7z":
            self._send(200, b"7z\xbc\xaf\x27\x1c" + b"demo backup placeholder", "application/x-7z-compressed")
            return
        if path == "/dump.sql":
            self._send(200, "-- MySQL dump\nCREATE TABLE orders (id INT);\nINSERT INTO orders VALUES (1);\n", "application/sql")
            return
        if path == "/actuator/heapdump":
            self._send(200, b"JAVA PROFILE 1.0.2\x00" + b"demo heapdump placeholder" + b"\x00" * 64, "application/octet-stream")
            return
        if path == "/h2-console":
            self._send(200, "<!DOCTYPE html><html><head><title>H2 Console</title></head><body><h1>H2 Console</h1></body></html>")
            return
        if path == "/manager/html":
            self._send(200, "<!DOCTYPE html><html><head><title>Tomcat Web Application Manager</title></head><body><h1>Tomcat Web Application Manager</h1></body></html>")
            return
        if path == "/favicon.ico":
            self._send(204, b"", "image/x-icon")
            return
        self._send(404, "<!DOCTYPE html><html><head><title>404</title></head><body><h1>404 未找到页面</h1></body></html>")

    do_HEAD = do_GET  # noqa: N815

    def do_OPTIONS(self):  # noqa: N802
        self._send(
            200, "", "text/plain; charset=utf-8",
            extra_headers=[("Allow", "GET, HEAD, POST, PUT, DELETE, OPTIONS, TRACE")],
        )

    def do_TRACE(self):  # noqa: N802
        self._send(200, "TRACE demo", "text/plain; charset=utf-8")

    def do_POST(self):  # noqa: N802
        # 除演示用登录端点外，其余 POST 端点都不保存任何数据
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(min(length, 1_000_000)) if length else b""
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/member-login":
            form = urllib.parse.parse_qs(raw.decode("utf-8", errors="replace"), keep_blank_values=True)
            cookies = self._cookie_map()
            valid = (
                cookies.get("PRELOGIN") == "1"
                and form.get("csrf_token", [""])[0] == "demo-csrf-token"
                and form.get("email", [""])[0] == "demo@example.invalid"
                and form.get("password", [""])[0] == "demo-pass-123"
            )
            if valid:
                self._send(302, "", "text/plain; charset=utf-8", extra_headers=[
                    ("Location", "/member/"),
                    ("Set-Cookie", "MEMBER_SESSION=demo-member-token; Path=/; HttpOnly; SameSite=Lax"),
                ])
            else:
                self._send(401, MEMBER_LOGIN_HTML, extra_headers=[("Set-Cookie", "PRELOGIN=1; Path=/")])
            return
        self._send(200, "<!DOCTYPE html><html><body>Demo: 数据未保存。</body></html>")

    do_PUT = do_POST  # noqa: N815
    do_DELETE = do_POST  # noqa: N815


def main() -> int:
    host = sys.argv[1] if len(sys.argv) > 1 else HOST
    port = int(sys.argv[2]) if len(sys.argv) > 2 else PORT
    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.daemon_threads = True
    print(f"演示站点已启动：http://{host}:{port}/")
    print("这是故意存在安全问题的本地演示站点，请仅在本机使用。按 Ctrl+C 停止。")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n正在停止演示站点…")
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except OSError as exc:
        print(f"启动失败：{exc}")
        raise SystemExit(1)
