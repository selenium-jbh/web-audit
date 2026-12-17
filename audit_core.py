#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Web Audit 核心模块：数据模型、HTML 解析、HTTP 客户端与规则加载。

整个工具只依赖 Python 标准库；不会访问除目标之外的主机，也不会向任何
外部服务上报数据。
"""
from __future__ import annotations

import datetime
import email.utils
import gzip
import json
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

APP_NAME = "Web Audit"
VERSION = "1.3.1"
ROOT_DIR = Path(__file__).resolve().parent
RULES_DIR = ROOT_DIR / "rules"
DEFAULT_OUT_DIR = ROOT_DIR / "reports"
DEFAULT_UA = "Mozilla/5.0 (compatible; LocalWebAudit/1.0; self-check)"

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEVERITY_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
SEVERITY_LABEL = {
    "critical": "严重",
    "high": "高危",
    "medium": "中危",
    "low": "低危",
    "info": "提示",
}
SEVERITY_PENALTY = {"critical": 22, "high": 12, "medium": 6, "low": 2, "info": 0}

REDIRECT_CODES = {301, 302, 303, 307, 308}

PAGE_MAX_BYTES = 2_500_000
JS_MAX_BYTES = 1_500_000
TEXT_MAX_BYTES = 512_000

SKIP_EXTS = {
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".ico", ".bmp", ".tif", ".tiff",
    ".mp3", ".mp4", ".avi", ".mov", ".wmv", ".webm", ".ogg", ".wav", ".flac", ".m4a",
    ".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz", ".pdf", ".doc", ".docx",
    ".xls", ".xlsx", ".ppt", ".pptx", ".csv", ".exe", ".dll", ".msi", ".apk", ".dmg",
    ".iso", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".css", ".js", ".mjs", ".map",
    ".json", ".txt", ".xml", ".rss", ".atom",
}

SKIP_CRAWL_WORDS = re.compile(
    r"(?:logout|signout|log-out|delete|destroy|remove|revoke|unsubscribe|deactivate|"
    r"cancel|checkout|purchase|subscribe|place-order|add-to-cart|drop|"
    r"reset|transfer|withdraw|deposit|pay|payment|refund|payout|approve|confirm|grant|"
    r"suspend|ban|unban|lock|unlock|activate|enable|disable|ship|dispatch|buy)",
    re.I,
)

# 多段公共后缀（用于“同根域名”判断，不追求完整 PSL）
MULTI_SUFFIXES = {
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
    "com.hk", "com.tw", "com.sg", "com.au", "com.br", "com.mx",
    "co.uk", "co.jp", "co.kr", "co.in", "co.nz", "co.za", "org.uk", "ac.uk",
}


class ScanCancelled(Exception):
    """用户取消了扫描。"""


class BudgetExhausted(Exception):
    """达到最大请求数限制。"""


class TargetUnreachable(Exception):
    """目标不可达或目标地址无效。"""


class LoginFailed(Exception):
    """账号登录失败（用于需要登录的扫描）。"""


@dataclass
class ScanConfig:
    target: str = ""
    har: str | None = None
    max_pages: int = 50
    max_depth: int = 2
    max_requests: int = 600
    delay: float = 0.2
    timeout: float = 10.0
    cookie: str = ""
    extra_headers: dict[str, str] = field(default_factory=dict)
    proxy: str | None = None
    insecure: bool = False
    strict_tls: bool = False
    active: bool = False
    subdomains: bool = False
    max_js: int = 12
    max_css: int = 8
    # 账号密码登录（普通 HTML 表单）
    login_url: str = ""
    login_username: str = ""
    login_password: str = ""
    login_username_field: str = ""
    login_password_field: str = ""
    login_success_text: str = ""
    login_extra_fields: dict[str, str] = field(default_factory=dict)
    scan_paths: bool = True
    cors_probe: bool = True
    verbose: bool = False
    out_dir: str = str(DEFAULT_OUT_DIR)
    cancel_event: Any = None
    progress: Any = None


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    category: str
    location: str
    impact: str
    remediation: str
    evidence: str = ""
    confidence: str = "中"
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class AuditReport:
    target: str = ""
    final_url: str = ""
    mode: str = "live"
    started_at: str = ""
    finished_at: str = ""
    duration_seconds: float = 0.0
    pages_scanned: int = 0
    requests: int = 0
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    scanned_urls: list[str] = field(default_factory=list)
    score: int = 100
    grade: str = "A"
    fatal_error: str = ""
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class FetchResult:
    url: str
    final_url: str = ""
    status: int = 0
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""
    error: str | None = None
    elapsed: float = 0.0
    truncated: bool = False
    redirect_chain: list[tuple[str, int, str]] = field(default_factory=list)
    content_type: str = ""
    text_cache: str | None = None

    def header(self, name: str) -> str:
        return header_lookup(self.headers, name)

    def header_all(self, name: str) -> list[str]:
        return header_values(self.headers, name)

    def decoded_text(self) -> str:
        if self.text_cache is None:
            self.text_cache = decode_body(self.body, self.content_type or header_lookup(self.headers, "Content-Type"))
        return self.text_cache


@dataclass
class Document:
    url: str
    res: FetchResult
    kind: str
    text: str = ""
    parser: "PageParser | None" = None


# ---------------------------------------------------------------------------
# 通用工具
# ---------------------------------------------------------------------------

def now_text() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


def compact(text: str, limit: int = 400) -> str:
    text = re.sub(r"\s+", " ", str(text or "")).strip()
    return text[:limit] + ("…" if len(text) > limit else "")


def header_values(headers: list[tuple[str, str]], name: str) -> list[str]:
    key = name.lower()
    return [v for k, v in headers if k.lower() == key]


def header_lookup(headers: list[tuple[str, str]], name: str) -> str:
    vals = header_values(headers, name)
    return ", ".join(vals) if vals else ""


def normalize_url(base: str, href: str) -> str | None:
    """把 href 解析成绝对 URL；去掉片段与用户信息，只保留 http/https。"""
    if href is None:
        return None
    href = str(href).strip()
    if not href:
        return None
    low = href.lower()
    if low.startswith(("javascript:", "mailto:", "tel:", "data:", "blob:", "about:", "vbscript:")):
        return None
    try:
        absolute = urllib.parse.urljoin(base, href)
        parts = urllib.parse.urlsplit(absolute)
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https"):
            return None
        host = parts.hostname
        if not host:
            return None
        try:
            port = parts.port
        except ValueError:
            return None
        host = host.lower().rstrip(".")
        if any(ord(c) > 127 for c in host):
            host = host.encode("idna").decode("ascii")
        netloc = f"[{host}]" if ":" in host else host
        if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
            netloc = f"{netloc}:{port}"
        path = parts.path or "/"
        return urllib.parse.urlunsplit((scheme, netloc, path, parts.query, ""))
    except Exception:
        return None


def normalize_target(value: str) -> str | None:
    s = (value or "").strip()
    if not s:
        return None
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://", s):
        # 本机 / 私网地址默认用 http，其余域名默认用 https
        local_like = bool(re.match(
            r"^(?:localhost|127(?:\.\d+){3}|\[?::1\]?|10(?:\.\d+){3}|192\.168(?:\.\d+){2}|"
            r"172\.(?:1[6-9]|2\d|3[01])(?:\.\d+){2})(?::\d+)?(?:/|$)",
            s, re.I,
        ))
        s = ("http://" if local_like else "https://") + s
    u = normalize_url(s, s)
    if not u:
        return None
    if urllib.parse.urlsplit(u).scheme not in ("http", "https"):
        return None
    return u


def host_of(url: str) -> str:
    try:
        return (urllib.parse.urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def origin_of(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    netloc = parts.netloc.rsplit("@", 1)[-1]
    return f"{parts.scheme.lower()}://{netloc}"


def url_without_query(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


def base_domain(host: str) -> str:
    host = (host or "").lower().strip(".")
    if not host:
        return ""
    if re.fullmatch(r"[0-9.]+", host) or ":" in host:
        return host
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    last_two = ".".join(labels[-2:])
    if last_two in MULTI_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def suffix_related(a: str, b: str) -> bool:
    a, b = (a or "").lower().strip("."), (b or "").lower().strip(".")
    if not a or not b:
        return False
    return a == b or a.endswith("." + b) or b.endswith("." + a)


def decode_body(body: bytes, content_type: str = "") -> str:
    if not body:
        return ""
    if body.startswith(b"\xef\xbb\xbf"):
        return body.decode("utf-8-sig", errors="replace")
    if body.startswith(b"\xff\xfe") or body.startswith(b"\xfe\xff"):
        try:
            return body.decode("utf-16")
        except UnicodeDecodeError:
            pass
    candidates: list[str] = []
    m = re.search(r"charset\s*=\s*['\"]?([\w\-]+)", content_type or "", re.I)
    header_cs = m.group(1).lower() if m else ""
    head = body[:4096].decode("latin-1", errors="ignore")
    mm = re.search(r"<meta[^>]+charset\s*=\s*['\"]?([\w\-]+)", head, re.I)
    if not mm:
        mm = re.search(r"<\?xml[^>]+encoding\s*=\s*['\"]([\w\-]+)", head, re.I)
    meta_cs = mm.group(1).lower() if mm else ""
    if header_cs and not (header_cs in ("iso-8859-1", "latin-1") and meta_cs):
        candidates.append(header_cs)
    if meta_cs:
        candidates.append(meta_cs)
    if header_cs:
        candidates.append(header_cs)
    candidates += ["utf-8", "gb18030"]
    seen: set[str] = set()
    for cs in candidates:
        if cs in seen:
            continue
        seen.add(cs)
        try:
            return body.decode(cs)
        except (LookupError, UnicodeDecodeError):
            continue
    return body.decode("utf-8", errors="replace")


def classify_response(res: FetchResult) -> str:
    ct = (res.content_type or header_lookup(res.headers, "Content-Type")).lower()
    path = urllib.parse.urlsplit(res.final_url or res.url).path.lower()
    if "javascript" in ct or "ecmascript" in ct or path.endswith((".js", ".mjs")):
        return "js"
    if "html" in ct or "xhtml" in ct:
        return "html"
    if "css" in ct or path.endswith(".css"):
        return "css"
    if not ct:
        head = res.body[:256].lstrip().lower()
        if head.startswith((b"<!doctype html", b"<html")):
            return "html"
        if head.startswith((b"<?xml", b"{")):
            return "text"
    if ct.startswith("text/") or "json" in ct or "xml" in ct or "x-www-form-urlencoded" in ct:
        return "text"
    return "binary"


def mask_quoted(text: str) -> str:
    """遮蔽引号字符串与长令牌的中间部分（用于展示证据）。"""
    text = re.sub(
        r"(['\"])([^'\"]{4,})\1",
        lambda m: m.group(1) + m.group(2)[:2] + "***" + m.group(1),
        str(text),
    )
    text = re.sub(r"[A-Za-z0-9_\-]{16,}", lambda m: m.group(0)[:4] + "***" + m.group(0)[-2:], text)
    return text


def mask_assignment(text: str) -> str:
    """遮蔽 key=value / key: 'value' 形式中的值。"""
    text = re.sub(
        r"(?i)((?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|private[_-]?key|token|"
        r"client_secret|auth[_-]?token)\s*[:=]\s*)([^\s,;<>]+)",
        r"\1***",
        str(text),
    )
    text = re.sub(r"(['\"])([^'\"]{4,})\1", lambda m: m.group(1) + m.group(2)[:2] + "***" + m.group(1), text)
    text = re.sub(r"[A-Za-z0-9_\-]{16,}", lambda m: m.group(0)[:4] + "***" + m.group(0)[-2:], text)
    return text


def version_lt(a: str, b: str) -> bool:
    ta = tuple(int(x) for x in re.findall(r"\d+", a or ""))
    tb = tuple(int(x) for x in re.findall(r"\d+", b or ""))
    if not ta:
        return False
    n = max(len(ta), len(tb))
    return ta + (0,) * (n - len(ta)) < tb + (0,) * (n - len(tb))


def version_between(version: str, minimum: str, fixed: str) -> bool:
    if not version:
        return False
    if not version_lt(version, fixed):
        return False
    if minimum and version_lt(version, minimum):
        return False
    return True


def format_network_error(exc: BaseException) -> str:
    if isinstance(exc, urllib.error.URLError):
        reason = exc.reason
        if isinstance(reason, ssl.SSLCertVerificationError):
            msg = getattr(reason, "verify_message", "") or str(reason)
            return ("TLS 证书校验失败：" + msg)[:240]
        text = str(reason)
    else:
        text = str(exc)
    low = text.lower()
    if "timed out" in low:
        return "请求超时"
    if "refused" in low:
        return "连接被拒绝"
    if "certificate" in low or "cert verify" in low:
        return ("TLS 证书校验失败：" + text)[:240]
    return (text or type(exc).__name__)[:240]


# ---------------------------------------------------------------------------
# HTML 解析
# ---------------------------------------------------------------------------

class PageParser(HTMLParser):
    """轻量 HTML 解析器：提取链接、脚本、资源、表单与注释。"""

    def __init__(self, url: str):
        super().__init__(convert_charrefs=True)
        self.url = url
        self.base = url
        self.links: list[str] = []
        self.scripts: list[dict[str, Any]] = []
        self.stylesheets: list[dict[str, Any]] = []
        self.resources: list[tuple[str, str, str]] = []
        self.forms: list[dict[str, Any]] = []
        self.anchors: list[dict[str, str]] = []
        self.comments: list[str] = []
        self.metas: list[dict[str, str]] = []
        self.title = ""
        self.inline_handlers: list[str] = []
        self._script_attrs: dict[str, str] | None = None
        self._script_buf: list[str] | None = None
        self._script_len = 0
        self._title_buf: list[str] | None = None
        self._form: dict[str, Any] | None = None
        self._base_set = False
        self._inline_scripts = 0

    def _resolve(self, raw: str) -> str | None:
        return normalize_url(self.base, raw)

    def _add_input(self, attrs: dict[str, str]) -> None:
        if self._form is None:
            return
        typ = (attrs.get("type") or "text").strip().lower()
        self._form["inputs"].append({
            "type": typ,
            "name": (attrs.get("name") or "").strip(),
            "value": attrs.get("value", ""),
            "checked": "checked" in attrs,
            "autocomplete": attrs.get("autocomplete", ""),
        })
        if typ == "password":
            self._form["has_password"] = True

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Any]]) -> None:
        tag = tag.lower()
        a: dict[str, str] = {}
        for k, v in attrs:
            if k:
                a[k.lower()] = v or ""
        for k in a:
            if k.startswith("on") and len(k) > 2 and len(self.inline_handlers) < 50:
                self.inline_handlers.append(f"<{tag} {k}>")

        if tag == "base":
            if not self._base_set and a.get("href"):
                nb = self._resolve(a["href"].strip())
                if nb:
                    self.base = nb
                    self._base_set = True
            return

        if tag in ("a", "area"):
            raw = (a.get("href") or "").strip()
            if raw:
                u = self._resolve(raw)
                if u:
                    self.links.append(u)
                self.anchors.append({
                    "href": raw,
                    "resolved": u or "",
                    "target": (a.get("target") or "").strip(),
                    "rel": (a.get("rel") or "").strip(),
                    "tag": tag,
                })
            return

        if tag == "meta":
            self.metas.append({
                "name": a.get("name", ""),
                "property": a.get("property", ""),
                "content": a.get("content", ""),
                "http-equiv": a.get("http-equiv", ""),
            })
            if (a.get("http-equiv") or "").strip().lower() == "refresh":
                m = re.search(r"url\s*=\s*([^;]+)", a.get("content", ""), re.I)
                if m:
                    u = self._resolve(m.group(1).strip(" '\""))
                    if u:
                        self.links.append(u)
            return

        if tag == "script":
            src = (a.get("src") or "").strip()
            if src:
                u = self._resolve(src)
                self.scripts.append({
                    "src": u or src, "raw_src": src, "attrs": a, "inline": False, "text": "",
                })
                self.resources.append(("active", "script", u or src))
            else:
                self._script_attrs = a
                self._script_buf = []
                self._script_len = 0
            return

        if tag == "link" and a.get("href"):
            href = a.get("href", "").strip()
            u = self._resolve(href) or href
            rel = (a.get("rel") or "").lower()
            rels = rel.split()
            if "stylesheet" in rels:
                kind, label = "active", "link[stylesheet]"
            elif "icon" in rels:
                kind, label = "passive", "link[icon]"
            elif any(r in rels for r in ("preload", "modulepreload", "prefetch", "preconnect", "dns-prefetch")):
                kind, label = "passive", f"link[{rel[:20]}]"
            else:
                kind, label = "ignore", f"link[{rel[:20]}]"
            self.resources.append((kind, label, u))
            if "stylesheet" in rels:
                self.stylesheets.append({"url": u, "attrs": a, "rel": rel})
            return

        if tag in ("img", "input", "source", "video", "audio", "iframe", "embed", "object"):
            if tag == "video" and a.get("poster"):
                pu = self._resolve(a["poster"].strip())
                if pu:
                    self.resources.append(("passive", "video[poster]", pu))
            src = a.get("src") or (a.get("data") if tag == "object" else "")
            if src and src.strip():
                u = self._resolve(src.strip())
                if u:
                    kind = "active" if tag in ("iframe", "embed", "object") else "passive"
                    self.resources.append((kind, tag, u))
            if tag in ("img", "source") and a.get("srcset"):
                first = a["srcset"].split(",")[0].strip().split(" ")[0]
                if first:
                    su = self._resolve(first)
                    if su:
                        self.resources.append(("passive", f"{tag}[srcset]", su))
            if tag == "input" and self._form is not None:
                self._add_input(a)
            return

        if tag == "form":
            self._form = {
                "action_raw": a.get("action", ""),
                "method": (a.get("method") or "GET").strip().upper(),
                "inputs": [],
                "has_password": False,
                "attrs": a,
            }
            return

        if tag == "title":
            self._title_buf = []
            return

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, Any]]) -> None:
        self.handle_starttag(tag, attrs)
        self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag == "script":
            if self._script_buf is not None:
                text = "".join(self._script_buf)
                if self._inline_scripts < 120:
                    self.scripts.append({
                        "src": "", "raw_src": "", "attrs": self._script_attrs or {}, "inline": True,
                        "text": text[:120_000],
                    })
                    self._inline_scripts += 1
                self._script_buf = None
                self._script_attrs = None
                self._script_len = 0
        elif tag == "title":
            if self._title_buf is not None:
                self.title = re.sub(r"\s+", " ", "".join(self._title_buf)).strip()[:300]
                self._title_buf = None
        elif tag == "form":
            if self._form is not None:
                self.forms.append(self._form)
                self._form = None

    def handle_data(self, data: str) -> None:
        if self._script_buf is not None:
            if self._script_len < 200_000:
                piece = data[:200_000 - self._script_len]
                self._script_buf.append(piece)
                self._script_len += len(piece)
        elif self._title_buf is not None:
            if sum(len(x) for x in self._title_buf) < 1000:
                self._title_buf.append(data)

    def handle_comment(self, data: str) -> None:
        text = (data or "").strip()
        if text and len(self.comments) < 60:
            self.comments.append(text[:2000])


# ---------------------------------------------------------------------------
# HTTP 客户端（默认不跟随重定向，便于检查跳转链）
# ---------------------------------------------------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


class CookieJar:
    """最小可用的 HTTP Cookie 存储：用于登录会话与普通扫描中的 Cookie 延续。"""

    def __init__(self) -> None:
        self._cookies: dict[tuple[str, str, str], dict[str, Any]] = {}

    @staticmethod
    def _default_path(path: str) -> str:
        if not path.startswith("/"):
            return "/"
        if path.count("/") <= 1:
            return "/"
        return path.rsplit("/", 1)[0] or "/"

    @staticmethod
    def _domain_match(host: str, domain: str) -> bool:
        host = host.lower().rstrip(".")
        domain = domain.lower().lstrip(".").rstrip(".")
        if not host or not domain:
            return False
        return host == domain or host.endswith("." + domain)

    def add_from_headers(self, url: str, headers: list[tuple[str, str]]) -> None:
        parts = urllib.parse.urlsplit(url)
        host = (parts.hostname or "").lower().rstrip(".")
        if not host:
            return
        for raw in header_values(headers, "Set-Cookie"):
            self.add(raw, host, parts.path or "/", parts.scheme.lower())

    def add(self, raw: str, host: str, request_path: str, scheme: str) -> None:
        segments = [s.strip() for s in str(raw).split(";")]
        if not segments or "=" not in segments[0]:
            return
        name, value = segments[0].split("=", 1)
        name = name.strip()
        if not name:
            return
        domain = host
        path = self._default_path(request_path)
        secure = False
        expired = False
        now = time.time()
        for attr in segments[1:]:
            if not attr:
                continue
            key, _, val = attr.partition("=")
            key = key.strip().lower()
            val = val.strip()
            if key == "domain" and val:
                candidate = val.lstrip(".").lower().rstrip(".")
                if candidate and self._domain_match(host, candidate):
                    domain = candidate
            elif key == "path" and val.startswith("/"):
                path = val
            elif key == "secure":
                secure = True
            elif key == "max-age":
                try:
                    if int(val) <= 0:
                        expired = True
                except ValueError:
                    pass
            elif key == "expires":
                try:
                    dt = email.utils.parsedate_to_datetime(val)
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=datetime.timezone.utc)
                    if dt.timestamp() <= now:
                        expired = True
                except Exception:
                    pass
        store_key = (name, domain, path)
        if expired:
            self._cookies.pop(store_key, None)
            return
        self._cookies[store_key] = {
            "name": name, "value": value, "domain": domain, "path": path, "secure": secure,
        }

    def header_for(self, url: str, exclude_names: set[str] | None = None) -> str:
        parts = urllib.parse.urlsplit(url)
        host = (parts.hostname or "").lower().rstrip(".")
        path = parts.path or "/"
        scheme = parts.scheme.lower()
        exclude = {n.lower() for n in (exclude_names or set())}
        chosen: list[dict[str, Any]] = []
        for cookie in self._cookies.values():
            if cookie["name"].lower() in exclude:
                continue
            if not self._domain_match(host, cookie["domain"]):
                continue
            cookie_path = cookie["path"] or "/"
            if cookie_path.endswith("/"):
                path_ok = path.startswith(cookie_path)
            else:
                path_ok = path == cookie_path or path.startswith(cookie_path + "/")
            if not path_ok:
                continue
            if cookie["secure"] and scheme != "https":
                continue
            chosen.append(cookie)
        chosen.sort(key=lambda c: len(c["path"] or ""), reverse=True)
        return "; ".join(f"{c['name']}={c['value']}" for c in chosen)


class HttpClient:
    def __init__(self, cfg: ScanConfig):
        self.cfg = cfg
        self.requests = 0
        self._last = 0.0
        self.cookies = CookieJar()
        self.insecure = bool(cfg.insecure)
        self._opener = self._build_opener()

    def enable_insecure(self) -> None:
        """在遇到不受信任证书时切换为不校验证书的连接（由引擎记录警示后调用）。"""
        if not self.insecure:
            self.insecure = True
            self._opener = self._build_opener()

    def _build_opener(self) -> urllib.request.OpenerDirector:
        ctx = ssl.create_default_context()
        if self.insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        handlers: list[Any] = [_NoRedirect(), urllib.request.HTTPSHandler(context=ctx)]
        if self.cfg.proxy:
            handlers.append(urllib.request.ProxyHandler({
                "http": self.cfg.proxy,
                "https": self.cfg.proxy,
            }))
        return urllib.request.build_opener(*handlers)

    def _check_cancel(self) -> None:
        ev = self.cfg.cancel_event
        if ev is not None and ev.is_set():
            raise ScanCancelled()

    def request(self, url: str, headers: dict[str, str] | None = None, max_bytes: int = TEXT_MAX_BYTES,
                method: str = "GET", read_body: bool = True, data: bytes | str | None = None) -> FetchResult:
        self._check_cancel()
        if self.requests >= self.cfg.max_requests:
            raise BudgetExhausted()
        wait = self.cfg.delay - (time.monotonic() - self._last)
        if wait > 0:
            time.sleep(min(wait, 10.0))
        self._check_cancel()

        hdrs: dict[str, str] = {
            "User-Agent": DEFAULT_UA,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.6",
            "Accept-Encoding": "identity",
        }
        for k, v in (self.cfg.extra_headers or {}).items():
            hdrs[k] = v
        jar_cookie = self.cookies.header_for(url)
        jar_names = {
            part.split("=", 1)[0].strip()
            for part in jar_cookie.split(";")
            if "=" in part
        }
        manual_parts: list[str] = []
        if self.cfg.cookie:
            for item in self.cfg.cookie.split(";"):
                pair = item.strip()
                if not pair:
                    continue
                cookie_name = pair.split("=", 1)[0].strip()
                if cookie_name and cookie_name not in jar_names:
                    manual_parts.append(pair)
        cookie_parts = [part for part in (jar_cookie, "; ".join(manual_parts)) if part]
        if cookie_parts:
            hdrs["Cookie"] = "; ".join(cookie_parts)
        if headers:
            hdrs.update(headers)
        if isinstance(data, str):
            data = data.encode("utf-8")

        try:
            req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
        except Exception as exc:
            return FetchResult(url=url, final_url=url, error=f"请求构造失败：{exc}"[:240])
        start = time.monotonic()
        self.requests += 1
        resp = None
        status = 0
        raw_headers: list[tuple[str, str]] = []
        body = b""
        truncated = False
        error: str | None = None
        content_type = ""
        message = None
        try:
            try:
                resp = self._opener.open(req, timeout=self.cfg.timeout)
                status = int(resp.getcode() or 200)
                message = resp.headers
            except urllib.error.HTTPError as exc:
                resp = exc
                status = int(exc.code)
                message = exc.headers
            if message is not None:
                raw_headers = list(message.items())
            content_type = header_lookup(raw_headers, "Content-Type")
            if read_body and method.upper() != "HEAD":
                try:
                    chunk = resp.read(max_bytes + 1)
                    truncated = len(chunk) > max_bytes
                    body = chunk[:max_bytes]
                except Exception as exc:  # 响应体读取失败时保留已有信息
                    error = f"读取响应时出错：{exc}"
            encoding = header_lookup(raw_headers, "Content-Encoding").lower()
            if body and "gzip" in encoding:
                try:
                    body = gzip.decompress(body)
                except Exception:
                    pass
            elif body and "deflate" in encoding:
                try:
                    body = zlib.decompress(body)
                except Exception:
                    try:
                        body = zlib.decompress(body, -zlib.MAX_WBITS)
                    except Exception:
                        pass
        except ScanCancelled:
            raise
        except (urllib.error.URLError, TimeoutError, OSError, ssl.SSLError, ValueError) as exc:
            error = format_network_error(exc)
        except Exception as exc:  # 兜底：不让单个请求打断整个扫描
            error = f"{type(exc).__name__}: {exc}"[:240]
        finally:
            if resp is not None:
                try:
                    resp.close()
                except Exception:
                    pass
        if raw_headers:
            try:
                self.cookies.add_from_headers(url, raw_headers)
            except Exception:
                pass

        end = time.monotonic()
        self._last = end
        return FetchResult(
            url=url, final_url=url, status=status, headers=raw_headers, body=body,
            error=error, elapsed=end - start, truncated=truncated, content_type=content_type,
        )


# ---------------------------------------------------------------------------
# 规则加载
# ---------------------------------------------------------------------------

def load_rules() -> tuple[dict[str, list[Any]], list[str]]:
    rules: dict[str, list[Any]] = {}
    missing: list[str] = []
    files = {
        "sensitive_paths": "sensitive_paths.json",
        "fingerprints": "fingerprints.json",
        "secret_patterns": "secret_patterns.json",
    }
    for key, fname in files.items():
        path = RULES_DIR / fname
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(data, list):
                raise ValueError("规则文件根节点应为数组")
            rules[key] = data
        except Exception as exc:
            rules[key] = []
            missing.append(f"{fname}: {exc}")
    return rules, missing
