#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Web Audit 扫描引擎。

默认行为是只读的被动扫描：仅发送 GET 请求，不提交表单、不执行攻击载荷、
不修改目标数据。可选的 --active 模式也只做两类低影响探测（参数回显与开放
重定向），不会注入可执行脚本。
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import socket
import ssl
import time
import urllib.parse
from collections import deque
from pathlib import Path

from audit_core import (
    APP_NAME,
    DEFAULT_UA,
    JS_MAX_BYTES,
    PAGE_MAX_BYTES,
    REDIRECT_CODES,
    SKIP_CRAWL_WORDS,
    SKIP_EXTS,
    SEVERITIES,
    SEVERITY_LABEL,
    SEVERITY_PENALTY,
    SEVERITY_RANK,
    TEXT_MAX_BYTES,
    VERSION,
    AuditReport,
    BudgetExhausted,
    Document,
    FetchResult,
    Finding,
    HttpClient,
    PageParser,
    ScanCancelled,
    ScanConfig,
    TargetUnreachable,
    base_domain,
    classify_response,
    compact,
    decode_body,
    format_network_error,
    header_lookup,
    header_values,
    host_of,
    load_rules,
    mask_assignment,
    mask_quoted,
    normalize_target,
    normalize_url,
    now_text,
    origin_of,
    suffix_related,
    version_between,
    version_lt,
)

EVIL_ORIGIN = "https://web-audit.invalid"
REDIRECT_PROBE_DOMAIN = "web-audit.invalid"

DEBUG_PATTERNS = [
    (re.compile(r"Traceback \(most recent call last\):"), "Python 异常堆栈", "中"),
    (re.compile(r"Fatal error:.{0,200}? on line \d+", re.I | re.S), "PHP 致命错误信息", "中"),
    (re.compile(r"Warning:.{0,200}? in .{0,200}? on line \d+", re.I | re.S), "PHP 警告信息", "低"),
    (re.compile(r"Stack trace:\s*(?:<br\s*/?>\s*)?#\d+", re.I), "PHP 调用栈", "中"),
    (re.compile(r"Server Error in ['\"]?/?['\"]? Application", re.I), "ASP.NET 详细错误页面", "中"),
    (
        re.compile(r"System\.(?:NullReferenceException|ArgumentException|Web\.HttpException|Data\.SqlClient\.SqlException)"),
        "ASP.NET 异常信息", "中",
    ),
    (re.compile(r"java\.lang\.[A-Za-z]+Exception"), "Java 异常信息", "中"),
    (re.compile(r"SQLSTATE\[[A-Z0-9]+\]"), "数据库错误信息（SQLSTATE）", "中"),
    (re.compile(r"You have an error in your SQL syntax", re.I), "MySQL 语法错误信息", "中"),
    (re.compile(r"\bORA-\d{5}\b"), "Oracle 数据库错误信息", "中"),
    (
        re.compile(r"Microsoft OLE DB Provider|Unclosed quotation mark after the character string|Incorrect syntax near", re.I),
        "SQL Server 错误信息", "中",
    ),
    (re.compile(r"Whoops, looks like something went wrong", re.I), "Laravel 错误页面", "低"),
]

SESSION_COOKIE_RE = re.compile(r"(?i)(sess|sid|token|auth|jwt|login|remember|csrf|xsrf)")


def _slug(text: str) -> str:
    return re.sub(r"[^A-Z0-9]+", "-", str(text).upper()).strip("-")


class AuditEngine:
    def __init__(self, cfg: ScanConfig):
        self.cfg = cfg
        self.http = HttpClient(cfg)
        self.report = AuditReport(target=cfg.target, mode="har" if cfg.har else "live")
        self.rules, missing = load_rules()
        self._keys: set[tuple[str, str, str, str]] = set()
        self._note_keys: set[str] = set()
        self._error_keys: set[str] = set()
        self.docs: list[Document] = []
        self._docs_by_url: dict[str, Document] = {}
        self.main_doc: Document | None = None
        self._header_doc: Document | None = None
        self.scope_hosts: set[str] = set()
        self.root_domain = ""
        self.entry_host = ""
        self.final_url = ""
        self._target = ""
        self._analyzed = False
        self._secret_findings = 0
        self._secret_keys: set[str] = set()
        self._debug_hits: dict[str, dict] = {}
        self._map_checked: set[str] = set()
        self._map_fetches = 0
        for m in missing:
            self.error(f"规则文件加载失败：{m}")

    # ------------------------------------------------------------------
    # 基础记录方法
    # ------------------------------------------------------------------
    def emit(self, message: str) -> None:
        if self.cfg.progress:
            try:
                self.cfg.progress(message)
            except Exception:
                pass

    def note(self, message: str) -> None:
        if message not in self._note_keys:
            self._note_keys.add(message)
            self.report.notes.append(message)

    def error(self, message: str) -> None:
        message = str(message)[:400]
        if message not in self._error_keys and len(self.report.errors) < 30:
            self._error_keys.add(message)
            self.report.errors.append(message)

    def add(self, rule_id: str, title: str, severity: str, category: str, location: str,
            impact: str, remediation: str, evidence: str = "", confidence: str = "中",
            key: str = "", meta: dict | None = None, dedupe_key: str | None = None) -> Finding | None:
        if severity not in SEVERITY_RANK:
            severity = "info"
        dedupe = ("__global__", rule_id, dedupe_key, "") if dedupe_key else (rule_id, title, location, key)
        if dedupe in self._keys:
            return None
        self._keys.add(dedupe)
        finding = Finding(
            rule_id=rule_id, title=title, severity=severity, category=category,
            location=location, impact=impact, remediation=remediation,
            evidence=evidence, confidence=confidence, meta=meta or {},
        )
        self.report.findings.append(finding)
        return finding

    # ------------------------------------------------------------------
    # 主流程
    # ------------------------------------------------------------------
    def run(self) -> AuditReport:
        start = time.monotonic()
        self.report.started_at = now_text()
        self.report.mode = "har" if self.cfg.har else "live"
        try:
            if self.cfg.har:
                self._run_har()
            else:
                self._run_live()
        except ScanCancelled:
            self.note("扫描已被用户取消，以下为已收集到的结果。")
        except BudgetExhausted:
            self.note("达到最大请求数限制，网络探测提前结束；可调高“最大请求数”后重试。")
        except TargetUnreachable as exc:
            self.report.fatal_error = str(exc)
        except Exception as exc:
            self.error(f"扫描中断：{type(exc).__name__}: {exc}")

        if not self.report.fatal_error:
            try:
                self._analyze_all()
            except ScanCancelled:
                self.note("扫描已被取消，分析阶段提前结束。")
            except BudgetExhausted:
                self.note("达到最大请求数限制，部分分析未完成。")
            except Exception as exc:
                self.error(f"分析阶段出错：{type(exc).__name__}: {exc}")

        self._finalize(start)
        return self.report

    def _stage(self, label: str, func, *args) -> None:
        ev = self.cfg.cancel_event
        if ev is not None and ev.is_set():
            raise ScanCancelled()
        self.emit(f"{label}…")
        try:
            func(*args)
        except (ScanCancelled, BudgetExhausted):
            raise
        except Exception as exc:
            self.error(f"{label}时出错：{type(exc).__name__}: {exc}")

    # ------------------------------------------------------------------
    # 作用域与抓取
    # ------------------------------------------------------------------
    def in_scope(self, url: str) -> bool:
        parts = urllib.parse.urlsplit(url)
        if parts.scheme.lower() not in ("http", "https"):
            return False
        host = host_of(url)
        if not host:
            return False
        if host in self.scope_hosts:
            return True
        if self.cfg.subdomains and self.root_domain:
            return host == self.root_domain or host.endswith("." + self.root_domain)
        return False

    def _should_crawl(self, url: str) -> bool:
        if not self.in_scope(url):
            return False
        parts = urllib.parse.urlsplit(url)
        path = parts.path.lower()
        filename = path.rsplit("/", 1)[-1]
        if "." in filename:
            ext = "." + filename.rsplit(".", 1)[-1]
            if ext in SKIP_EXTS:
                return False
        haystack = (parts.path + "?" + parts.query).lower()
        if SKIP_CRAWL_WORDS.search(haystack):
            return False
        if len(url) > 2000:
            return False
        return True

    def _fetch_follow(self, url: str, allow_adopt: bool = False, max_hops: int = 6) -> FetchResult:
        cur = url
        chain: list[tuple[str, int, str]] = []
        last: FetchResult | None = None
        for _ in range(max_hops + 1):
            ext = Path(urllib.parse.urlsplit(cur).path).suffix.lower()
            limit = JS_MAX_BYTES if ext in (".js", ".mjs") else PAGE_MAX_BYTES
            res = self.http.request(cur, max_bytes=limit)
            res.redirect_chain = list(chain)
            last = res
            if res.error:
                res.final_url = cur
                return res
            if res.status in REDIRECT_CODES:
                loc = header_lookup(res.headers, "Location").strip()
                if not loc:
                    res.final_url = cur
                    return res
                nxt = normalize_url(cur, loc)
                if not nxt:
                    res.final_url = cur
                    return res
                if allow_adopt:
                    nh = host_of(nxt)
                    if nh and suffix_related(nh, self.entry_host):
                        self.scope_hosts.add(nh)
                        self.root_domain = base_domain(nh)
                chain.append((cur, res.status, nxt))
                if not self.in_scope(nxt):
                    res.final_url = cur
                    return res
                cur = nxt
                continue
            res.final_url = cur
            return res
        if last is not None:
            last.final_url = cur
            last.error = last.error or "重定向次数过多"
            return last
        return FetchResult(url=url, final_url=cur, error="请求失败")

    def _record_redirects(self, chain: list[tuple[str, int, str]]) -> None:
        for frm, status, to in chain or []:
            if urllib.parse.urlsplit(frm).scheme == "https" and urllib.parse.urlsplit(to).scheme == "http":
                self.add(
                    "SEC-REDIRECT-DOWNGRADE", "HTTPS 页面重定向到明文 HTTP", "high", "传输安全", frm,
                    "重定向后的页面及后续流量会以明文传输，可被同一网络中的攻击者监听或篡改，导致会话劫持或内容注入。",
                    "检查跳转配置，确保所有跳转目标均使用 HTTPS，并启用 HSTS；修正服务器或应用中的硬编码 http 链接。",
                    evidence=f"HTTP {status} Location: {to}", confidence="高",
                )
                break

    def _maybe_waf(self, entry: FetchResult) -> None:
        status = entry.status
        joined = " ".join(f"{k}: {v}" for k, v in entry.headers).lower()
        if status in (403, 406, 429, 503) and any(
            k in joined for k in ("cf-ray", "cloudflare", "akamai", "sucuri", "incapsula", "waf", "aws-waf")
        ):
            self.note(f"目标返回 HTTP {status}，响应头显示可能存在 WAF/反爬防护，扫描覆盖可能不完整。")
        if status in (401, 403):
            self.note(
                f"入口页面返回 HTTP {status}（需要认证或拒绝访问）。可通过 Cookie/请求头提供登录态，"
                "或从可公开访问的页面开始扫描。"
            )
        elif status == 429:
            self.note("目标返回 429（请求过多），请降低扫描速度后重试。")

    def _add_doc(self, res: FetchResult, text_override: str | None = None) -> Document | None:
        if res.status in REDIRECT_CODES or res.status == 0:
            return None
        url = res.final_url or res.url
        existing = self._docs_by_url.get(url)
        if existing is not None:
            return existing
        kind = classify_response(res)
        text = ""
        parser: PageParser | None = None
        if kind in ("html", "js", "text"):
            if text_override is not None:
                text = text_override
                res.text_cache = text
            else:
                text = decode_body(res.body, res.content_type or header_lookup(res.headers, "Content-Type"))
            if kind == "html":
                parser = PageParser(url)
                try:
                    parser.feed(text)
                except Exception as exc:
                    self.error(f"HTML 解析失败（{url}）：{type(exc).__name__}: {exc}")
                    parser = None
        doc = Document(url=url, res=res, kind=kind, text=text, parser=parser)
        self.docs.append(doc)
        self._docs_by_url[url] = doc
        if kind == "html":
            self.report.pages_scanned += 1
            self.report.scanned_urls.append(url)
        return doc

    # ------------------------------------------------------------------
    # 在线扫描
    # ------------------------------------------------------------------
    def _run_live(self) -> None:
        target = normalize_target(self.cfg.target)
        if not target:
            raise TargetUnreachable("目标地址无效。请输入 http:// 或 https:// 开头的网址。")
        self._target = target
        self.report.target = target
        self.entry_host = host_of(target)
        self.scope_hosts = {self.entry_host}
        self.root_domain = base_domain(self.entry_host)

        self.emit(f"正在连接 {target}")
        entry = self._fetch_follow(target, allow_adopt=True)
        if entry.status == 0:
            raise TargetUnreachable(f"目标无法访问：{entry.error or '未知错误'}")
        self._record_redirects(entry.redirect_chain)
        if entry.status in REDIRECT_CODES:
            loc = header_lookup(entry.headers, "Location") or "未知"
            raise TargetUnreachable(f"目标发生了未被跟随的重定向（Location: {loc}），可能跳转到站外域名。")
        self.final_url = entry.final_url or target
        self.report.final_url = self.final_url
        final_host = host_of(self.final_url)
        if final_host:
            self.scope_hosts.add(final_host)
            self.root_domain = base_domain(final_host)
        self._maybe_waf(entry)

        entry_doc = self._add_doc(entry)
        if entry_doc is not None:
            self.main_doc = entry_doc
        self.emit(f"入口页面: HTTP {entry.status} {self.final_url}")

        scheme = urllib.parse.urlsplit(self.final_url).scheme
        if scheme == "https":
            self._stage("TLS 证书检查", self._check_tls, self.final_url)
            self._stage("明文 HTTP 访问检查", self._check_http_plain, self.final_url)
        else:
            self._stage("HTTPS 可用性检查", self._check_https_availability, self.final_url)
        self._stage("robots.txt 检查", self._check_robots, self.final_url)
        self._stage("页面抓取", self._crawl, entry_doc)
        if self.cfg.scan_paths:
            self._stage("常见敏感文件检查", self._scan_sensitive_paths, self.final_url)
        if self.cfg.cors_probe:
            self._stage("CORS 配置探测", self._cors_probe)
        if self.cfg.active:
            self._stage("低影响主动探测", self._active_probes)

    def _crawl(self, entry_doc: Document | None) -> None:
        queue: deque[tuple[str, int]] = deque()
        queued: set[str] = set()
        seen: set[str] = set()
        js_urls: list[str] = []
        js_seen: set[str] = set()
        if entry_doc is not None:
            seen.add(entry_doc.url)

        def collect(doc: Document | None, next_depth: int) -> None:
            if doc is None or doc.parser is None:
                return
            if next_depth <= self.cfg.max_depth:
                for link in doc.parser.links:
                    if link in queued or link in seen:
                        continue
                    if not self._should_crawl(link):
                        continue
                    if len(queue) >= 1000:
                        break
                    queued.add(link)
                    queue.append((link, next_depth))
            for script in doc.parser.scripts:
                src = script.get("src") or ""
                if not src or src in js_seen:
                    continue
                if len(js_urls) >= self.cfg.max_js:
                    break
                if self.in_scope(src):
                    js_seen.add(src)
                    js_urls.append(src)

        if entry_doc is not None and entry_doc.kind == "html":
            collect(entry_doc, 1)

        while queue:
            if self.report.pages_scanned >= self.cfg.max_pages:
                self.emit("已达到页面数上限，停止继续抓取链接。")
                break
            if self.http.requests >= self.cfg.max_requests:
                break
            url, depth = queue.popleft()
            if url in seen:
                continue
            seen.add(url)
            res = self._fetch_follow(url)
            if res.error:
                self.error(f"{url} 请求失败：{res.error}")
                continue
            self._record_redirects(res.redirect_chain)
            if res.status in REDIRECT_CODES:
                continue
            if res.status == 429:
                self.note("目标返回 429（请求过多），已提前停止页面抓取。")
                break
            doc = self._add_doc(res)
            if doc is None:
                continue
            if doc.kind == "html":
                self.emit(f"页面 {res.status}: {doc.url}")
                if doc.parser is not None:
                    collect(doc, depth + 1)

        fetched = 0
        for js_url in js_urls:
            if fetched >= self.cfg.max_js:
                break
            if self.http.requests >= self.cfg.max_requests:
                break
            res = self._fetch_follow(js_url)
            if res.error:
                self.error(f"JS 请求失败（{js_url}）：{res.error}")
                continue
            self._record_redirects(res.redirect_chain)
            if res.status in REDIRECT_CODES or res.status >= 400:
                continue
            self._add_doc(res)
            fetched += 1

    # ------------------------------------------------------------------
    # 传输层检查
    # ------------------------------------------------------------------
    def _check_tls(self, url: str) -> None:
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname
        try:
            port = parts.port or 443
        except ValueError:
            return
        if not host:
            return
        cert: dict = {}
        negotiated = ""
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=self.cfg.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ss:
                    cert = ss.getpeercert() or {}
                    negotiated = ss.version() or ""
        except ssl.SSLCertVerificationError as exc:
            if not self.cfg.insecure:
                msg = getattr(exc, "verify_message", "") or str(exc)
                self.add(
                    "SEC-TLS-CERT", "TLS 证书校验失败（不受信任或与域名不匹配）", "high", "传输安全", url,
                    "浏览器会拒绝信任该连接，用户可能被迫忽略警告；这也意味着攻击者有机会实施中间人攻击，读取或篡改流量。",
                    "部署由受信任 CA 签发且域名匹配的证书，完整配置证书链，并设置证书到期监控与自动续期。",
                    evidence=f"TLS 握手校验错误：{compact(msg, 220)}", confidence="高",
                )
                return
            try:
                ctx2 = ssl._create_unverified_context()
                with socket.create_connection((host, port), timeout=self.cfg.timeout) as sock:
                    with ctx2.wrap_socket(sock, server_hostname=host) as ss:
                        negotiated = ss.version() or ""
            except Exception as exc2:
                self.note(f"TLS 检查未完成：{format_network_error(exc2)}")
                return
        except (OSError, ssl.SSLError) as exc:
            self.note(f"TLS 检查未完成：{format_network_error(exc)}")
            return

        if negotiated and negotiated not in ("TLSv1.2", "TLSv1.3"):
            self.add(
                "SEC-TLS-VERSION", f"TLS 协议版本过旧（协商版本 {negotiated}）", "medium", "传输安全", url,
                "旧版 TLS 协议存在已知的密码学弱点，可能被降级攻击或解密，导致加密流量被监听。",
                "在服务器上仅启用 TLS 1.2 与 TLS 1.3，禁用 SSLv3、TLS 1.0 与 TLS 1.1，并只保留安全的加密套件。",
                evidence=f"TLS 握手协商版本：{negotiated}", confidence="高",
            )

        expiry = cert.get("notAfter") if cert else None
        if expiry:
            try:
                days = (ssl.cert_time_to_seconds(expiry) - time.time()) / 86400.0
            except Exception:
                days = None
            if days is not None:
                base_evidence = f"证书有效期至 {expiry}（剩余 {days:.1f} 天）；协商协议：{negotiated or '未知'}"
                if days < 0:
                    self.add(
                        "SEC-TLS-EXPIRED", "TLS 证书已过期", "high", "传输安全", url,
                        "浏览器会显示安全警告，用户无法确认站点身份；攻击者可利用过期证书进行中间人攻击，而用户可能习惯性忽略警告。",
                        "立即更新并部署有效证书，配置证书到期监控与自动续期（如 ACME）。",
                        evidence=base_evidence, confidence="高",
                    )
                elif days < 14:
                    self.add(
                        "SEC-TLS-EXPIRING", f"TLS 证书即将过期（剩余 {max(0, int(days))} 天）", "medium", "传输安全", url,
                        "证书过期后浏览器会阻断访问或显示安全警告，影响业务可用性与用户信任。",
                        "尽快续期并部署新证书，同时配置到期提醒与自动续期。",
                        evidence=base_evidence, confidence="高",
                    )
                elif days < 30:
                    self.add(
                        "SEC-TLS-EXPIRING", f"TLS 证书将在 30 天内过期（剩余 {int(days)} 天）", "low", "传输安全", url,
                        "证书即将过期，若未及时续期会导致浏览器警告与访问中断。",
                        "在到期前完成证书续期与部署验证，并配置到期提醒。",
                        evidence=base_evidence, confidence="高",
                    )

    def _check_http_plain(self, url: str) -> None:
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname
        if not host:
            return
        try:
            port = parts.port
        except ValueError:
            return
        if port not in (None, 443):
            return
        host_literal = f"[{host}]" if ":" in host else host
        base = f"http://{host_literal}/"
        res = self.http.request(base, max_bytes=100_000)
        if res.error or res.status == 0 or res.status == 429:
            return
        if res.status == 200 and res.body:
            self.add(
                "SEC-HTTP-OPEN", "HTTPS 站点仍可通过明文 HTTP 直接访问", "medium", "传输安全", base,
                "访问者或旧链接可能通过不安全的 HTTP 通道访问站点，内容与凭据可被同一网络中的攻击者监听或篡改。",
                "将 80 端口的所有请求 301 重定向到 HTTPS，启用 HSTS，并确保应用内生成的链接均为 HTTPS。",
                evidence=f"GET {base} → HTTP 200，响应约 {len(res.body)} 字节（未跳转到 HTTPS）", confidence="高",
            )
            return
        if res.status in REDIRECT_CODES:
            loc = header_lookup(res.headers, "Location").strip()
            if not loc:
                return
            nxt = normalize_url(base, loc)
            if not nxt:
                return
            if urllib.parse.urlsplit(nxt).scheme == "https":
                return
            if urllib.parse.urlsplit(nxt).scheme == "http" and host_of(nxt) == host_of(base):
                res2 = self.http.request(nxt, max_bytes=100_000)
                if res2.status == 200 and res2.body:
                    self.add(
                        "SEC-HTTP-OPEN", "HTTP 端口未强制跳转到 HTTPS", "medium", "传输安全", base,
                        "访问者或旧链接可能通过不安全的 HTTP 通道访问站点，内容与凭据可被同一网络中的攻击者监听或篡改。",
                        "将 80 端口的所有请求 301 重定向到 HTTPS，启用 HSTS，并确保应用内生成的链接均为 HTTPS。",
                        evidence=f"HTTP {res.status} Location: {nxt} → 仍以 HTTP 200 返回内容", confidence="高",
                    )

    def _check_https_availability(self, url: str) -> None:
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname
        if not host:
            return
        try:
            port = parts.port
        except ValueError:
            return
        host_literal = f"[{host}]" if ":" in host else host
        supports = False
        evidence_extra = ""
        if port in (None, 80):
            https_url = f"https://{host_literal}/"
            res = self.http.request(https_url, max_bytes=1, read_body=False)
            if not res.error and 200 <= res.status < 400:
                supports = True
                evidence_extra = f"；探测 {https_url} 返回 HTTP {res.status}"
        elif port == 443:
            supports = True
        if supports:
            self.add(
                "SEC-HTTPS-NOT-ENFORCED", "站点支持 HTTPS，但 HTTP 访问未强制跳转到 HTTPS", "low", "传输安全", url,
                "用户仍可通过明文 HTTP 访问站点，可能被监听或篡改；搜索引擎与浏览器也会降低信任。",
                "将 HTTP 请求 301 跳转到 HTTPS，配置 HSTS，并确保表单与静态资源均使用 HTTPS。",
                evidence="入口页面通过 HTTP 提供" + evidence_extra, confidence="中",
            )
        else:
            self.add(
                "SEC-NO-HTTPS", "站点未使用 HTTPS 加密传输", "medium", "传输安全", url,
                "页面与表单以明文传输，同一网络中的攻击者可以窃听、篡改内容或劫持登录会话。",
                "部署有效的 TLS 证书，将站点迁移到 HTTPS，并把所有 HTTP 请求重定向到 HTTPS；随后启用 HSTS。",
                evidence="入口页面通过 HTTP 提供，且 HTTPS 不可用或无法确认", confidence="高",
            )

    # ------------------------------------------------------------------
    # robots / 敏感文件 / CORS / 主动探测
    # ------------------------------------------------------------------
    def _check_robots(self, url: str) -> None:
        origin = origin_of(url)
        res = self.http.request(origin + "/robots.txt", max_bytes=128_000)
        if res.error or res.status != 200:
            return
        ct = (res.content_type or "").lower()
        if "html" in ct:
            return
        text = decode_body(res.body, ct)
        lines: list[str] = []
        for line in text.splitlines():
            m = re.match(r"\s*Disallow:\s*(\S+)", line, re.I)
            if m:
                lines.append(m.group(1))
        hits: list[str] = []
        for item in lines:
            if item in hits:
                continue
            if re.search(
                r"admin|manage|backup|bak|config|secret|internal|private|test|staging|db|sql|debug|"
                r"console|login|user|api",
                item,
                re.I,
            ):
                hits.append(item)
        if hits:
            self.add(
                "SEC-ROBOTS", "robots.txt 中列出了敏感路径线索", "info", "信息泄露", origin + "/robots.txt",
                "robots.txt 会告诉攻击者哪些后台、备份或内部路径值得关注，降低路径枚举的成本；robots.txt 本身不是访问控制手段。",
                "不要在 robots.txt 中列出敏感路径；通过认证、网络访问控制和服务端权限保护这些资源；必要时把 robots.txt 作为独立的静态文件管理。",
                evidence="敏感 Disallow 条目：\n" + "\n".join(f"- {h}" for h in hits[:10]),
                confidence="中",
            )

    def _match_path_rule(self, rule: dict, res: FetchResult) -> bool:
        mode = str(rule.get("match") or "regex").lower()
        pattern = str(rule.get("pattern") or "")
        if mode == "magic":
            return res.body.hex().lower().startswith(pattern.lower())
        text = decode_body(res.body, res.content_type or header_lookup(res.headers, "Content-Type"))
        if mode == "contains":
            if rule.get("case_sensitive", True):
                return pattern in text
            return pattern.lower() in text.lower()
        flags = 0
        for ch in str(rule.get("flags") or ""):
            flags |= {"i": re.I, "m": re.M, "s": re.S}.get(ch, 0)
        try:
            return re.search(pattern, text, flags) is not None
        except re.error:
            return False

    def _scan_sensitive_paths(self, url: str) -> None:
        rules = self.rules.get("sensitive_paths") or []
        if not rules:
            return
        origin = origin_of(url)
        baseline = self.http.request(origin + "/.wa-probe-" + secrets.token_hex(6), max_bytes=64_000)
        if baseline.status == 429:
            self.note("目标返回 429（请求过多），已停止敏感文件探测。")
            return
        baseline_ok = baseline.status in (200, 206) and bool(baseline.body)

        for rule in rules:
            path = str(rule.get("path") or "")
            if not path:
                continue
            is_range = bool(rule.get("range"))
            headers = {"Range": "bytes=0-4095"} if is_range else {}
            max_bytes = 8192 if is_range else 64_000
            res = self.http.request(origin + path, headers=headers, max_bytes=max_bytes)
            if res.error:
                continue
            if res.status == 429:
                self.note("目标返回 429（请求过多），已停止敏感文件探测。")
                break
            if res.status not in (200, 206) or not res.body:
                continue
            ct = (res.content_type or "").lower()
            if "html" in ct and not rule.get("allow_html"):
                continue
            if baseline_ok:
                n = min(len(res.body), len(baseline.body), 4096)
                if n > 32 and res.body[:n] == baseline.body[:n]:
                    continue
            if not self._match_path_rule(rule, res):
                continue
            rule_id = "SEC-PATH-" + _slug(path.strip("/").replace("/", "-"))
            self.add(
                rule_id, str(rule.get("title") or f"敏感路径可公开访问：{path}"),
                str(rule.get("severity") or "medium"), str(rule.get("category") or "敏感文件暴露"),
                origin + path, str(rule.get("impact") or ""), str(rule.get("remediation") or ""),
                evidence=(
                    f"GET {path} → HTTP {res.status}；Content-Type: {header_lookup(res.headers, 'Content-Type') or '未提供'}；"
                    f"读取到约 {len(res.body)} 字节；命中匹配规则：{rule.get('match')}"
                ),
                confidence=str(rule.get("confidence") or "中"),
            )

    def _cors_probe(self) -> None:
        targets: list[str] = []
        seen: set[str] = set()

        def consider(candidate: str) -> None:
            if candidate and candidate not in seen and self.in_scope(candidate):
                seen.add(candidate)
                targets.append(candidate)

        if self.main_doc is not None:
            consider(self.main_doc.url)
        for doc in self.docs:
            if doc.kind in ("html", "text") and 0 < doc.res.status < 500:
                consider(doc.url)
        buckets: dict[str, dict] = {
            "creds": {"urls": [], "samples": []},
            "any": {"urls": [], "samples": []},
            "null": {"urls": [], "samples": []},
        }
        for probe_url in targets[:10]:
            res = self.http.request(probe_url, headers={"Origin": EVIL_ORIGIN}, max_bytes=64_000)
            if res.error:
                continue
            if res.status == 429:
                self.note("目标返回 429（请求过多），已停止 CORS 探测。")
                break
            if res.status >= 500:
                continue
            acaos = [v.strip() for v in header_values(res.headers, "Access-Control-Allow-Origin")]
            acacs = [v.strip().lower() for v in header_values(res.headers, "Access-Control-Allow-Credentials")]
            reflected = any(v == EVIL_ORIGIN or EVIL_ORIGIN in [p.strip() for p in v.split(",")] for v in acaos)
            credentials = any(v == "true" or "true" in [p.strip() for p in v.split(",")] for v in acacs)
            acao_display = ", ".join(acaos)
            acac_display = ", ".join(acacs) or "未设置"
            bucket_name = ""
            if reflected and credentials:
                bucket_name = "creds"
            elif reflected:
                bucket_name = "any"
            elif any(v == "null" for v in acaos):
                bucket_name = "null"
            if not bucket_name:
                continue
            bucket = buckets[bucket_name]
            bucket["urls"].append(probe_url)
            if len(bucket["samples"]) < 3:
                bucket["samples"].append(
                    f"  {probe_url} → Access-Control-Allow-Origin: {acao_display}；"
                    f"Access-Control-Allow-Credentials: {acac_display}（HTTP {res.status}）"
                )

        def evidence_for(bucket: dict) -> str:
            urls = bucket["urls"]
            lines = [f"受影响的被测地址（{len(urls)} 个）："]
            lines += [f"- {u}" for u in urls[:8]]
            if len(urls) > 8:
                lines.append(f"- … 其余 {len(urls) - 8} 个")
            lines.append(f"请求头 Origin: {EVIL_ORIGIN} 时的响应示例：")
            lines += bucket["samples"]
            return "\n".join(lines)

        if buckets["creds"]["urls"]:
            b = buckets["creds"]
            self.add(
                "SEC-CORS-CREDENTIALS",
                f"CORS 配置允许任意来源携带凭据跨域读取（{len(b['urls'])} 个被测地址）", "high", "跨域配置错误",
                b["urls"][0],
                "任意第三方网站都可以诱导已登录用户的浏览器携带 Cookie 读取该接口的响应内容，可能导致账户数据、个人隐私或内部信息泄露。",
                "不要反射任意 Origin；使用严格的白名单校验 Origin；只有在必要时才返回 Access-Control-Allow-Credentials: true，敏感接口应避免跨域访问。",
                evidence=evidence_for(b), confidence="高",
            )
        if buckets["any"]["urls"]:
            b = buckets["any"]
            self.add(
                "SEC-CORS-ANY-ORIGIN",
                f"CORS 配置反射任意 Origin，未允许携带凭据（{len(b['urls'])} 个被测地址）", "medium", "跨域配置错误",
                b["urls"][0],
                "任意第三方网站可跨域读取该接口的响应；如果接口返回敏感数据或返回内容随登录态变化，可能造成信息泄露。",
                "使用严格的 Origin 白名单校验，只对可信域名返回 Access-Control-Allow-Origin；避免直接回显请求中的 Origin。",
                evidence=evidence_for(b), confidence="高",
            )
        if buckets["null"]["urls"]:
            b = buckets["null"]
            self.add(
                "SEC-CORS-NULL",
                f"CORS 配置允许空 Origin（null）（{len(b['urls'])} 个被测地址）", "medium", "跨域配置错误",
                b["urls"][0],
                "允许 Origin: null 会让沙箱 iframe、data: URL 等来源跨域读取响应，可能被攻击者用于窃取数据。",
                "不要将 Access-Control-Allow-Origin 设置为 null；使用明确的 Origin 白名单校验。",
                evidence=evidence_for(b), confidence="高",
            )

    @staticmethod
    def _replace_query_param(url: str, name: str, value: str) -> str:
        parts = urllib.parse.urlsplit(url)
        pairs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
        replaced = False
        out: list[tuple[str, str]] = []
        for key, old in pairs:
            if key == name and not replaced:
                out.append((key, value))
                replaced = True
            else:
                out.append((key, old))
        if not replaced:
            out.append((name, value))
        query = urllib.parse.urlencode(out)
        return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))

    def _active_probes(self) -> None:
        urls: list[str] = []
        seen_urls: set[str] = set()

        def remember(u: str) -> None:
            if u and u not in seen_urls:
                seen_urls.add(u)
                urls.append(u)

        if self.main_doc is not None:
            remember(self.main_doc.url)
        for doc in self.docs:
            if doc.kind == "html" and doc.parser is not None:
                remember(doc.url)
                for link in doc.parser.links:
                    remember(link)

        skip_name = re.compile(
            r"(?i)(?:^utm_|^gclid$|^fbclid$|^msclkid$|^yclid$|^_ga$|logout|signout|delete|remove|destroy|"
            r"revoke|unsubscribe|deactivate|cancel|drop|checkout|purchase|subscribe|pay|payment|transfer|"
            r"withdraw|deposit|reset|password|passwd|pwd|email|token|api[_-]?key|session|auth|action|cmd|exec)"
        )
        candidates: list[tuple[str, str]] = []
        seen_keys: set[tuple[str, str, str]] = set()
        for u in urls:
            if not self.in_scope(u):
                continue
            parts = urllib.parse.urlsplit(u)
            if not parts.query:
                continue
            try:
                pairs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
            except Exception:
                continue
            for name, value in pairs:
                if not name or skip_name.search(name) or skip_name.search(value or ""):
                    continue
                key = (parts.netloc.lower(), parts.path, name)
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                candidates.append((u, name))
                if len(candidates) >= 6:
                    break
            if len(candidates) >= 6:
                break
        if not candidates:
            return

        spent = 0
        max_spent = 12
        for page_url, name in candidates:
            if spent >= max_spent or self.http.requests >= self.cfg.max_requests:
                break
            marker = "wa" + secrets.token_hex(4)
            test_url = self._replace_query_param(page_url, name, marker)
            res = self.http.request(test_url, max_bytes=300_000)
            spent += 1
            if res.status == 429:
                self.note("目标返回 429（请求过多），已停止主动探测。")
                break
            if not res.error and res.status == 200 and res.body:
                ct = (res.content_type or "").lower()
                body_text = res.decoded_text()
                idx = body_text.find(marker)
                if idx >= 0 and ("html" in ct or "<html" in body_text[:1000].lower()):
                    start = max(0, idx - 70)
                    snippet = compact(body_text[start: idx + len(marker) + 70], 220)
                    self.add(
                        "SEC-REFLECT", "URL 参数值在 HTML 响应中原样回显（需人工确认 XSS）", "low", "输入处理", test_url,
                        "如果回显位置没有按 HTML 上下文进行编码，攻击者可构造链接注入脚本，造成反射型 XSS。",
                        "对输出进行上下文相关的编码（HTML/属性/JS/URL）；使用自动转义模板并开启严格 CSP；人工验证 < > \" ' 等字符是否被正确转义。",
                        evidence=f"参数 {name} 的值 {marker} 出现在响应中；片段：{snippet}",
                        confidence="低", key=name,
                    )

            if spent < max_spent and self.http.requests < self.cfg.max_requests:
                evil_value = f"https://{REDIRECT_PROBE_DOMAIN}/"
                redirect_test_url = self._replace_query_param(page_url, name, evil_value)
                res2 = self.http.request(redirect_test_url, max_bytes=64_000)
                spent += 1
                if res2.status == 429:
                    self.note("目标返回 429（请求过多），已停止主动探测。")
                    break
                if not res2.error and res2.status in REDIRECT_CODES:
                    loc = header_lookup(res2.headers, "Location").strip()
                    if loc:
                        target = normalize_url(redirect_test_url, loc)
                        if target and host_of(target) == REDIRECT_PROBE_DOMAIN:
                            self.add(
                                "SEC-OPEN-REDIRECT", "存在开放重定向（Open Redirect）", "medium", "开放重定向",
                                redirect_test_url,
                                "攻击者可以构造指向合法域名、但最终跳转到恶意站点的链接，用于钓鱼、窃取 OAuth 授权码或诱导用户输入凭据。",
                                "不要直接把用户输入作为跳转目标；使用服务端维护的路径/域名白名单，或只允许站内相对路径；对跳转参数做签名校验。",
                                evidence=f"参数 {name}={evil_value} → HTTP {res2.status} Location: {loc}",
                                confidence="中", key=name,
                            )

    # ------------------------------------------------------------------
    # 分析阶段（在线与离线共用）
    # ------------------------------------------------------------------
    def _analyze_all(self) -> None:
        if self._analyzed:
            return
        self._analyzed = True
        html_docs = [d for d in self.docs if d.kind == "html"]
        if self.main_doc is None:
            self.main_doc = html_docs[0] if html_docs else (self.docs[0] if self.docs else None)
        header_doc = self.main_doc if (self.main_doc and self.main_doc.kind == "html") else (
            html_docs[0] if html_docs else None
        )
        self._header_doc = header_doc

        for doc in self.docs:
            if doc.kind == "html":
                self._analyze_page(doc)
            elif doc.kind == "text":
                self._check_debug_patterns(doc)
        self._analyze_debug_findings()
        self._analyze_javascript()
        self._detect_fingerprints()
        self._analyze_generators()
        self._analyze_sri()
        self._analyze_cookies()
        if header_doc is not None and header_doc.res.status:
            self._analyze_headers(header_doc)

    # -------------------------- 响应头 --------------------------
    def _analyze_headers(self, doc: Document) -> None:
        res = doc.res
        url = doc.url
        headers = res.headers
        csp = header_lookup(headers, "Content-Security-Policy").strip()
        csp_report_only = header_lookup(headers, "Content-Security-Policy-Report-Only").strip()

        if not csp:
            if csp_report_only:
                self.add(
                    "SEC-CSP-REPORT-ONLY", "CSP 仅处于报告模式，未强制执行", "low", "响应头安全配置", url,
                    "内容安全策略只记录违规而不拦截，XSS 或恶意脚本仍然可以执行。",
                    "根据报告确认误报后，将 Content-Security-Policy-Report-Only 改为 Content-Security-Policy 强制执行。",
                    evidence=f"Content-Security-Policy-Report-Only: {compact(csp_report_only, 260)}",
                    confidence="高",
                )
            else:
                self.add(
                    "SEC-CSP-MISSING", "缺少 Content-Security-Policy（CSP）响应头", "medium", "响应头安全配置", url,
                    "未配置 CSP 时，一旦页面存在 XSS 或第三方脚本被入侵，浏览器会执行任意来源的脚本，攻击面明显扩大。",
                    "配置合适的 CSP（例如 default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'），"
                    "可先使用 Content-Security-Policy-Report-Only 观察再强制启用；避免使用 'unsafe-inline' 与 'unsafe-eval'。",
                    evidence="响应头中未发现 Content-Security-Policy", confidence="高",
                )
        else:
            weak: list[str] = []
            lower = csp.lower()
            has_nonce_or_hash = bool(re.search(r"'(?:nonce|sha256|sha384|sha512)-", csp, re.I)) or "strict-dynamic" in lower
            if "'unsafe-inline'" in lower and not has_nonce_or_hash:
                weak.append("允许 'unsafe-inline'")
            if "'unsafe-eval'" in lower:
                weak.append("允许 'unsafe-eval'")
            if re.search(r"(?i)(?:default-src|script-src)[^;]*\*", csp):
                weak.append("使用通配符 * 放行来源")
            if weak:
                self.add(
                    "SEC-CSP-WEAK", "Content-Security-Policy 策略存在宽松配置", "low", "响应头安全配置", url,
                    "宽松的 CSP 对 XSS 的缓解作用有限，攻击者注入的脚本仍可能执行。",
                    "移除 'unsafe-inline' 与 'unsafe-eval'，改用 nonce/hash 与 strict-dynamic；避免使用通配符 *，只放行必要来源。",
                    evidence=f"薄弱点：{'、'.join(weak)}；策略：{compact(csp, 300)}",
                    confidence="中",
                )

        xfo = header_lookup(headers, "X-Frame-Options").strip()
        has_frame_ancestors = bool(re.search(r"(?i)frame-ancestors\s+[^;]+", csp))
        if not xfo and not has_frame_ancestors:
            self.add(
                "SEC-CLICKJACKING", "缺少点击劫持防护（X-Frame-Options / CSP frame-ancestors）", "medium",
                "响应头安全配置", url,
                "第三方网站可以把该页面嵌入 iframe，诱导已登录用户点击隐藏按钮，实施点击劫持（如转账、授权、删除数据等操作）。",
                "设置 X-Frame-Options: DENY（或 SAMEORIGIN）；同时配置 CSP frame-ancestors 'self'，两者并存可兼容旧浏览器。",
                evidence="响应头中既未发现 X-Frame-Options，也未发现 CSP frame-ancestors", confidence="中",
            )

        xcto = header_lookup(headers, "X-Content-Type-Options").strip()
        if xcto.lower() != "nosniff":
            self.add(
                "SEC-XCTO", "X-Content-Type-Options 未设置为 nosniff", "low", "响应头安全配置", url,
                "浏览器可能对响应进行 MIME 类型嗅探，把本应作为文本或图片的内容当作脚本/HTML 执行，扩大上传或资源托管相关的攻击风险。",
                "为所有响应添加 X-Content-Type-Options: nosniff，并为上传文件返回正确的 Content-Type。",
                evidence=("响应头中未发现 X-Content-Type-Options" if not xcto else f"当前值：{xcto}"),
                confidence="高",
            )

        referrer = header_lookup(headers, "Referrer-Policy").strip()
        if not referrer:
            self.add(
                "SEC-REFERRER-MISSING", "缺少 Referrer-Policy 响应头", "low", "响应头安全配置", url,
                "页面跳转到外部站点时，浏览器可能把完整 URL（包含查询参数、路径中的敏感标识）通过 Referer 发送给第三方，造成信息泄露。",
                "设置 Referrer-Policy: strict-origin-when-cross-origin（或更严格的 same-origin / no-referrer），并对敏感 URL 使用一次性令牌。",
                evidence="响应头中未发现 Referrer-Policy", confidence="中",
            )
        elif re.search(r"(?i)unsafe-url|no-referrer-when-downgrade", referrer):
            self.add(
                "SEC-REFERRER-WEAK", "Referrer-Policy 策略过于宽松", "low", "响应头安全配置", url,
                "跨域跳转或降级跳转时可能通过 Referer 泄露完整来源 URL，其中可能包含令牌、邮箱等敏感参数。",
                "改为 Referrer-Policy: strict-origin-when-cross-origin、same-origin 或 no-referrer。",
                evidence=f"当前值：{referrer}", confidence="中",
            )

        if not header_lookup(headers, "Permissions-Policy").strip():
            self.add(
                "SEC-PERMISSIONS-MISSING", "缺少 Permissions-Policy 响应头", "info", "响应头安全配置", url,
                "未声明对摄像头、麦克风、定位、剪贴板等浏览器能力的限制；若页面被嵌入或存在第三方脚本，这些能力可能被不必要地请求。",
                "按需添加 Permissions-Policy（例如 camera=(), microphone=(), geolocation=()），只向确实需要的同源/可信来源开放。",
                evidence="响应头中未发现 Permissions-Policy", confidence="高",
            )

        if urllib.parse.urlsplit(url).scheme == "https":
            hsts = header_lookup(headers, "Strict-Transport-Security").strip()
            if not hsts:
                self.add(
                    "SEC-HSTS-MISSING", "缺少 HSTS（Strict-Transport-Security）响应头", "low", "响应头安全配置", url,
                    "用户首次访问或输入 http:// 时可能被中间人降级攻击；没有 HSTS 时浏览器不会强制后续请求走 HTTPS。",
                    "在 HTTPS 站点添加 Strict-Transport-Security: max-age=31536000; includeSubDomains"
                    "（确认子域都支持 HTTPS 后再加 includeSubDomains；谨慎使用 preload）。",
                    evidence="响应头中未发现 Strict-Transport-Security", confidence="高",
                )
            else:
                m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
                if not m or int(m.group(1)) < 15_552_000:
                    self.add(
                        "SEC-HSTS-WEAK", "HSTS 的 max-age 覆盖时间过短或配置无效", "low", "响应头安全配置", url,
                        "较短的 HSTS 有效期会削弱防止协议降级攻击的效果。",
                        "将 max-age 设置为至少 15552000（180 天），推荐 31536000（1 年）。",
                        evidence=f"当前值：{hsts}", confidence="中",
                    )

        tech: list[str] = []
        for header_name, header_label in (
            ("server", "Server"),
            ("x-powered-by", "X-Powered-By"),
            ("x-aspnet-version", "X-AspNet-Version"),
            ("x-aspnetmvc-version", "X-AspNetMvc-Version"),
            ("x-generator", "X-Generator"),
            ("x-runtime", "X-Runtime"),
        ):
            value = header_lookup(headers, header_name).strip()
            if not value:
                continue
            if header_name == "server" and not re.search(r"\d", value):
                continue
            tech.append(f"{header_label}: {value}")
        if tech:
            self.add(
                "SEC-TECH-DISCLOSURE", "响应头暴露服务器/框架版本信息", "info", "信息泄露", url,
                "精确的版本号可帮助攻击者匹配公开漏洞与利用代码，降低信息收集成本。",
                "移除或缩减 Server、X-Powered-By、X-AspNet-Version 等响应头；在反向代理中统一处理，并及时更新组件。",
                evidence="；".join(tech), confidence="中",
            )

    # -------------------------- Cookie --------------------------
    def _analyze_cookies(self) -> None:
        hits: dict[str, list[dict]] = {}
        for doc in self.docs:
            is_https = urllib.parse.urlsplit(doc.url).scheme == "https"
            for raw in header_values(doc.res.headers, "Set-Cookie"):
                first = raw.split(";", 1)[0].strip()
                if "=" not in first:
                    continue
                name = first.split("=", 1)[0].strip()
                if not name:
                    continue
                attrs = [a.strip().lower() for a in raw.split(";")[1:]]
                if any(a.startswith("max-age=") and a.split("=", 1)[1].strip() == "0" for a in attrs):
                    continue
                hits.setdefault(name, []).append({
                    "secure": any(a == "secure" for a in attrs),
                    "httponly": any(a == "httponly" for a in attrs),
                    "samesite": next((a.split("=", 1)[1].strip() for a in attrs if a.startswith("samesite=")), ""),
                    "has_samesite": any(a.startswith("samesite") for a in attrs),
                    "https": is_https,
                })
        if not hits:
            return
        location = (self.main_doc.url if self.main_doc is not None else self.docs[0].url)

        no_secure = sorted(n for n, hs in hits.items() if any(h["https"] and not h["secure"] for h in hs))
        no_httponly = sorted(n for n, hs in hits.items() if any(not h["httponly"] for h in hs))
        no_samesite = sorted(n for n, hs in hits.items() if any(not h["has_samesite"] for h in hs))
        samesite_none_insecure = sorted(
            n for n, hs in hits.items()
            if any(h["samesite"] == "none" and not h["secure"] for h in hs)
        )

        def names_text(names: list[str]) -> str:
            return "、".join(names[:15]) + (" 等" if len(names) > 15 else "")

        if no_secure:
            self.add(
                "SEC-COOKIE-SECURE", f"部分 Cookie 未设置 Secure 标志（{len(no_secure)} 个）", "low", "Cookie 安全属性",
                location,
                "未设置 Secure 的 Cookie 可能在 HTTP 请求中被发送，被同一网络中的攻击者窃听，进而劫持会话或冒用身份。",
                "为所有 Cookie 添加 Secure 属性，并全站启用 HTTPS。",
                evidence=f"Cookie 名称：{names_text(no_secure)}；对应 Set-Cookie 未包含 Secure", confidence="高",
            )
        if no_httponly:
            sessionish = any(SESSION_COOKIE_RE.search(n) for n in no_httponly)
            self.add(
                "SEC-COOKIE-HTTPONLY", f"部分 Cookie 未设置 HttpOnly 标志（{len(no_httponly)} 个）",
                "medium" if sessionish else "low", "Cookie 安全属性", location,
                "如果页面存在 XSS，攻击者的脚本可以通过 document.cookie 读取这些 Cookie，从而劫持会话或冒用身份。",
                "对会话/认证相关 Cookie 添加 HttpOnly 属性；对确实需要前端读取的 Cookie 限制其权限与有效期，避免存放敏感凭据。",
                evidence=f"Cookie 名称：{names_text(no_httponly)}；对应 Set-Cookie 未包含 HttpOnly", confidence="高",
            )
        if no_samesite:
            self.add(
                "SEC-COOKIE-SAMESITE", f"部分 Cookie 未设置 SameSite 属性（{len(no_samesite)} 个）", "low",
                "Cookie 安全属性", location,
                "缺少 SameSite 时，浏览器可能在跨站请求中携带这些 Cookie，增加 CSRF 风险（现代浏览器默认按 Lax 处理，但旧浏览器和特殊场景仍受影响）。",
                "按用途设置 SameSite=Lax 或 Strict；需要跨站嵌入的场景使用 SameSite=None 时必须同时设置 Secure。",
                evidence=f"Cookie 名称：{names_text(no_samesite)}；对应 Set-Cookie 未包含 SameSite", confidence="高",
            )
        if samesite_none_insecure:
            self.add(
                "SEC-COOKIE-SAMESITE-NONE", "Cookie 使用 SameSite=None 但未设置 Secure", "medium",
                "Cookie 安全属性", location,
                "不符合浏览器要求（SameSite=None 必须搭配 Secure），Cookie 会被现代浏览器拒绝，或在不安全连接中暴露。",
                "为 SameSite=None 的 Cookie 添加 Secure，并确保只在 HTTPS 响应中设置。",
                evidence=f"Cookie 名称：{names_text(samesite_none_insecure)}", confidence="高",
            )

    # -------------------------- 页面内容 --------------------------
    def _analyze_page(self, doc: Document) -> None:
        if doc.kind != "html" or doc.parser is None:
            return
        self._check_debug_patterns(doc)
        if doc.res.status >= 400:
            return
        self._check_mixed_content(doc)
        self._check_forms(doc)
        self._check_target_blank(doc)
        self._check_comments(doc)
        self._check_directory_listing(doc)

    def _check_mixed_content(self, doc: Document) -> None:
        if urllib.parse.urlsplit(doc.url).scheme != "https":
            return
        active: list[str] = []
        passive: list[str] = []
        for kind, tag, ref in doc.parser.resources:
            if kind not in ("active", "passive"):
                continue
            u = normalize_url(doc.url, ref)
            if u and urllib.parse.urlsplit(u).scheme == "http":
                (active if kind == "active" else passive).append(f"{tag}: {u}")
        for meta in doc.parser.metas:
            if (meta.get("http-equiv") or "").lower() == "refresh":
                m = re.search(r"url\s*=\s*([^;]+)", meta.get("content", ""), re.I)
                if m:
                    u = normalize_url(doc.url, m.group(1).strip(" '\""))
                    if u and urllib.parse.urlsplit(u).scheme == "http":
                        active.append(f"meta refresh: {u}")
        if not active and not passive:
            return

        def combine(items: list[str], limit: int = 8) -> str:
            lines = [f"- {x}" for x in items[:limit]]
            if len(items) > limit:
                lines.append(f"- … 其余 {len(items) - limit} 项")
            return "\n".join(lines)

        if active:
            evidence = f"主动内容 {len(active)} 项：\n{combine(active)}"
            if passive:
                evidence += f"\n被动内容 {len(passive)} 项：\n{combine(passive)}"
            self.add(
                "SEC-MIXED-CONTENT-ACTIVE", "HTTPS 页面加载不安全的 HTTP 资源（混合内容）", "medium", "传输安全",
                doc.url,
                "HTTPS 页面中的 HTTP 脚本、样式或 iframe 可被中间人篡改，攻击者可借此执行脚本、窃取会话或篡改页面内容，同时浏览器也会提示页面不安全。",
                "将页面中所有资源（脚本、样式、图片、iframe、表单）改为 HTTPS 或相对地址；启用 CSP 的 upgrade-insecure-requests，并在服务端配置 HTTPS 跳转与 HSTS。",
                evidence=evidence, confidence="高",
            )
        else:
            self.add(
                "SEC-MIXED-CONTENT-PASSIVE", "HTTPS 页面引用了 HTTP 被动资源", "low", "传输安全", doc.url,
                "图片、音视频等被动资源经 HTTP 加载可能被替换或监听，造成内容篡改与隐私泄露，同时浏览器会显示混合内容警告。",
                "将被动资源改为 HTTPS 地址，或使用 CSP 的 upgrade-insecure-requests。",
                evidence=f"被动内容 {len(passive)} 项：\n{combine(passive)}", confidence="高",
            )

    def _check_forms(self, doc: Document) -> None:
        page_url = doc.url
        page_scheme = urllib.parse.urlsplit(page_url).scheme
        token_re = re.compile(
            r"(?i)(csrf|xsrf|authenticity|requestverificationtoken|^_?token$|securitytoken|nonce)"
        )
        for idx, form in enumerate(doc.parser.forms):
            raw_action = str(form.get("action_raw") or "").strip()
            if raw_action.lower().startswith(("javascript:", "data:")):
                continue
            action_url = normalize_url(page_url, raw_action) if raw_action else page_url
            action_url = action_url or ""
            method = str(form.get("method") or "GET").upper()
            has_pw = bool(form.get("has_password"))
            action_scheme = urllib.parse.urlsplit(action_url).scheme if action_url else ""
            action_display = action_url or (raw_action or "(当前页)")
            location = f"{page_url}  [表单: {method} {action_display}]"

            if has_pw and method == "GET":
                self.add(
                    "SEC-FORM-GET-PASSWORD", "登录/口令表单使用 GET 方法提交", "high", "表单安全", location,
                    "密码等敏感字段会出现在 URL 中，进而记录在浏览器历史、代理日志、服务器访问日志与 Referer 头中，可被第三方获取；也更容易被 CSRF 利用。",
                    "将包含密码或敏感数据的表单改为 method=\"POST\"，仅通过 HTTPS 提交，并在服务端禁止记录敏感参数。",
                    evidence=f"表单包含密码输入框，method=GET，action={action_display}", confidence="高",
                    key=str(idx), dedupe_key=f"getpw|{method}|{action_url}",
                )
            if page_scheme == "https" and action_scheme == "http":
                self.add(
                    "SEC-FORM-HTTP-ACTION", "HTTPS 页面中的表单提交到明文 HTTP 地址", "high", "表单安全", location,
                    "表单数据（可能包含账号、密码或个人信息）将以明文传输，可被同一网络中的攻击者监听或篡改。",
                    "把表单 action 改为 HTTPS 地址（相对地址或 https:// 开头）；服务端启用 HSTS 并强制 HTTPS。",
                    evidence=f"页面为 HTTPS，表单 action={action_url}", confidence="高",
                    key=str(idx), dedupe_key=f"formhttp|{method}|{action_url}",
                )
            if method == "POST":
                inputs = form.get("inputs") or []
                tokenish = any(token_re.search(str(inp.get("name") or "")) for inp in inputs)
                action_path = urllib.parse.urlsplit(action_url).path.lower() if action_url else ""
                sensitive_action = bool(re.search(
                    r"(admin|manage|account|profile|settings|user|update|edit|save|submit|comment|post|message|password|email)",
                    action_path,
                ))
                if not tokenish and (has_pw or sensitive_action):
                    names = ", ".join(
                        str(inp.get("name") or inp.get("type") or "?") for inp in inputs[:10]
                    ) or "（未解析到 input）"
                    self.add(
                        "SEC-CSRF-HEURISTIC", "POST 表单未发现明显的 CSRF 防护字段（启发式）", "low", "表单安全",
                        location,
                        "如果该表单依赖 Cookie 会话且服务端没有校验 CSRF 令牌或 Origin/Referer，第三方站点可以诱导已登录用户提交操作，执行非预期的状态变更。",
                        "为状态变更表单增加随机、不可预测的 CSRF 令牌并在服务端严格校验；Set-Cookie 使用 SameSite=Lax/Strict；同时校验 Origin/Referer。",
                        evidence=f"表单 action={action_display}，method=POST；input 字段：{names}",
                        confidence="低", key=str(idx),
                        dedupe_key=f"csrf|{method}|{action_url}|{names}",
                    )

    def _check_target_blank(self, doc: Document) -> None:
        page_host = host_of(doc.url)
        external: list[str] = []
        for a in doc.parser.anchors:
            if (a.get("target") or "").strip().lower() != "_blank":
                continue
            resolved = a.get("resolved") or ""
            if not resolved:
                continue
            h = host_of(resolved)
            if not h or h == page_host:
                continue
            rels = (a.get("rel") or "").lower().split()
            if "noopener" in rels or "noreferrer" in rels:
                continue
            if resolved not in external:
                external.append(resolved)
        if not external:
            return
        sample = "；".join(external[:5]) + (" …" if len(external) > 5 else "")
        digest = hashlib.sha1("|".join(sorted(external)).encode("utf-8", "ignore")).hexdigest()[:12]
        self.add(
            "SEC-TARGET-BLANK", "外链使用 target=\"_blank\" 但缺少 noopener/noreferrer", "low", "页面安全",
            doc.url,
            "被打开的外部页面可通过 window.opener 访问并修改原页面（逆向标签页劫持），可能被用于钓鱼或替换页面内容；在较旧的浏览器中风险更高。",
            "为所有 target=\"_blank\" 的外链添加 rel=\"noopener noreferrer\"；不需要打开新窗口时移除外链的 target 属性。",
            evidence=f"页面共有 {len(external)} 个外链目标为 _blank 且缺少 noopener/noreferrer：{sample}",
            confidence="中", key=digest, dedupe_key=f"blank|{digest}",
        )

    def _check_comments(self, doc: Document) -> None:
        pattern = re.compile(
            r"(?i)(password|passwd|pwd|secret|api[_-]?key|access[_-]?key|private[_-]?key|token)\s*[:=]\s*(\S{2,})"
        )
        shown = 0
        for idx, comment in enumerate(doc.parser.comments):
            if shown >= 3:
                break
            if not pattern.search(comment):
                continue
            snippet = compact(mask_assignment(comment), 220)
            digest = hashlib.sha1(re.sub(r"\s+", " ", comment).encode("utf-8", "ignore")).hexdigest()[:12]
            self.add(
                "SEC-HTML-COMMENT", "HTML 注释中可能包含敏感信息", "info", "信息泄露", doc.url,
                "源码注释中的口令、令牌或内部说明可被任何访问者读取，可能直接泄露凭据或辅助进一步攻击。",
                "发布前清理 HTML 注释中的敏感信息；在 CI 中加入密钥扫描与注释清理；不要把凭据写入前端模板。",
                evidence=f"注释片段：{snippet}", confidence="低", key=digest, dedupe_key=f"comment|{digest}",
            )
            shown += 1

    def _check_directory_listing(self, doc: Document) -> None:
        text = doc.text or ""
        title = doc.parser.title if doc.parser else ""
        looks_like = bool(re.search(r"(?is)<title>[^<]*(?:index of|directory listing for|目录索引)[^<]*</title>", text))
        if not looks_like and "Index of /" in text and "Parent Directory" in text:
            looks_like = True
        if not looks_like:
            return
        self.add(
            "SEC-DIR-LISTING", "Web 服务器开启了目录列表（Directory Listing）", "medium", "信息泄露", doc.url,
            "访问者可以直接浏览目录中的文件，可能下载备份、配置、日志、上传文件等未打算公开的内容，并帮助攻击者枚举站点结构。",
            "关闭目录列表（Nginx: autoindex off; Apache: Options -Indexes），为目录配置默认首页或访问控制，并禁止访问备份与配置文件类型。",
            evidence=f"页面标题：{title or '(无)'}；正文包含目录索引特征",
            confidence="中", key="",
        )

    def _check_debug_patterns(self, doc: Document) -> None:
        if not doc.text or doc.kind not in ("html", "text"):
            return
        for regex, label, confidence in DEBUG_PATTERNS:
            m = regex.search(doc.text)
            if not m:
                continue
            entry = self._debug_hits.setdefault(label, {
                "label": label, "confidence": confidence, "urls": [], "count": 0, "snippet": "",
            })
            entry["count"] += 1
            if doc.url not in entry["urls"] and len(entry["urls"]) < 20:
                entry["urls"].append(doc.url)
            if not entry["snippet"]:
                start = max(0, m.start() - 100)
                end = min(len(doc.text), m.end() + 140)
                entry["snippet"] = compact(doc.text[start:end], 260)

    def _analyze_debug_findings(self) -> None:
        if not self._debug_hits:
            return
        for idx, (label, entry) in enumerate(list(self._debug_hits.items())[:8]):
            urls = entry["urls"] or [self.final_url or self.report.target]
            evidence = f"命中特征：{label}；片段：{entry['snippet']}"
            if entry["count"] > 1:
                evidence += f"；共在 {entry['count']} 个页面命中，示例页面：{urls[0]}"
            self.add(
                "SEC-DEBUG-ERROR", "页面返回了调试/错误堆栈信息", "medium", "错误信息泄露", urls[0],
                "详细的异常堆栈会暴露代码路径、框架/数据库版本和内部逻辑，攻击者可据此定位可利用的漏洞并设计注入载荷。",
                "生产环境关闭调试模式（如 Django DEBUG=False、Flask debug=False、APP_DEBUG=false），统一返回自定义错误页；不要向客户端返回堆栈、SQL 错误或环境信息。",
                evidence=evidence, confidence=str(entry.get("confidence") or "中"), key=label,
            )

    # -------------------------- JS / 组件 / 其它 --------------------------
    def _analyze_javascript(self) -> None:
        for doc in self.docs:
            if doc.kind == "js" and doc.text:
                self._scan_text_for_secrets(doc.text, f"JS 文件 {doc.url}", doc.url)
        for doc in self.docs:
            if doc.kind == "html" and doc.parser is not None:
                count = 0
                for script in doc.parser.scripts:
                    if not script.get("inline"):
                        continue
                    text = str(script.get("text") or "")
                    if not text.strip():
                        continue
                    count += 1
                    if count > 30:
                        break
                    self._scan_text_for_secrets(text, f"内联脚本（{doc.url}）", doc.url + "（内联脚本）")
        self._analyze_source_maps()

    def _scan_text_for_secrets(self, text: str, source_label: str, location: str) -> None:
        if not text or self._secret_findings >= 25:
            return
        for rule in self.rules.get("secret_patterns") or []:
            if self._secret_findings >= 25:
                break
            rx = rule.get("regex")
            if not rx:
                continue
            try:
                matches = list(re.finditer(rx, text))
            except re.error:
                continue
            for m in matches[:3]:
                if self._secret_findings >= 25:
                    break
                matched = m.group(0)
                digest = hashlib.sha1(re.sub(r"\s+", "", matched).encode("utf-8", "ignore")).hexdigest()[:12]
                rule_key = f"{rule.get('id')}|{digest}"
                if rule_key in self._secret_keys:
                    continue
                self._secret_keys.add(rule_key)
                self._secret_findings += 1
                self.add(
                    f"SEC-SECRET-{_slug(str(rule.get('id') or 'generic'))}",
                    f"前端代码中发现疑似{rule.get('name') or '敏感凭据'}", str(rule.get("severity") or "low"),
                    "敏感信息泄露（前端代码）", location, str(rule.get("impact") or ""),
                    str(rule.get("remediation") or ""),
                    evidence=f"{source_label}：{compact(mask_quoted(matched), 180)}",
                    confidence=str(rule.get("confidence") or "低"),
                    key=f"{rule.get('id')}|{digest}", dedupe_key=f"{rule.get('id')}|{digest}",
                )

    def _analyze_source_maps(self) -> None:
        map_re = re.compile(r"sourceMappingURL\s*=\s*([^\s*'\"`]+)")
        for doc in self.docs:
            if doc.kind != "js" or not doc.text:
                continue
            found: list[str] = []
            for m in map_re.finditer(doc.text):
                raw = m.group(1).strip()
                if raw and raw not in found and not raw.startswith("data:"):
                    found.append(raw)
            for raw in found[:3]:
                map_url = normalize_url(doc.url, raw)
                if not map_url:
                    continue
                if self.cfg.har:
                    self.add(
                        "SEC-SOURCEMAP-HAR", "JS 中声明了 Source Map 映射（离线模式未验证可访问性）", "info",
                        "信息泄露", doc.url,
                        "若 Source Map 文件被部署到线上，攻击者可以还原前端源码、内部接口与注释。",
                        "生产构建关闭 sourcemap 输出或不部署 .map 文件；如确需调试，请限制访问并移除 sourceMappingURL 注释。",
                        evidence=f"sourceMappingURL={raw}", confidence="低", key=raw,
                    )
                    continue
                if not self.in_scope(map_url) or map_url in self._map_checked:
                    continue
                self._map_checked.add(map_url)
                if self._map_fetches >= 5:
                    continue
                if self.http.requests >= self.cfg.max_requests:
                    self.note("达到最大请求数限制，未能检查全部 Source Map 链接。")
                    return
                self._map_fetches += 1
                try:
                    res = self.http.request(map_url, max_bytes=600_000)
                except (BudgetExhausted, ScanCancelled):
                    self.note("达到最大请求数限制或扫描被取消，未能检查全部 Source Map 链接。")
                    return
                if res.error or res.status != 200:
                    continue
                text = decode_body(res.body, res.content_type or header_lookup(res.headers, "Content-Type"))
                if '"mappings"' in text or '"sources"' in text:
                    self.add(
                        "SEC-SOURCEMAP", "Source Map 文件可公开访问，源码映射信息可能泄露", "low", "信息泄露",
                        map_url,
                        "攻击者可以通过 Source Map 还原部分或全部前端源码，发现内部接口、注释和业务逻辑，降低后续测试与利用成本。",
                        "生产构建关闭 sourcemap 输出，或不要把 .map 文件部署到公网；如必须调试，改用受控的内部调试平台并移除 sourceMappingURL 注释。",
                        evidence=f"由 {doc.url} 引用；{map_url} 返回 HTTP 200 且包含 mappings/sources 字段",
                        confidence="高", key=map_url,
                    )

    def _detect_fingerprints(self) -> None:
        libs = self.rules.get("fingerprints") or []
        if not libs:
            return
        detections: dict[tuple[str, str, str], tuple[dict, str]] = {}

        def consider_all(text: str, mode: str, source: str) -> None:
            if not text:
                return
            for lib in libs:
                rx = lib.get("banner_regex") if mode == "banner" else lib.get("url_regex")
                if not rx:
                    continue
                try:
                    m = re.search(rx, text)
                except re.error:
                    continue
                if not m:
                    continue
                ver = ""
                gd = m.groupdict()
                if gd.get("ver"):
                    ver = gd["ver"]
                elif m.lastindex:
                    ver = m.group(m.lastindex) or ""
                ver = ".".join(re.findall(r"\d+", ver or "")[:4])
                if not ver:
                    continue
                key = (str(lib.get("name") or ""), ver, source)
                detections[key] = (lib, ver)

        for doc in self.docs:
            if doc.kind == "html" and doc.parser is not None:
                for script in doc.parser.scripts:
                    if script.get("inline"):
                        consider_all(str(script.get("text") or "")[:3000], "banner", f"{doc.url}（内联脚本）")
                    else:
                        src = str(script.get("src") or "")
                        consider_all(src, "url", src)
                for kind, tag, ref in doc.parser.resources:
                    if tag.startswith("link"):
                        consider_all(ref, "url", ref)
            elif doc.kind == "js":
                consider_all(doc.text[:3000], "banner", f"{doc.url}（JS 文件）")
                consider_all(doc.url, "url", doc.url)

        vuln_groups: dict[tuple[str, str, str], dict] = {}
        eol_groups: dict[tuple[str, str], dict] = {}
        for (libname, ver, source), (lib, _) in detections.items():
            for vuln in lib.get("vulnerabilities") or []:
                try:
                    hit = version_between(ver, str(vuln.get("min") or "0"), str(vuln.get("fixed") or "0"))
                except Exception:
                    hit = False
                if not hit:
                    continue
                gkey = (libname, ver, str(vuln.get("title") or ""))
                group = vuln_groups.setdefault(gkey, {"lib": lib, "ver": ver, "item": vuln, "sources": []})
                if source not in group["sources"]:
                    group["sources"].append(source)
            eol = lib.get("eol")
            if eol:
                try:
                    eol_hit = version_lt(ver, str(eol.get("below") or "0"))
                except Exception:
                    eol_hit = False
                if eol_hit:
                    gkey = (libname, ver)
                    group = eol_groups.setdefault(gkey, {"lib": lib, "ver": ver, "item": eol, "sources": []})
                    if source not in group["sources"]:
                        group["sources"].append(source)

        for (libname, ver, title), group in vuln_groups.items():
            vuln = group["item"]
            sources = group["sources"]
            location = sources[0] if sources else (self.final_url or self.report.target)
            evidence = f"检测到 {libname} {ver}；来源：" + "；".join(sources[:5])
            if len(sources) > 5:
                evidence += f" 等 {len(sources)} 处"
            if vuln.get("cve"):
                evidence += f"；相关漏洞：{vuln.get('cve')}"
            self.add(
                "SEC-OUTDATED-" + _slug(libname), title, str(vuln.get("severity") or "medium"),
                "组件版本过旧", location, str(vuln.get("impact") or ""), str(vuln.get("remediation") or ""),
                evidence=evidence, confidence="中", key=f"{ver}|{title}",
                meta={"cve": vuln.get("cve", ""), "library": libname, "version": ver},
            )
        for (libname, ver), group in eol_groups.items():
            eol = group["item"]
            sources = group["sources"]
            location = sources[0] if sources else (self.final_url or self.report.target)
            evidence = f"检测到 {libname} {ver}；来源：" + "；".join(sources[:5])
            self.add(
                "SEC-EOL-" + _slug(libname), str(eol.get("title") or f"{libname} 已停止维护"), "info",
                "组件生命周期", location, str(eol.get("impact") or ""), str(eol.get("remediation") or ""),
                evidence=evidence, confidence="中", key=ver,
            )

    def _analyze_generators(self) -> None:
        found: dict[str, list[str]] = {}
        for doc in self.docs:
            if doc.kind != "html" or doc.parser is None:
                continue
            for meta in doc.parser.metas:
                name = (meta.get("name") or meta.get("property") or "").strip().lower()
                if name != "generator":
                    continue
                content = (meta.get("content") or "").strip()
                if not content:
                    continue
                urls = found.setdefault(content, [])
                if doc.url not in urls:
                    urls.append(doc.url)
        for content, urls in list(found.items())[:3]:
            extra = f"（共 {len(urls)} 个页面）" if len(urls) > 1 else ""
            self.add(
                "SEC-GENERATOR", "页面 meta generator 暴露框架/CMS 版本信息", "info", "信息泄露", urls[0],
                "版本信息帮助攻击者匹配已知漏洞与专用利用工具，降低攻击准备成本。",
                "移除或隐藏 meta generator 标签；及时更新 CMS 与插件；降低版本信息公开程度。",
                evidence=f'<meta name="generator" content="{compact(content, 120)}"> {extra}'.strip(),
                confidence="中", key=content,
            )

    def _analyze_sri(self) -> None:
        third_party: dict[str, str] = {}
        for doc in self.docs:
            if doc.kind != "html" or doc.parser is None:
                continue
            page_host = host_of(doc.url)
            for script in doc.parser.scripts:
                src = str(script.get("src") or "")
                attrs = script.get("attrs") or {}
                if not src:
                    continue
                h = host_of(src)
                if not h or h == page_host:
                    continue
                if urllib.parse.urlsplit(src).scheme != "https":
                    continue
                if attrs.get("integrity"):
                    continue
                third_party.setdefault(src, doc.url)
        if not third_party:
            return
        sample = "\n".join(f"- {url}" for url in list(third_party.keys())[:8])
        if len(third_party) > 8:
            sample += f"\n- … 其余 {len(third_party) - 8} 个"
        self.add(
            "SEC-SRI-MISSING", f"第三方脚本缺少 Subresource Integrity（SRI）校验（{len(third_party)} 个）", "low",
            "供应链安全", self.main_doc.url if self.main_doc is not None else "站点页面",
            "如果第三方 CDN 被入侵或域名劫持，未做完整性校验的脚本会被浏览器直接执行，攻击者可控制站点页面并窃取用户数据。",
            "为第三方脚本固定版本并添加 integrity 与 crossorigin 属性；若无法使用 SRI，优先自行托管脚本并限制其权限与更新流程。",
            evidence=f"检测到外部脚本未设置 integrity 属性：\n{sample}", confidence="高",
        )

    # -------------------------- HAR --------------------------
    def _run_har(self) -> None:
        path = Path(self.cfg.har or "").expanduser()
        if not path.is_file():
            raise TargetUnreachable(f"HAR 文件不存在：{path}")
        self.emit(f"读取 HAR 文件 {path.name} …")
        try:
            raw = path.read_text(encoding="utf-8-sig")
        except Exception as exc:
            raise TargetUnreachable(f"读取 HAR 文件失败：{exc}")
        try:
            data = json.loads(raw)
        except Exception as exc:
            raise TargetUnreachable(f"HAR 文件不是有效的 JSON：{exc}")
        log = data.get("log") if isinstance(data, dict) else None
        entries = log.get("entries") if isinstance(log, dict) else None
        if not isinstance(entries, list) or not entries:
            raise TargetUnreachable("HAR 文件中没有可分析的网络记录。")

        loaded = 0
        for entry in entries[:3000]:
            if not isinstance(entry, dict):
                continue
            req = entry.get("request") or {}
            resp = entry.get("response") or {}
            if not isinstance(req, dict) or not isinstance(resp, dict):
                continue
            if str(req.get("method") or "GET").upper() != "GET":
                continue
            raw_url = str(req.get("url") or "")
            url = normalize_url(raw_url, raw_url)
            if not url:
                continue
            try:
                status = int(resp.get("status") or 0)
            except (TypeError, ValueError):
                status = 0
            if status <= 0:
                continue
            headers: list[tuple[str, str]] = []
            for h in resp.get("headers") or []:
                if isinstance(h, dict):
                    name = str(h.get("name") or "").strip()
                    if name:
                        headers.append((name, str(h.get("value") or "")))
            content = resp.get("content") if isinstance(resp.get("content"), dict) else {}
            text = content.get("text")
            body = b""
            override: str | None = None
            if isinstance(text, str):
                encoding = str(content.get("encoding") or "").lower()
                if encoding == "base64":
                    try:
                        body = base64.b64decode(text)
                    except Exception:
                        body = b""
                else:
                    override = text[:PAGE_MAX_BYTES]
                    body = override.encode("utf-8", errors="replace")[:PAGE_MAX_BYTES]
            mime = str(content.get("mimeType") or "")
            content_type = header_lookup(headers, "Content-Type") or mime
            res = FetchResult(
                url=url, final_url=url, status=status, headers=headers, body=body,
                content_type=content_type, elapsed=0.0,
            )
            self._add_doc(res, text_override=override)
            loaded += 1
        if not self.docs:
            raise TargetUnreachable("HAR 文件中没有可分析的 GET 响应（需要包含响应正文）。")

        html_docs = [d for d in self.docs if d.kind == "html"]
        self.main_doc = html_docs[0] if html_docs else self.docs[0]
        self.final_url = self.main_doc.url
        self.report.final_url = self.final_url
        self.report.target = f"HAR: {path}"
        host = host_of(self.final_url)
        if host:
            self.entry_host = host
            self.scope_hosts = {host}
            self.root_domain = base_domain(host)
        self.note(
            "离线 HAR 分析：没有向目标站点发起任何网络请求，也未执行 CORS、敏感文件、TLS 等在线探测；"
            "结论仅基于 HAR 录制内容。"
        )
        if urllib.parse.urlsplit(self.final_url).scheme == "http":
            self.add(
                "SEC-HAR-HTTP", "HAR 录制的页面通过未加密的 HTTP 访问", "low", "传输安全", self.final_url,
                "录制内容显示页面通过明文 HTTP 访问，存在被监听与篡改的风险（当前线上状态可能已经变化）。",
                "确认站点已启用 HTTPS 并强制跳转，同时配置 HSTS。",
                evidence="HAR 中首个 HTML 文档的 URL 协议为 http://", confidence="中",
            )
        self.emit(f"HAR 条目已载入：{loaded} 个 GET 响应")

    # -------------------------- 收尾 --------------------------
    def _finalize(self, start: float) -> None:
        rep = self.report
        rep.finished_at = now_text()
        rep.duration_seconds = round(time.monotonic() - start, 2)
        rep.requests = self.http.requests
        rep.findings.sort(key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.rule_id, f.location))
        if rep.fatal_error:
            rep.score = 0
            rep.grade = "—"
        else:
            penalty = sum(SEVERITY_PENALTY.get(f.severity, 0) for f in rep.findings)
            rep.score = max(0, 100 - penalty)
            score = rep.score
            rep.grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 65 else "D" if score >= 50 else "E"
        rep.meta.update({
            "tool": f"{APP_NAME} {VERSION}",
            "active_probe": bool(self.cfg.active),
            "subdomains": bool(self.cfg.subdomains),
            "max_pages": self.cfg.max_pages,
            "max_requests": self.cfg.max_requests,
            "insecure_tls": bool(self.cfg.insecure),
        })
        if not rep.fatal_error and not rep.findings:
            self.note("本次自动检测未发现可确认的问题。自动扫描覆盖范围有限，建议结合人工复核与更深度的授权测试。")
