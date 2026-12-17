#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""核心功能的自动化冒烟测试（标准库 unittest，不依赖第三方库）。

运行：
    python tests/test_smoke.py
"""
from __future__ import annotations

import json
import re
import ssl
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "demo"))

from audit_core import ScanConfig  # noqa: E402
from audit_engine import AuditEngine  # noqa: E402
from audit_report import render_html_report, report_to_dict, save_reports  # noqa: E402
from demo_server import Handler  # noqa: E402


class WebAuditSmokeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.server.daemon_threads = True
        cls.port = cls.server.server_address[1]
        cls.base = f"http://127.0.0.1:{cls.port}/"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def _live_report(self, **overrides):
        kwargs = dict(
            target=self.base, max_pages=12, max_depth=2, max_requests=300, delay=0.0,
            timeout=5.0, active=True, out_dir=tempfile.gettempdir(),
        )
        kwargs.update(overrides)
        cfg = ScanConfig(**kwargs)
        return AuditEngine(cfg).run(), cfg

    def test_live_scan_detects_expected_findings(self) -> None:
        report, _ = self._live_report()
        self.assertEqual(report.fatal_error, "")
        self.assertEqual(report.errors, [])
        self.assertGreaterEqual(report.pages_scanned, 8)
        self.assertLessEqual(report.requests, 300)
        self.assertTrue(any(u.endswith("/about.html") for u in report.scanned_urls))

        ids = {f.rule_id for f in report.findings}
        expected = {
            "SEC-CORS-CREDENTIALS",
            "SEC-NO-HTTPS",
            "SEC-FORM-GET-PASSWORD",
            "SEC-CSRF-HEURISTIC",
            "SEC-DEBUG-ERROR",
            "SEC-DIR-LISTING",
            "SEC-PATH-GIT-HEAD",
            "SEC-PATH-GIT-CONFIG",
            "SEC-PATH-ENV",
            "SEC-PATH-ENV-PRODUCTION",
            "SEC-PATH-ENV-BAK",
            "SEC-PATH-GIT-CREDENTIALS",
            "SEC-PATH-ID-RSA",
            "SEC-PATH-WP-CONFIG-PHP-BAK",
            "SEC-PATH-APPSETTINGS-JSON",
            "SEC-PATH-WEB-CONFIG",
            "SEC-PATH-DOCKERFILE",
            "SEC-PATH-DOCKER-COMPOSE-YML",
            "SEC-PATH-BACKUP-RAR",
            "SEC-PATH-BACKUP-7Z",
            "SEC-PATH-BACKUP-ZIP",
            "SEC-PATH-DUMP-SQL",
            "SEC-PATH-ACTUATOR-HEAPDUMP",
            "SEC-PATH-ACTUATOR-ENV",
            "SEC-PATH-H2-CONSOLE",
            "SEC-PATH-MANAGER-HTML",
            "SEC-SQL-ERROR",
            "SEC-XSS-SUSPECT",
            "SEC-OPTIONS-TRACE",
            "SEC-OPTIONS-WRITE",
            "SEC-LOGIN-CACHE",
            "SEC-REFERRER-MISSING-PAGES",
            "SEC-JS-ENDPOINTS",
            "SEC-OUTDATED-JQUERY",
            "SEC-OUTDATED-BOOTSTRAP",
            "SEC-OUTDATED-LODASH",
            "SEC-EOL-ANGULARJS",
            "SEC-SOURCEMAP",
            "SEC-OPEN-REDIRECT",
            "SEC-SRI-MISSING",
            "SEC-COOKIE-HTTPONLY",
            "SEC-COOKIE-SAMESITE-NONE",
            "SEC-TARGET-BLANK",
            "SEC-GENERATOR",
            "SEC-HTML-COMMENT",
            "SEC-CSP-MISSING",
            "SEC-CLICKJACKING",
            "SEC-XCTO",
            "SEC-ROBOTS",
            "SEC-SECRET-GENERIC-SECRET",
        }
        self.assertTrue(expected <= ids, f"missing rules: {sorted(expected - ids)}")

        # 重定向响应里设置的 Cookie 也应被收集
        httponly_findings = [f for f in report.findings if f.rule_id == "SEC-COOKIE-HTTPONLY"]
        self.assertTrue(httponly_findings and "AUTHTOKEN" in httponly_findings[0].evidence)

        # 全站同一种 CORS 配置只输出一条聚合结果
        self.assertEqual(sum(1 for f in report.findings if f.rule_id == "SEC-CORS-CREDENTIALS"), 1)
        # 同一份内联密钥只输出一次
        self.assertEqual(sum(1 for f in report.findings if f.rule_id == "SEC-SECRET-GENERIC-SECRET"), 1)

        # 结果排序：高优先级在前
        ranks = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
        ordered = [ranks[f.severity] for f in report.findings]
        self.assertEqual(ordered, sorted(ordered, reverse=True))

        # 报告生成
        html = render_html_report(report)
        self.assertIn("Web 安全体检报告", html)
        self.assertIn("SEC-CORS-CREDENTIALS", html)
        data = report_to_dict(report)
        self.assertEqual(data["summary"]["total_findings"], len(report.findings))
        self.assertIn("counts", data["summary"])

    def test_account_login_and_authenticated_crawl(self) -> None:
        cfg = ScanConfig(
            target=self.base + "member/",
            login_username="demo@example.invalid",
            login_password="demo-pass-123",
            max_pages=10,
            max_depth=2,
            max_requests=120,
            delay=0.0,
            timeout=5.0,
            scan_paths=False,
            cors_probe=False,
            out_dir=tempfile.gettempdir(),
        )
        report = AuditEngine(cfg).run()
        self.assertEqual(report.fatal_error, "")
        self.assertTrue(report.meta.get("login_used"))
        self.assertTrue(any("登录" in note for note in report.notes))
        self.assertIn(self.base + "member/", report.scanned_urls)
        self.assertIn(self.base + "member/profile.html", report.scanned_urls)
        self.assertGreaterEqual(report.pages_scanned, 2)

    def test_account_login_failure_is_fatal(self) -> None:
        cfg = ScanConfig(
            target=self.base + "member/",
            login_url=self.base + "member-login.html",
            login_username="demo@example.invalid",
            login_password="wrong-password",
            max_pages=5,
            max_requests=30,
            delay=0.0,
            timeout=5.0,
            scan_paths=False,
            cors_probe=False,
        )
        report = AuditEngine(cfg).run()
        self.assertIn("登录失败", report.fatal_error)
        self.assertEqual(report.pages_scanned, 0)

    def test_save_reports(self) -> None:
        report, _ = self._live_report(active=False, max_pages=6, max_requests=200)
        with tempfile.TemporaryDirectory() as tmp:
            paths = save_reports(report, tmp)
            self.assertTrue(paths["html"].is_file())
            self.assertTrue(paths["json"].is_file())
            data = json.loads(paths["json"].read_text(encoding="utf-8"))
            self.assertEqual(data["target"], self.base)
            self.assertIn("findings", data)

    def test_har_mode_is_offline(self) -> None:
        cfg = ScanConfig(har=str(ROOT / "demo" / "synthetic.har"), out_dir=tempfile.gettempdir())
        report = AuditEngine(cfg).run()
        self.assertEqual(report.fatal_error, "")
        self.assertEqual(report.mode, "har")
        self.assertEqual(report.requests, 0)
        self.assertTrue(any("离线 HAR" in n for n in report.notes))
        ids = {f.rule_id for f in report.findings}
        expected = {
            "SEC-MIXED-CONTENT-ACTIVE",
            "SEC-FORM-GET-PASSWORD",
            "SEC-FORM-HTTP-ACTION",
            "SEC-CSRF-HEURISTIC",
            "SEC-COOKIE-HTTPONLY",
            "SEC-COOKIE-SECURE",
            "SEC-COOKIE-SAMESITE-NONE",
            "SEC-CSP-WEAK",
            "SEC-DEBUG-ERROR",
            "SEC-SECRET-GENERIC-SECRET",
            "SEC-SRI-MISSING",
            "SEC-TARGET-BLANK",
            "SEC-GENERATOR",
            "SEC-OUTDATED-JQUERY",
            "SEC-SOURCEMAP-HAR",
            "SEC-HTML-COMMENT",
            "SEC-CSS-MIXED-ACTIVE",
            "SEC-JS-ENDPOINTS",
            "SEC-LOGIN-CACHE",
        }
        self.assertTrue(expected <= ids, f"missing rules: {sorted(expected - ids)}")
        # 合成页面的响应头较完整，不应误报这些缺失项
        for rule in ("SEC-CSP-MISSING", "SEC-CLICKJACKING", "SEC-XCTO", "SEC-HSTS-MISSING"):
            self.assertNotIn(rule, ids)
        self.assertNotIn("SEC-NO-HTTPS", ids)
        sri = [f for f in report.findings if f.rule_id == "SEC-SRI-MISSING"]
        self.assertTrue(sri and "[样式]" in sri[0].evidence and "[脚本]" in sri[0].evidence)
        self.assertGreaterEqual(sum(1 for f in report.findings if f.rule_id == "SEC-SOURCEMAP-HAR"), 2)

    def test_rule_library_patterns(self) -> None:
        rules_dir = ROOT / "rules"
        for rule in json.loads((rules_dir / "sensitive_paths.json").read_text(encoding="utf-8")):
            if rule.get("match") == "regex":
                flags = 0
                for ch in str(rule.get("flags") or ""):
                    flags |= {"i": re.I, "m": re.M, "s": re.S}[ch]
                re.compile(rule["pattern"], flags)
            elif rule.get("match") == "magic":
                self.assertRegex(rule["pattern"], r"^[0-9a-fA-F]+$")
        fingerprints_list = json.loads((rules_dir / "fingerprints.json").read_text(encoding="utf-8"))
        for lib in fingerprints_list:
            re.compile(lib["url_regex"])
            if lib.get("banner_regex"):
                re.compile(lib["banner_regex"])
        secret_rules = {
            r["id"]: r for r in json.loads((rules_dir / "secret_patterns.json").read_text(encoding="utf-8"))
        }
        for rule in secret_rules.values():
            re.compile(rule["regex"])
        secret_samples = {
            "npm-token": "npm_" + "a" * 36,
            "sendgrid-key": "SG." + "a" * 22 + "." + "b" * 43,
            "google-oauth-secret": "GOCSPX-" + "a" * 24,
            "db-connection-string": "mysql://user:pass@db.example.invalid:3306/app",
            "slack-webhook": "https://hooks.slack.com/services/T12345678/B12345678/" + "a" * 24,
        }
        for rule_id, sample in secret_samples.items():
            self.assertRegex(sample, secret_rules[rule_id]["regex"], rule_id)

        fingerprints = {
            lib["name"]: lib for lib in json.loads((rules_dir / "fingerprints.json").read_text(encoding="utf-8"))
        }
        cases = [
            ("jQuery", "jquery-3.4.1.min.js", "3.4.1"),
            ("Bootstrap", "bootstrap-4.1.3.min.css", "4.1.3"),
            ("lodash", "lodash-4.17.20.min.js", "4.17.20"),
            ("Vue.js", "vue-2.6.14.min.js", "2.6.14"),
        ]
        for name, text, want in cases:
            match = re.search(fingerprints[name]["url_regex"], text)
            self.assertIsNotNone(match, name)
            version = match.groupdict().get("ver") or (match.group(1) if match.groups() else "")
            self.assertEqual(version, want, name)

    def test_har_demo_entries(self) -> None:
        cfg = ScanConfig(har=str(ROOT / "demo" / "demo.har"), out_dir=tempfile.gettempdir())
        report = AuditEngine(cfg).run()
        self.assertEqual(report.fatal_error, "")
        self.assertEqual(report.requests, 0)
        self.assertGreaterEqual(report.pages_scanned, 3)
        ids = {f.rule_id for f in report.findings}
        self.assertIn("SEC-FORM-GET-PASSWORD", ids)
        self.assertIn("SEC-OUTDATED-LODASH", ids)
        self.assertIn("SEC-COOKIE-HTTPONLY", ids)

    def test_crawl_skips_state_changing_urls(self) -> None:
        engine = AuditEngine(ScanConfig(target="https://example.com/", delay=0.0))
        engine.scope_hosts = {"example.com"}
        engine.root_domain = "example.com"
        for url in (
            "https://example.com/logout",
            "https://example.com/user/delete",
            "https://example.com/account/reset",
            "https://example.com/pay?order=1",
            "https://example.com/transfer?to=2",
            "https://example.com/admin/approve?id=3",
        ):
            self.assertFalse(engine._should_crawl(url), url)
        for url in (
            "https://example.com/products.html",
            "https://example.com/search?q=shoes",
            "https://example.com/uploads/",
        ):
            self.assertTrue(engine._should_crawl(url), url)

    def test_preset_cancel_event(self) -> None:
        ev = threading.Event()
        ev.set()
        cfg = ScanConfig(target=self.base, delay=0.0, cancel_event=ev)
        report = AuditEngine(cfg).run()
        self.assertEqual(report.fatal_error, "")
        self.assertEqual(report.requests, 0)
        self.assertTrue(any("取消" in n for n in report.notes))

    def test_invalid_target_is_fatal(self) -> None:
        report = AuditEngine(ScanConfig(target="ftp://example.invalid/")).run()
        self.assertNotEqual(report.fatal_error, "")

    def test_https_certificate_fallback_and_strict_modes(self) -> None:
        class HTTPSHandler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                body = b"<!DOCTYPE html><html><head><title>HTTPS Test</title></head><body>ok</body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        class QuietTLSServer(ThreadingHTTPServer):
            daemon_threads = True

            def handle_error(self, request, client_address):
                pass

        server = QuietTLSServer(("127.0.0.1", 0), HTTPSHandler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(ROOT / "tests" / "tls_cert.pem"), str(ROOT / "tests" / "tls_key.pem"))
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"https://127.0.0.1:{server.server_address[1]}/"
        try:
            fallback_report = AuditEngine(ScanConfig(
                target=base, max_pages=2, max_requests=30, delay=0.0, timeout=5.0,
                scan_paths=False, cors_probe=False,
            )).run()
            self.assertEqual(fallback_report.fatal_error, "")
            fallback_ids = {f.rule_id for f in fallback_report.findings}
            self.assertIn("SEC-TLS-CERT", fallback_ids)
            self.assertGreaterEqual(fallback_report.pages_scanned, 1)
            self.assertTrue(fallback_report.meta.get("tls_fallback_used"))
            self.assertTrue(any("自动切换为不校验证书" in note for note in fallback_report.notes))

            strict_report = AuditEngine(ScanConfig(
                target=base, max_pages=2, max_requests=10, delay=0.0, timeout=5.0,
                strict_tls=True, scan_paths=False, cors_probe=False,
            )).run()
            self.assertEqual(strict_report.fatal_error, "")
            strict_ids = {f.rule_id for f in strict_report.findings}
            self.assertIn("SEC-TLS-CERT", strict_ids)
            self.assertEqual(strict_report.pages_scanned, 0)

            insecure_report = AuditEngine(ScanConfig(
                target=base, max_pages=2, max_requests=20, delay=0.0, timeout=5.0,
                insecure=True, scan_paths=False, cors_probe=False,
            )).run()
            self.assertEqual(insecure_report.fatal_error, "")
            insecure_ids = {f.rule_id for f in insecure_report.findings}
            self.assertNotIn("SEC-TLS-CERT", insecure_ids)
            self.assertGreaterEqual(insecure_report.pages_scanned, 1)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
