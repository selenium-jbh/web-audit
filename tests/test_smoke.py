#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""核心功能的自动化冒烟测试（标准库 unittest，不依赖第三方库）。

运行：
    python tests/test_smoke.py
"""
from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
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
            target=self.base, max_pages=10, max_depth=2, max_requests=200, delay=0.0,
            timeout=5.0, active=True, out_dir=tempfile.gettempdir(),
        )
        kwargs.update(overrides)
        cfg = ScanConfig(**kwargs)
        return AuditEngine(cfg).run(), cfg

    def test_live_scan_detects_expected_findings(self) -> None:
        report, _ = self._live_report()
        self.assertEqual(report.fatal_error, "")
        self.assertEqual(report.errors, [])
        self.assertGreaterEqual(report.pages_scanned, 6)
        self.assertLessEqual(report.requests, 200)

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
            "SEC-PATH-BACKUP-ZIP",
            "SEC-PATH-ACTUATOR-ENV",
            "SEC-OUTDATED-JQUERY",
            "SEC-OUTDATED-BOOTSTRAP",
            "SEC-OUTDATED-LODASH",
            "SEC-EOL-ANGULARJS",
            "SEC-SOURCEMAP",
            "SEC-OPEN-REDIRECT",
            "SEC-REFLECT",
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

    def test_save_reports(self) -> None:
        report, _ = self._live_report(active=False, max_pages=6, max_requests=120)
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
        }
        self.assertTrue(expected <= ids, f"missing rules: {sorted(expected - ids)}")
        # 合成页面的响应头较完整，不应误报这些缺失项
        for rule in ("SEC-CSP-MISSING", "SEC-CLICKJACKING", "SEC-XCTO", "SEC-HSTS-MISSING"):
            self.assertNotIn(rule, ids)
        self.assertNotIn("SEC-NO-HTTPS", ids)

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


if __name__ == "__main__":
    unittest.main(verbosity=2)
