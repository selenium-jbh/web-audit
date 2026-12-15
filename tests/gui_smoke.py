#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""GUI 冒烟测试：驱动在线扫描与离线 HAR 分析各一次。

需要本机有可用的图形显示环境；请先启动 demo/demo_server.py（默认 8765 端口）。
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import web_audit_gui as gui  # noqa: E402


def pump(app, predicate, timeout: float = 120.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        app.update()
        if predicate():
            return True
        time.sleep(0.02)
    return False


def main() -> int:
    app = gui.AuditApp()
    app.withdraw()
    app.auto_open_var.set(False)
    try:
        app.url_var.set("http://127.0.0.1:8765/member/")
        app.login_url_var.set("http://127.0.0.1:8765/member-login.html")
        app.username_var.set("demo@example.invalid")
        app.password_var.set("demo-pass-123")
        app.active_var.set(False)
        app.delay_var.set("0")
        app.max_pages_var.set("10")
        app.max_req_var.set("200")
        app._start_live()
        ok = pump(app, lambda: (not app._busy) and app._last_result is not None)
        print("live_gui:", ok, app._last_result, app._last_html)
        if not ok or app._last_result != "ok" or app._last_html is None or not app._last_html.exists():
            print(app.log_text.get("1.0", "end"))
            return 1
        html = app._last_html.read_text(encoding="utf-8")
        if "member/profile.html" not in html:
            print("login flow did not reach member/profile.html")
            print(app.log_text.get("1.0", "end"))
            return 1

        app.har_var.set(str(ROOT / "demo" / "synthetic.har"))
        app._start_har()
        ok = pump(app, lambda: (not app._busy) and app._last_result is not None)
        print("har_gui:", ok, app._last_result, app._last_html)
        if not ok or app._last_result != "ok" or app._last_html is None or not app._last_html.exists():
            print(app.log_text.get("1.0", "end"))
            return 1
        print("GUI smoke OK")
        return 0
    finally:
        app.destroy()


if __name__ == "__main__":
    raise SystemExit(main())
