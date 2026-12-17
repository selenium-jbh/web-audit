#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Web Audit 命令行入口。

用法示例：
    python web_audit.py https://example.com
    python web_audit.py https://example.com --active
    python web_audit.py --har demo.har
"""
from __future__ import annotations

import argparse
import getpass
import os
import sys
import webbrowser

from audit_core import (
    APP_NAME,
    DEFAULT_OUT_DIR,
    SEVERITIES,
    SEVERITY_LABEL,
    VERSION,
    AuditReport,
    ScanConfig,
    compact,
)
from audit_engine import AuditEngine
from audit_report import save_reports, severity_counts

ANSI = {
    "critical": "\033[1;95m",
    "high": "\033[1;91m",
    "medium": "\033[1;93m",
    "low": "\033[1;94m",
    "info": "\033[1;90m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "reset": "\033[0m",
}


def _paint(text: str, code: str, enabled: bool) -> str:
    if not enabled:
        return text
    return f"{code}{text}\033[0m"


def parse_header_args(items: list[str] | None) -> dict[str, str]:
    headers: dict[str, str] = {}
    for item in items or []:
        if ":" in item:
            name, value = item.split(":", 1)
            name = name.strip()
            if name:
                headers[name] = value.strip()
    return headers


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="web_audit.py",
        description=(
            f"{APP_NAME} {VERSION} — 本地 Web 安全体检工具。默认只读扫描：仅使用 GET 请求与一次 OPTIONS 方法探测，"
            "定位风险位置、说明危害并给出修复建议；提供 --username 与密码后会先提交一次登录表单。"
        ),
        epilog=(
            "示例：\n"
            "  python web_audit.py https://example.com\n"
            "  python web_audit.py https://example.com --login-url https://example.com/login --username alice --password-stdin\n"
            "  python web_audit.py https://example.com --active --cookie \"SESSION=...\"\n"
            "  python web_audit.py --har browser-export.har\n"
            "  python web_audit.py https://example.com --open --out reports\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("target", nargs="?", help="目标网址（例如 https://example.com）")
    parser.add_argument("--har", metavar="FILE", help="离线分析浏览器导出的 HAR 文件（全程不访问网络）")
    parser.add_argument("--active", action="store_true",
                        help="启用低影响主动探测（编码回显 / 数据库报错回显 / 开放重定向）")
    parser.add_argument("--cookie", default="", help="附加 Cookie 请求头，用于扫描需要登录的页面")
    parser.add_argument("--login-url", default="", metavar="URL",
                        help="账号登录页地址；留空时尝试使用扫描入口页上的密码表单")
    parser.add_argument("--username", default="", help="登录用户名/邮箱")
    parser.add_argument("--password", default=None,
                        help="登录密码（建议改用 --password-stdin 或交互输入，避免密码留在命令历史/进程参数中）")
    parser.add_argument("--password-stdin", action="store_true", help="从标准输入读取登录密码")
    parser.add_argument("--username-field", default="", help="用户名输入框的 name（默认自动识别）")
    parser.add_argument("--password-field", default="", help="密码输入框的 name（默认自动识别）")
    parser.add_argument("--login-success-text", default="", metavar="TEXT",
                        help="登录后响应中应出现的成功标志文本（默认用“不再包含密码表单”判断成功）")
    parser.add_argument("--login-field", action="append", default=[], metavar="NAME=VALUE",
                        help="附加登录表单字段，可重复使用")
    parser.add_argument("--header", action="append", default=[], metavar="'Name: Value'",
                        help="附加请求头，可重复使用")
    parser.add_argument("--proxy", default=None, help="HTTP(S) 代理，例如 http://127.0.0.1:8080")
    parser.add_argument("--insecure", action="store_true",
                        help="从一开始忽略 TLS 证书校验（自签名测试环境；不报告证书问题）")
    parser.add_argument("--strict-tls", action="store_true",
                        help="TLS 证书校验失败时停止扫描，不自动降级继续（默认会自动忽略证书错误并继续）")
    parser.add_argument("--subdomains", action="store_true", help="允许抓取同一根域名下的子域名")
    parser.add_argument("--max-pages", type=int, default=50, help="最多抓取的 HTML 页面数（默认 50）")
    parser.add_argument("--max-depth", type=int, default=2, help="链接抓取深度（默认 2）")
    parser.add_argument("--max-requests", type=int, default=600, help="最大请求数（默认 600）")
    parser.add_argument("--max-css", type=int, default=8, help="最多抓取的 CSS 文件数（默认 8）")
    parser.add_argument("--delay", type=float, default=0.2, help="请求间隔秒数（默认 0.2）")
    parser.add_argument("--timeout", type=float, default=10.0, help="单次请求超时秒数（默认 10）")
    parser.add_argument("--no-paths", action="store_true", help="跳过常见敏感文件探测")
    parser.add_argument("--no-cors", action="store_true", help="跳过 CORS 配置探测")
    parser.add_argument("--out", default=str(DEFAULT_OUT_DIR), metavar="DIR", help="报告输出目录")
    parser.add_argument("--open", action="store_true", help="扫描完成后用默认浏览器打开 HTML 报告")
    parser.add_argument("--no-color", action="store_true", help="关闭终端颜色")
    parser.add_argument("--quiet", action="store_true", help="不显示扫描进度")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    return parser


def print_report(report: AuditReport, use_color: bool = True) -> None:
    counts = severity_counts(report)
    line = "═" * 66
    paint = lambda text, code: _paint(text, code, use_color)

    print()
    print(paint(line, ANSI["dim"]))
    print(paint(f" {APP_NAME} · Web 安全体检报告", ANSI["bold"]))
    print(f" 目标: {report.final_url or report.target}")
    if report.target.startswith("HAR:"):
        print(f" 来源: {report.target}")
    mode = "离线 HAR 分析" if report.mode == "har" else (
        "在线扫描（含低影响主动探测）" if report.meta.get("active_probe") else "在线扫描（被动只读）"
    )
    print(f" 模式: {mode}    页面: {report.pages_scanned}    请求: {report.requests}    耗时: {report.duration_seconds} 秒")
    print(f" 时间: {report.started_at}    风险评分: {report.score}/100（{report.grade}）")
    count_text = "  ".join(
        paint(f"{SEVERITY_LABEL[s]} {counts[s]}", ANSI[s]) for s in SEVERITIES
    )
    print(" 发现: " + count_text)
    print(paint(line, ANSI["dim"]))

    if not report.findings:
        print(" 自动检测未发现可确认的问题。自动扫描覆盖范围有限，建议结合人工复核。")
    for finding in report.findings:
        sev = finding.severity if finding.severity in ANSI else "info"
        print(paint(f"[{SEVERITY_LABEL[sev]}] {finding.title}", ANSI[sev]))
        print(f"  编号: {finding.rule_id}    类别: {finding.category}    置信度: {finding.confidence}")
        print(f"  位置: {finding.location}")
        if finding.evidence:
            print("  证据: " + compact(finding.evidence.replace("\n", " / "), 380))
        print(f"  危害: {compact(finding.impact, 400)}")
        print(f"  修复: {compact(finding.remediation, 400)}")
        print()

    if report.errors:
        print(paint("扫描过程中的错误 / 未完成项：", ANSI["medium"]))
        for item in report.errors:
            print("  - " + item)
    if report.notes:
        print(paint("说明：", ANSI["dim"]))
        for item in report.notes:
            print("  · " + item)
    print()


def _configure_output() -> None:
    """被重定向/管道时使用 UTF-8，避免中文输出因代码页不一致而乱码。"""
    for stream in (sys.stdout, sys.stderr):
        try:
            if not stream.isatty() and hasattr(stream, "reconfigure"):
                stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def main(argv: list[str] | None = None) -> int:
    _configure_output()
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.target and not args.har:
        parser.error("需要提供目标网址，或使用 --har FILE 进行离线分析。")
    if args.target and args.har:
        print("同时提供了网址与 --har，将仅执行离线 HAR 分析。", file=sys.stderr)

    login_username = args.username or ""
    login_password = args.password
    if args.password_stdin:
        if login_password is not None:
            parser.error("--password 与 --password-stdin 请只使用一个。")
        login_password = sys.stdin.readline().rstrip("\r\n")
    login_fields: dict[str, str] = {}
    for item in args.login_field or []:
        if "=" not in item or not item.split("=", 1)[0].strip():
            parser.error("--login-field 需要使用 NAME=VALUE 格式。")
        key, value = item.split("=", 1)
        login_fields[key.strip()] = value
    login_requested = bool(login_username or login_password or args.login_url or login_fields)
    if login_requested:
        if not login_username:
            parser.error("使用账号登录时需要提供 --username。")
        if login_password is None:
            if sys.stdin.isatty():
                login_password = getpass.getpass("登录密码（不回显）：")
            else:
                parser.error("请通过 --password 或 --password-stdin 提供登录密码。")
        if not login_password:
            parser.error("登录密码为空，请重新提供。")

    use_color = (not args.no_color) and sys.stdout.isatty() and not os.environ.get("NO_COLOR")
    if use_color and os.name == "nt":
        os.system("")

    cfg = ScanConfig(
        target=args.target or "",
        har=args.har,
        max_pages=max(1, args.max_pages),
        max_depth=max(0, args.max_depth),
        max_requests=max(1, args.max_requests),
        max_css=max(0, args.max_css),
        delay=max(0.0, args.delay),
        timeout=max(1.0, args.timeout),
        cookie=args.cookie or "",
        extra_headers=parse_header_args(args.header),
        login_url=args.login_url or "",
        login_username=login_username,
        login_password=login_password or "",
        login_username_field=args.username_field or "",
        login_password_field=args.password_field or "",
        login_success_text=args.login_success_text or "",
        login_extra_fields=login_fields,
        proxy=args.proxy,
        insecure=args.insecure,
        strict_tls=args.strict_tls,
        active=args.active,
        subdomains=args.subdomains,
        scan_paths=not args.no_paths,
        cors_probe=not args.no_cors,
        out_dir=args.out,
        progress=None if args.quiet else (lambda message: print("  · " + message, flush=True)),
    )

    engine = AuditEngine(cfg)
    report = engine.run()
    if report.fatal_error:
        print(_paint("扫描未能完成：" + report.fatal_error, ANSI["critical"], use_color), file=sys.stderr)
        return 2

    print_report(report, use_color)
    paths = save_reports(report, cfg.out_dir)
    print("报告已保存：")
    print(f"  HTML: {paths['html'].resolve()}")
    print(f"  JSON: {paths['json'].resolve()}")
    if args.open:
        try:
            webbrowser.open(paths["html"].resolve().as_uri())
        except Exception as exc:
            print(f"打开浏览器失败：{exc}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
