#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Web Audit 图形界面（tkinter，无第三方依赖）。

打开后可选择：
  · 在线体检：输入网址，在本机执行只读扫描并生成 HTML 报告；
  · 离线 HAR 分析：读取浏览器导出的 HAR 文件，全程不访问网络。
"""
from __future__ import annotations

import os
import queue
import re
import sys
import threading
import webbrowser
from pathlib import Path

import tkinter as tk
from tkinter import filedialog, font as tkfont, messagebox, ttk

from audit_core import APP_NAME, DEFAULT_OUT_DIR, VERSION, ScanConfig
from audit_engine import AuditEngine
from audit_report import save_reports, severity_counts

BG = "#f2f5fa"
CARD = "#ffffff"
INK = "#0f172a"
MUTED = "#64748b"
ACCENT = "#2563eb"
ACCENT_DARK = "#1d4ed8"
BORDER = "#dbe3ef"
HEADER_BG = "#0f172a"
LOG_BG = "#0b1220"


def _pick_family(root: tk.Misc, candidates: list[str]) -> str:
    try:
        available = set(tkfont.families(root))
    except Exception:
        available = set()
    for name in candidates:
        if name in available:
            return name
    try:
        return tkfont.nametofont("TkDefaultFont").actual("family")
    except Exception:
        return "TkDefaultFont"


class AuditApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(f"{APP_NAME} {VERSION} · 本地 Web 安全体检")
        self.geometry("1040x880")
        self.minsize(920, 760)
        self.configure(bg=BG)

        ui_family = _pick_family(self, [
            "Microsoft YaHei UI", "Microsoft YaHei", "PingFang SC", "Noto Sans CJK SC",
            "Source Han Sans SC", "Segoe UI", "Helvetica",
        ])
        mono_family = _pick_family(self, [
            "Consolas", "Cascadia Mono", "Menlo", "DejaVu Sans Mono", "Courier New",
        ])
        self.ui_font = tkfont.Font(family=ui_family, size=10)
        self.small_font = tkfont.Font(family=ui_family, size=9)
        self.bold_font = tkfont.Font(family=ui_family, size=10, weight="bold")
        self.title_font = tkfont.Font(family=ui_family, size=18, weight="bold")
        self.entry_font = tkfont.Font(family=ui_family, size=11)
        self.mono_font = tkfont.Font(family=mono_family, size=10)

        self._busy = False
        self._cancelled = False
        self._last_result: str | None = None
        self._last_html: Path | None = None
        self._cancel_event: threading.Event | None = None
        self._queue: queue.Queue = queue.Queue()
        self._out_dir = str(DEFAULT_OUT_DIR)

        self._setup_style()
        self._build_header()
        self._build_tabs()
        self._build_log()
        self._build_bottom()
        self._append_log("Web Audit 已就绪。输入网址后点击“开始体检”，扫描在本机执行。", "ok")
        self._append_log(
            "默认只读：仅使用 GET 请求与一次 OPTIONS 方法探测；填写“账号登录”后会在扫描前提交一次登录表单。"
            "勾选“低影响主动探测”后额外进行编码回显、数据库报错回显与开放重定向的低影响探测。",
            "dim",
        )
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.after(120, self._poll_queue)

    # ------------------------------------------------------------------ 样式
    def _setup_style(self) -> None:
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure(".", font=self.ui_font)
        style.configure("TFrame", background=BG)
        style.configure("Card.TFrame", background=CARD)
        style.configure("TLabel", background=BG, foreground=INK)
        style.configure("TEntry", padding=5, fieldbackground="#ffffff", foreground=INK)
        style.configure("TSpinbox", padding=3, fieldbackground="#ffffff", foreground=INK, arrowsize=12)
        style.configure("TNotebook", background=BG, borderwidth=0, tabmargins=(0, 0, 0, 0))
        style.configure("TNotebook.Tab", padding=(16, 8), font=self.ui_font)
        style.map(
            "TNotebook.Tab",
            background=[("selected", CARD), ("!selected", "#e5ebf5")],
            foreground=[("selected", INK), ("!selected", MUTED)],
        )
        style.configure("TCheckbutton", background=BG, foreground=INK)
        style.map("TCheckbutton", background=[("active", BG)])
        style.configure("Card.TCheckbutton", background=CARD, foreground=INK)
        style.map("Card.TCheckbutton", background=[("active", CARD)])
        style.configure("Horizontal.TProgressbar", troughcolor="#dbe3ef", background=ACCENT, thickness=8)

    def _primary_button(self, parent: tk.Misc, text: str, command) -> tk.Button:
        return tk.Button(
            parent, text=text, command=command, bg=ACCENT, fg="#ffffff",
            activebackground=ACCENT_DARK, activeforeground="#ffffff",
            disabledforeground="#c7d2fe", relief="flat", bd=0, padx=18, pady=7,
            font=self.bold_font, cursor="hand2", highlightthickness=0,
        )

    def _ghost_button(self, parent: tk.Misc, text: str, command) -> tk.Button:
        return tk.Button(
            parent, text=text, command=command, bg="#e7eef9", fg=INK,
            activebackground="#d7e3f6", activeforeground=INK,
            disabledforeground="#a3aec0", relief="flat", bd=0, padx=14, pady=6,
            font=self.ui_font, cursor="hand2", highlightthickness=0,
        )

    # ------------------------------------------------------------------ 界面
    def _build_header(self) -> None:
        header = tk.Frame(self, bg=HEADER_BG)
        header.pack(fill="x")
        left = tk.Frame(header, bg=HEADER_BG)
        left.pack(side="left", padx=22, pady=14)
        tk.Label(
            left, text="◈  Web Audit · 本地 Web 安全体检", bg=HEADER_BG, fg="#ffffff",
            font=self.title_font,
        ).pack(anchor="w")
        tk.Label(
            left, text="只读扫描 · 定位位置 · 说明危害 · 给出修复建议 · 数据全部留在本机",
            bg=HEADER_BG, fg="#bfdbfe", font=self.small_font,
        ).pack(anchor="w", pady=(2, 0))
        tk.Label(
            header, text=f"v{VERSION}", bg=HEADER_BG, fg="#93c5fd", font=self.small_font,
        ).pack(side="right", padx=22)

    def _build_tabs(self) -> None:
        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="x", padx=18, pady=(14, 0))
        online_tab = tk.Frame(self.notebook, bg=CARD)
        har_tab = tk.Frame(self.notebook, bg=CARD)
        self.notebook.add(online_tab, text=" 在线体检 ")
        self.notebook.add(har_tab, text=" 离线 HAR 分析 ")
        self._build_online_tab(online_tab)
        self._build_har_tab(har_tab)

    def _make_spin(self, parent: tk.Misc, label: str, var: tk.StringVar,
                   start, end, increment, width: int = 6) -> None:
        box = tk.Frame(parent, bg=CARD)
        box.pack(side="left", padx=(0, 18))
        tk.Label(box, text=label, bg=CARD, fg=MUTED, font=self.small_font).pack(anchor="w")
        ttk.Spinbox(
            box, from_=start, to=end, increment=increment, textvariable=var,
            width=width, font=self.ui_font, justify="center",
        ).pack(pady=(2, 0))

    def _build_online_tab(self, tab: tk.Frame) -> None:
        inner = tk.Frame(tab, bg=CARD)
        inner.pack(fill="x", padx=18, pady=(14, 12))
        inner.columnconfigure(0, weight=1)

        tk.Label(inner, text="目标网址", bg=CARD, fg=INK, font=self.bold_font).grid(
            row=0, column=0, sticky="w"
        )
        self.url_var = tk.StringVar(value="")
        self.url_entry = ttk.Entry(inner, textvariable=self.url_var, font=self.entry_font)
        self.url_entry.grid(row=1, column=0, sticky="ew", pady=(5, 2))
        self.url_entry.bind("<Return>", lambda _event: self._start_live())
        tk.Label(
            inner,
            text="例如 https://example.com 或 http://127.0.0.1:8080/；省略协议时默认按 https 处理",
            bg=CARD, fg=MUTED, font=self.small_font,
        ).grid(row=2, column=0, sticky="w")

        options = tk.Frame(inner, bg=CARD)
        options.grid(row=3, column=0, sticky="ew", pady=(10, 4))
        self.max_pages_var = tk.StringVar(value="50")
        self.depth_var = tk.StringVar(value="2")
        self.max_req_var = tk.StringVar(value="600")
        self.delay_var = tk.StringVar(value="0.2")
        self._make_spin(options, "最大页面数", self.max_pages_var, 1, 500, 1)
        self._make_spin(options, "抓取深度", self.depth_var, 0, 6, 1)
        self._make_spin(options, "最大请求数", self.max_req_var, 20, 5000, 20, width=7)
        self._make_spin(options, "请求间隔（秒）", self.delay_var, 0, 10, 0.1, width=6)

        checks = tk.Frame(inner, bg=CARD)
        checks.grid(row=4, column=0, sticky="ew", pady=(4, 2))
        self.active_var = tk.BooleanVar(value=False)
        self.insecure_var = tk.BooleanVar(value=False)
        self.subdomains_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            checks, text="低影响主动探测（回显 / 开放重定向 / 错误回显）", variable=self.active_var,
            style="Card.TCheckbutton",
        ).pack(side="left", padx=(0, 16))
        ttk.Checkbutton(
            checks, text="忽略 TLS 证书错误（自签名测试环境）", variable=self.insecure_var,
            style="Card.TCheckbutton",
        ).pack(side="left", padx=(0, 16))
        ttk.Checkbutton(
            checks, text="包含同根域名的子域名", variable=self.subdomains_var,
            style="Card.TCheckbutton",
        ).pack(side="left")

        tk.Label(
            inner, text="Cookie（可选，扫描需要登录的页面时填写）", bg=CARD, fg=MUTED,
            font=self.small_font,
        ).grid(row=5, column=0, sticky="w", pady=(10, 2))
        self.cookie_var = tk.StringVar(value="")
        ttk.Entry(inner, textvariable=self.cookie_var, font=self.ui_font).grid(
            row=6, column=0, sticky="ew"
        )

        tk.Label(
            inner, text="附加请求头（可选，多个用分号分隔，例如 Authorization: Bearer xxx）",
            bg=CARD, fg=MUTED, font=self.small_font,
        ).grid(row=7, column=0, sticky="w", pady=(8, 2))
        self.headers_var = tk.StringVar(value="")
        ttk.Entry(inner, textvariable=self.headers_var, font=self.ui_font).grid(
            row=8, column=0, sticky="ew"
        )

        tk.Label(
            inner, text="账号登录（可选；填写用户名和密码后，扫描前会自动提交普通 HTML 登录表单）",
            bg=CARD, fg=MUTED, font=self.small_font,
        ).grid(row=9, column=0, sticky="w", pady=(10, 2))
        login_row = tk.Frame(inner, bg=CARD)
        login_row.grid(row=10, column=0, sticky="ew")
        login_row.columnconfigure(0, weight=2)
        login_row.columnconfigure(1, weight=1)
        login_row.columnconfigure(2, weight=1)
        self.login_url_var = tk.StringVar(value="")
        self.username_var = tk.StringVar(value="")
        self.password_var = tk.StringVar(value="")
        login_fields = [
            ("登录页地址（留空使用目标首页）", self.login_url_var, False),
            ("用户名", self.username_var, False),
            ("密码", self.password_var, True),
        ]
        for idx, (label_text, var, is_password) in enumerate(login_fields):
            col = tk.Frame(login_row, bg=CARD)
            col.grid(row=0, column=idx, sticky="ew", padx=(0, 10 if idx < 2 else 0))
            tk.Label(col, text=label_text, bg=CARD, fg=MUTED, font=self.small_font).pack(anchor="w")
            entry = ttk.Entry(
                col, textvariable=var, font=self.ui_font, show="*" if is_password else "",
            )
            entry.pack(fill="x", pady=(2, 0))
        tk.Label(
            inner,
            text="仅用于普通 HTML 表单（自动识别字段并携带隐藏 CSRF 字段）；扫码、验证码、SSO 登录请改用 Cookie、请求头或 HAR。",
            bg=CARD, fg=MUTED, font=self.small_font,
        ).grid(row=11, column=0, sticky="w", pady=(4, 0))

        actions = tk.Frame(inner, bg=CARD)
        actions.grid(row=12, column=0, sticky="ew", pady=(12, 0))
        self.start_online_btn = self._primary_button(actions, "开始体检", self._start_live)
        self.start_online_btn.pack(side="left")
        tk.Label(
            actions, text="默认只读；启用账号登录时仅提交登录表单；报告完全保存在本机",
            bg=CARD, fg=MUTED, font=self.small_font,
        ).pack(side="right")

    def _build_har_tab(self, tab: tk.Frame) -> None:
        inner = tk.Frame(tab, bg=CARD)
        inner.pack(fill="x", padx=18, pady=(14, 12))
        inner.columnconfigure(0, weight=1)
        tk.Label(inner, text="分析浏览器录制的 HAR 文件（完全离线）", bg=CARD, fg=INK, font=self.bold_font).grid(
            row=0, column=0, sticky="w"
        )
        tk.Label(
            inner,
            text="使用浏览器开发者工具（F12 → Network）录制页面后，右键选择 “Save all as HAR”（或 “Export HAR”）。\n"
                 "导出的 .har 文件会完全在本机分析，不发起任何网络请求；请确保导出时勾选了响应正文（Response content）。",
            bg=CARD, fg=MUTED, font=self.small_font, justify="left",
        ).grid(row=1, column=0, sticky="w", pady=(4, 10))
        file_row = tk.Frame(inner, bg=CARD)
        file_row.grid(row=2, column=0, sticky="ew")
        self.har_var = tk.StringVar(value="")
        ttk.Entry(file_row, textvariable=self.har_var, font=self.ui_font).pack(
            side="left", fill="x", expand=True
        )
        self.har_browse_btn = self._ghost_button(file_row, "选择文件…", self._browse_har)
        self.har_browse_btn.pack(side="left", padx=(8, 0))
        actions = tk.Frame(inner, bg=CARD)
        actions.grid(row=3, column=0, sticky="ew", pady=(14, 0))
        self.start_har_btn = self._primary_button(actions, "开始离线分析", self._start_har)
        self.start_har_btn.pack(side="left")
        tk.Label(
            actions, text="离线模式不会执行 CORS、敏感文件、TLS、Source Map 可访问性等在线探测",
            bg=CARD, fg=MUTED, font=self.small_font,
        ).pack(side="right")

    def _build_log(self) -> None:
        header = tk.Frame(self, bg=BG)
        header.pack(fill="x", padx=18, pady=(10, 4))
        tk.Label(header, text="扫描日志", bg=BG, fg=INK, font=self.bold_font).pack(side="left")
        self.status_var = tk.StringVar(value="就绪")
        tk.Label(header, textvariable=self.status_var, bg=BG, fg=MUTED, font=self.small_font).pack(side="right")

        log_frame = tk.Frame(self, bg=LOG_BG)
        log_frame.pack(fill="both", expand=True, padx=18, pady=(0, 8))
        self.log_text = tk.Text(
            log_frame, bg=LOG_BG, fg="#dbe4f0", insertbackground="#ffffff", relief="flat",
            wrap="word", font=self.mono_font, padx=12, pady=10, state="disabled", height=14,
            selectbackground="#1e3a5f",
        )
        scroll = ttk.Scrollbar(log_frame, orient="vertical", command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.log_text.pack(side="left", fill="both", expand=True)
        self.log_text.tag_configure("ok", foreground="#86efac")
        self.log_text.tag_configure("err", foreground="#fca5a5")
        self.log_text.tag_configure("warn", foreground="#fcd34d")
        self.log_text.tag_configure("head", foreground="#93c5fd")
        self.log_text.tag_configure("dim", foreground="#94a3b8")

    def _build_bottom(self) -> None:
        bottom = tk.Frame(self, bg=BG)
        bottom.pack(fill="x", padx=18, pady=(0, 12))
        self.progress = ttk.Progressbar(bottom, mode="indeterminate", length=170)
        self.progress.pack(side="left")
        self.auto_open_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            bottom, text="完成后自动打开报告", variable=self.auto_open_var,
        ).pack(side="left", padx=(12, 0))
        self.open_button = self._ghost_button(bottom, "打开上次报告", self._open_report)
        self.open_button.configure(state="disabled")
        self.open_button.pack(side="right")
        self.stop_btn = self._ghost_button(bottom, "停止扫描", self._stop_scan)
        self.stop_btn.configure(state="disabled")
        self.stop_btn.pack(side="right", padx=(0, 8))

    # ------------------------------------------------------------------ 日志与状态
    def _append_log(self, text: str, tag: str | None = None) -> None:
        if not str(text).endswith("\n"):
            text = str(text) + "\n"
        self.log_text.configure(state="normal")
        self.log_text.insert("end", text, (tag,) if tag else ())
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _poll_queue(self) -> None:
        try:
            while True:
                msg = self._queue.get_nowait()
                kind = msg[0]
                if kind == "log":
                    self._append_log("  · " + str(msg[1]), "dim")
                elif kind == "head":
                    self._append_log(str(msg[1]), "head")
                elif kind == "ok":
                    self._append_log(str(msg[1]), "ok")
                elif kind == "warn":
                    self._append_log(str(msg[1]), "warn")
                elif kind == "error":
                    self._last_result = "error"
                    self._append_log("错误：" + str(msg[1]), "err")
                    messagebox.showerror("扫描失败", str(msg[1]))
                elif kind == "report":
                    self._handle_report(msg[1], msg[2])
                elif kind == "finished":
                    self._finish_ui()
        except queue.Empty:
            pass
        self.after(120, self._poll_queue)

    def _set_busy_ui(self, busy: bool) -> None:
        state = "disabled" if busy else "normal"
        self.start_online_btn.configure(state=state)
        self.start_har_btn.configure(state=state)
        self.stop_btn.configure(state="normal" if busy else "disabled")
        if busy:
            self.progress.start(12)
        else:
            self.progress.stop()

    def _begin_worker(self, cfg: ScanConfig, title: str) -> None:
        if self._busy:
            return
        self._busy = True
        self._cancelled = False
        self._last_result = None
        self._cancel_event = threading.Event()
        cfg.cancel_event = self._cancel_event
        self._set_busy_ui(True)
        self.status_var.set("扫描中…")
        self._append_log("")
        self._append_log("▶ " + title, "head")
        thread = threading.Thread(target=self._worker, args=(cfg,), daemon=True)
        thread.start()

    def _worker(self, cfg: ScanConfig) -> None:
        try:
            report = AuditEngine(cfg).run()
            if report.fatal_error:
                self._queue.put(("error", report.fatal_error))
                return
            paths = save_reports(report, cfg.out_dir)
            self._queue.put(("report", report, paths))
        except Exception as exc:  # 兜底，保证界面不会卡在“扫描中”
            self._queue.put(("error", f"{type(exc).__name__}: {exc}"))
        finally:
            self._queue.put(("finished",))

    def _handle_report(self, report, paths: dict) -> None:
        self._last_html = Path(paths["html"])
        self.open_button.configure(state="normal")
        counts = severity_counts(report)
        cancelled = self._cancelled
        self._last_result = "cancelled" if cancelled else "ok"
        self._append_log("")
        if cancelled:
            self._append_log("扫描已停止，已保存已收集到的部分结果。", "warn")
        self._append_log(
            f"扫描完成 · 风险评分 {report.score}/100（{report.grade}） · "
            f"页面 {report.pages_scanned} · 请求 {report.requests}",
            "head",
        )
        self._append_log(
            "发现：严重 {critical} · 高危 {high} · 中危 {medium} · 低危 {low} · 提示 {info}".format(**counts),
            "ok" if report.findings else "ok",
        )
        self._append_log(f"HTML 报告：{paths['html']}", "ok")
        self._append_log(f"JSON 报告：{paths['json']}", "dim")
        if report.errors:
            self._append_log(
                f"扫描过程中有 {len(report.errors)} 条错误/未完成项，详见报告中的说明或日志。", "warn"
            )
        if self.auto_open_var.get():
            self._open_report(silent=True)

    def _finish_ui(self) -> None:
        self._busy = False
        self._set_busy_ui(False)
        if self._last_result == "ok":
            self.status_var.set("扫描完成 · 报告已保存" + ("并打开" if self.auto_open_var.get() else ""))
        elif self._last_result == "cancelled":
            self.status_var.set("扫描已停止 · 已保存部分结果")
        elif self._last_result == "error":
            self.status_var.set("扫描失败 · 请查看日志")
        else:
            self.status_var.set("就绪")

    # ------------------------------------------------------------------ 动作
    def _parse_headers(self, raw: str) -> dict[str, str]:
        headers: dict[str, str] = {}
        for item in re.split(r"[;\n]", raw or ""):
            if ":" in item:
                name, value = item.split(":", 1)
                name = name.strip()
                if name:
                    headers[name] = value.strip()
        return headers

    def _start_live(self) -> None:
        if self._busy:
            return
        url = self.url_var.get().strip()
        if not url:
            messagebox.showwarning("需要目标网址", "请输入要体检的网址，例如 https://example.com")
            return
        try:
            max_pages = max(1, int(self.max_pages_var.get()))
            max_depth = max(0, int(self.depth_var.get()))
            max_requests = max(1, int(self.max_req_var.get()))
            delay = max(0.0, float(self.delay_var.get()))
        except ValueError:
            messagebox.showwarning("参数格式有误", "最大页面数、深度、最大请求数需为整数，请求间隔需为数字。")
            return
        login_url = self.login_url_var.get().strip()
        username = self.username_var.get().strip()
        password = self.password_var.get()
        if login_url and not (username and password):
            messagebox.showwarning(
                "账号登录信息不完整",
                "填写了登录页地址时，需要同时填写用户名和密码；如果不使用账号登录，请清空登录页地址。",
            )
            return
        if bool(username) != bool(password):
            messagebox.showwarning("账号登录信息不完整", "账号登录需要同时填写用户名和密码。")
            return
        cfg = ScanConfig(
            target=url,
            max_pages=max_pages,
            max_depth=max_depth,
            max_requests=max_requests,
            delay=delay,
            timeout=10.0,
            cookie=self.cookie_var.get().strip(),
            extra_headers=self._parse_headers(self.headers_var.get()),
            login_url=login_url,
            login_username=username,
            login_password=password,
            insecure=bool(self.insecure_var.get()),
            active=bool(self.active_var.get()),
            subdomains=bool(self.subdomains_var.get()),
            out_dir=self._out_dir,
            progress=lambda message: self._queue.put(("log", message)),
        )
        mode = "含低影响主动探测" if cfg.active else "被动只读"
        self._begin_worker(cfg, f"在线体检：{url}（{mode}）")

    def _browse_har(self) -> None:
        initialdir = str(Path(self.har_var.get()).expanduser().parent) if self.har_var.get().strip() else str(Path.cwd())
        if not Path(initialdir).is_dir():
            initialdir = str(Path.cwd())
        path = filedialog.askopenfilename(
            title="选择 HAR 文件",
            initialdir=initialdir,
            filetypes=[("HAR 文件", "*.har"), ("所有文件", "*.*")],
        )
        if path:
            self.har_var.set(path)

    def _start_har(self) -> None:
        if self._busy:
            return
        path = self.har_var.get().strip()
        if not path:
            messagebox.showwarning("需要 HAR 文件", "请选择一个由浏览器导出的 .har 文件。")
            return
        if not Path(path).expanduser().is_file():
            messagebox.showwarning("文件不存在", "找不到所选文件，请重新选择。")
            return
        cfg = ScanConfig(
            har=str(Path(path).expanduser()),
            out_dir=self._out_dir,
            progress=lambda message: self._queue.put(("log", message)),
        )
        self._begin_worker(cfg, f"离线 HAR 分析：{path}")

    def _stop_scan(self) -> None:
        if not self._busy:
            return
        self._cancelled = True
        if self._cancel_event is not None:
            self._cancel_event.set()
        self.stop_btn.configure(state="disabled")
        self.status_var.set("正在停止…（等待当前请求结束）")

    def _open_report(self, silent: bool = False) -> None:
        if self._last_html is not None and self._last_html.exists():
            try:
                webbrowser.open(self._last_html.resolve().as_uri())
            except Exception as exc:
                if not silent:
                    messagebox.showwarning("无法打开报告", f"请手动打开报告文件：\n{self._last_html}\n\n{exc}")
        elif not silent:
            messagebox.showinfo("暂无报告", "完成一次扫描后即可打开报告。")

    def _on_close(self) -> None:
        if self._busy:
            if not messagebox.askyesno("扫描仍在进行", "扫描仍在进行，确定退出吗？"):
                return
            if self._cancel_event is not None:
                self._cancel_event.set()
        self.destroy()


def _enable_dpi_awareness() -> None:
    if os.name != "nt":
        return
    try:
        import ctypes
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        pass


def main() -> int:
    _enable_dpi_awareness()
    try:
        app = AuditApp()
    except tk.TclError as exc:
        print(f"无法启动图形界面：{exc}")
        print("可改用命令行：python web_audit.py https://example.com")
        return 1
    app.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
