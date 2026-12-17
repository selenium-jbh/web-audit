#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Web Audit 报告生成：自包含 HTML（离线可打开）与 JSON。"""
from __future__ import annotations

import dataclasses
import datetime
import html as _html
import json
import re
from pathlib import Path

from audit_core import (
    APP_NAME,
    DEFAULT_OUT_DIR,
    SEVERITIES,
    SEVERITY_LABEL,
    SEVERITY_RANK,
    VERSION,
    AuditReport,
    host_of,
)

REPORT_CSS = r"""
:root {
  --bg: #f3f5f9; --panel: #ffffff; --ink: #0f172a; --muted: #64748b; --line: #e2e8f0;
  --accent: #2563eb;
  --critical: #991b1b; --critical-bg: #fee2e2;
  --high: #b91c1c; --high-bg: #fee2e2;
  --medium: #b45309; --medium-bg: #fef3c7;
  --low: #0369a1; --low-bg: #e0f2fe;
  --info: #475569; --info-bg: #f1f5f9;
}
* { box-sizing: border-box; }
html { scroll-behavior: smooth; }
body {
  margin: 0; background: var(--bg); color: var(--ink);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Microsoft YaHei", "PingFang SC", "Noto Sans SC", sans-serif;
  font-size: 14px; line-height: 1.65;
}
a { color: var(--accent); text-decoration: none; word-break: break-all; }
a:hover { text-decoration: underline; }
code {
  font-family: Consolas, "SFMono-Regular", Menlo, monospace; font-size: 12.5px;
  background: #f1f5f9; padding: 1px 5px; border-radius: 5px;
}
.wrap { max-width: 1180px; margin: 0 auto; padding: 0 20px; }
.hero {
  background: linear-gradient(135deg, #0f172a 0%, #1e293b 55%, #0b3b66 100%);
  color: #fff; padding: 34px 0 30px;
}
.hero-inner { display: flex; flex-direction: column; gap: 12px; }
.brand-row {
  display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap;
  color: #bfdbfe; font-size: 12.5px;
}
.brand { font-weight: 700; color: #e0f2fe; letter-spacing: .12em; }
.brand .ver { color: #93c5fd; font-weight: 500; margin-left: 6px; letter-spacing: 0; }
.mode-pill {
  background: rgba(255,255,255,.12); border: 1px solid rgba(255,255,255,.2);
  padding: 3px 11px; border-radius: 999px; color: #e0f2fe;
}
.hero h1 { margin: 2px 0 0; font-size: 30px; line-height: 1.2; letter-spacing: -.01em; }
.hero .target {
  font-family: Consolas, "SFMono-Regular", Menlo, monospace; font-size: 14px; word-break: break-all;
}
.hero .target a { color: #93c5fd; }
.hero-meta { display: flex; flex-wrap: wrap; gap: 4px 18px; color: #cbd5e1; font-size: 13px; }
.stats { display: grid; grid-template-columns: minmax(250px, 1.1fr) 2fr; gap: 14px; margin-top: 8px; }
.score-card {
  background: rgba(255,255,255,.07); border: 1px solid rgba(255,255,255,.15);
  border-radius: 14px; padding: 16px 18px; display: flex; align-items: center; gap: 16px;
}
.grade {
  width: 72px; height: 72px; flex: 0 0 auto; border-radius: 16px;
  display: flex; align-items: center; justify-content: center;
  background: rgba(255,255,255,.12); font-size: 38px; font-weight: 800; line-height: 1;
}
.score-num { font-size: 26px; font-weight: 800; line-height: 1.1; }
.score-num span { font-size: 13px; font-weight: 500; color: #cbd5e1; }
.score-label { font-size: 12px; color: #cbd5e1; margin-top: 2px; }
.meter { height: 6px; border-radius: 99px; background: rgba(255,255,255,.14); overflow: hidden; margin-top: 8px; }
.meter span { display: block; height: 100%; border-radius: 99px; background: linear-gradient(90deg, #38bdf8, #34d399); }
.count-grid { display: grid; grid-template-columns: repeat(5, 1fr); gap: 9px; }
.count-card {
  appearance: none; border: 1px solid rgba(255,255,255,.15); border-radius: 12px;
  background: rgba(255,255,255,.07); color: #fff; padding: 9px 11px; text-align: left;
  cursor: pointer; font: inherit; transition: background .15s ease;
}
.count-card:hover { background: rgba(255,255,255,.14); }
.count-card.active { outline: 2px solid #93c5fd; outline-offset: 1px; }
.count-card b { display: block; font-size: 24px; line-height: 1.15; }
.count-card span { font-size: 12px; color: #cbd5e1; }
.count-card.critical { border-top: 3px solid #f87171; }
.count-card.high { border-top: 3px solid #fb7185; }
.count-card.medium { border-top: 3px solid #fbbf24; }
.count-card.low { border-top: 3px solid #38bdf8; }
.count-card.info { border-top: 3px solid #94a3b8; }
main { padding: 22px 0 46px; }
.panel {
  background: var(--panel); border: 1px solid var(--line); border-radius: 16px;
  padding: 20px 22px; margin-top: 18px; box-shadow: 0 1px 2px rgba(15,23,42,.04);
}
.panel h2 { margin: 0 0 10px; font-size: 18px; }
.panel h2 .hint { font-weight: 400; font-size: 13px; color: var(--muted); margin-left: 8px; }
.toolbar { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; margin: 18px 0 8px; }
.chips { display: flex; flex-wrap: wrap; gap: 8px; }
.chip {
  appearance: none; font: inherit; color: var(--ink); cursor: pointer;
  border: 1px solid var(--line); background: #fff; border-radius: 999px; padding: 6px 12px;
}
.chip b { color: var(--muted); font-weight: 700; margin-left: 3px; }
.chip:hover { border-color: #94a3b8; }
.chip.active { background: #0f172a; border-color: #0f172a; color: #fff; }
.chip.active b { color: #cbd5e1; }
.search {
  flex: 1; max-width: 380px; min-width: 230px; font: inherit; color: var(--ink);
  border: 1px solid var(--line); border-radius: 10px; padding: 8px 12px; background: #fff;
}
.search:focus { outline: 2px solid #bfdbfe; border-color: #60a5fa; }
.result-count { color: var(--muted); font-size: 13px; margin: 2px 0 10px; }
.finding {
  --sev: var(--info); --sev-bg: var(--info-bg);
  background: #fff; border: 1px solid var(--line); border-left: 5px solid var(--sev);
  border-radius: 12px; padding: 16px 18px; margin: 12px 0;
  box-shadow: 0 1px 2px rgba(15,23,42,.03);
}
.sev-critical { --sev: var(--critical); --sev-bg: var(--critical-bg); }
.sev-high { --sev: var(--high); --sev-bg: var(--high-bg); }
.sev-medium { --sev: var(--medium); --sev-bg: var(--medium-bg); }
.sev-low { --sev: var(--low); --sev-bg: var(--low-bg); }
.sev-info { --sev: var(--info); --sev-bg: var(--info-bg); }
.f-head { display: flex; align-items: flex-start; gap: 12px; }
.badge {
  flex: 0 0 auto; background: var(--sev-bg); color: var(--sev); font-weight: 700;
  font-size: 12px; border-radius: 999px; padding: 3px 10px; white-space: nowrap; margin-top: 1px;
}
.f-title-wrap { min-width: 0; }
.finding h3 { margin: 0; font-size: 16px; line-height: 1.5; }
.f-sub { margin-top: 3px; color: var(--muted); font-size: 12px; }
.f-sub .dot { margin: 0 5px; color: #cbd5e1; }
.f-body { margin-top: 12px; display: grid; gap: 10px; }
.f-row { display: grid; grid-template-columns: 84px minmax(0, 1fr); gap: 12px; }
.f-row .k { color: var(--muted); font-size: 12.5px; padding-top: 2px; }
.f-row .v { min-width: 0; overflow-wrap: anywhere; }
.mono { font-family: Consolas, "SFMono-Regular", Menlo, monospace; font-size: 12.5px; }
.evidence {
  margin: 0; padding: 10px 12px; background: #f8fafc; border: 1px solid var(--line);
  border-radius: 8px; white-space: pre-wrap; overflow-wrap: anywhere;
  font-family: Consolas, "SFMono-Regular", Menlo, monospace; font-size: 12px; line-height: 1.6;
  max-height: 300px; overflow: auto;
}
.cve-badge { display: inline-block; margin-left: 6px; padding: 0 7px; border-radius: 6px; background: #fef2f2; color: #b91c1c; border: 1px solid #fecaca; font-size: 11.5px; }
.note-box {
  background: #f8fafc; border: 1px dashed var(--line); border-radius: 10px;
  padding: 12px 15px; color: #334155; margin: 10px 0;
}
.notes-list { margin: 6px 0 0; padding-left: 20px; }
.notes-list li { margin: 5px 0; }
.errors { background: #fffbeb; border: 1px solid #fde68a; border-radius: 10px; padding: 12px 16px; margin-top: 12px; }
.errors h3 { margin: 0 0 6px; font-size: 14px; color: #92400e; }
.errors ul { margin: 0; padding-left: 18px; }
.empty {
  display: none; text-align: center; color: var(--muted); background: #fff;
  border: 1px dashed var(--line); border-radius: 12px; padding: 42px 12px;
}
details.urls { margin-top: 14px; }
details.urls summary { cursor: pointer; color: var(--muted); }
.urls ul { columns: 2; column-gap: 24px; margin: 8px 0 0; padding-left: 18px; }
.urls li { break-inside: avoid; margin: 2px 0; font-family: Consolas, "SFMono-Regular", Menlo, monospace; font-size: 12px; word-break: break-all; }
footer { color: var(--muted); text-align: center; font-size: 12px; padding: 0 0 34px; }
@media (max-width: 860px) {
  .stats { grid-template-columns: 1fr; }
  .count-grid { grid-template-columns: repeat(3, 1fr); }
  .hero h1 { font-size: 24px; }
  .f-row { grid-template-columns: 1fr; gap: 2px; }
  .f-row .k { padding-top: 5px; }
  .search { max-width: none; width: 100%; }
  .urls ul { columns: 1; }
}
@media print {
  body { background: #fff; }
  .hero { background: #fff; color: #000; padding: 0 0 12px; }
  .hero .target a, .brand, .brand .ver, .mode-pill, .hero-meta, .score-label, .score-num span, .count-card span { color: #333; }
  .brand-row { color: #333; }
  .mode-pill { border-color: #999; background: #fff; }
  .grade, .score-card, .count-card { background: #fff; border: 1px solid #999; color: #000; }
  .toolbar, .search, .result-count { display: none; }
  .panel, .finding { box-shadow: none; break-inside: avoid; }
  .finding { break-inside: avoid-page; }
}
"""

REPORT_JS = r"""
(function () {
  var buttons = Array.prototype.slice.call(document.querySelectorAll('[data-filter]'));
  var items = Array.prototype.slice.call(document.querySelectorAll('.finding'));
  var search = document.getElementById('search');
  var visible = document.getElementById('visible-count');
  var empty = document.getElementById('empty-state');
  var current = 'all';

  function apply() {
    var q = (search && search.value ? search.value : '').trim().toLowerCase();
    var shown = 0;
    items.forEach(function (el) {
      var okSev = current === 'all' || el.getAttribute('data-sev') === current;
      var okQuery = !q || (el.getAttribute('data-text') || '').indexOf(q) !== -1;
      var show = okSev && okQuery;
      el.style.display = show ? '' : 'none';
      if (show) { shown += 1; }
    });
    if (visible) { visible.textContent = String(shown); }
    if (empty) { empty.style.display = shown === 0 ? 'block' : 'none'; }
    buttons.forEach(function (b) {
      var on = b.getAttribute('data-filter') === current;
      b.classList.toggle('active', on);
      if (b.classList.contains('chip')) { b.setAttribute('aria-pressed', on ? 'true' : 'false'); }
    });
  }

  buttons.forEach(function (b) {
    b.addEventListener('click', function () {
      current = b.getAttribute('data-filter') || 'all';
      apply();
    });
  });
  if (search) { search.addEventListener('input', apply); }
  apply();
})();
"""


def severity_counts(report: AuditReport) -> dict[str, int]:
    counts = {sev: 0 for sev in SEVERITIES}
    for finding in report.findings:
        sev = finding.severity if finding.severity in counts else "info"
        counts[sev] += 1
    return counts


def _render_location(location: str) -> str:
    loc = str(location)
    if re.match(r"^https?://\S+$", loc):
        safe = _html.escape(loc, quote=True)
        return f'<a href="{safe}" target="_blank" rel="noopener noreferrer">{safe}</a>'
    return _html.escape(loc)


def render_html_report(report: AuditReport) -> str:
    esc = lambda s: _html.escape(str(s if s is not None else ""), quote=True)
    counts = severity_counts(report)
    total = len(report.findings)
    final_url = report.final_url or ""
    target_display = final_url if final_url.startswith(("http://", "https://")) else (report.target or "（未提供）")
    if report.mode == "har":
        mode_label = "离线 HAR 分析 · 不访问网络"
    elif report.meta.get("active_probe"):
        mode_label = "在线扫描 · 含低影响主动探测"
    else:
        mode_label = "在线扫描 · 被动只读"
    if final_url.startswith(("http://", "https://")):
        target_html = f'<a href="{esc(final_url)}" target="_blank" rel="noopener noreferrer">{esc(final_url)}</a>'
    else:
        target_html = esc(target_display)
    source_line = ""
    if report.mode == "har":
        source_line = f'<span>源文件：{esc(report.target.removeprefix("HAR: "))}</span>'

    count_cards = []
    for sev in SEVERITIES:
        count_cards.append(
            f'<button type="button" class="count-card {sev}" data-filter="{sev}" title="点击筛选{SEVERITY_LABEL[sev]}">'
            f'<b>{counts[sev]}</b><span>{SEVERITY_LABEL[sev]}</span></button>'
        )
    chips = [f'<button type="button" class="chip active" data-filter="all" aria-pressed="true">全部 <b>{total}</b></button>']
    for sev in SEVERITIES:
        chips.append(
            f'<button type="button" class="chip" data-filter="{sev}" aria-pressed="false">'
            f'{SEVERITY_LABEL[sev]} <b>{counts[sev]}</b></button>'
        )

    cards: list[str] = []
    for f in report.findings:
        sev = f.severity if f.severity in SEVERITY_RANK else "info"
        label = SEVERITY_LABEL[sev]
        meta_bits = [esc(f.category), f"置信度 {esc(f.confidence)}", f"<code>{esc(f.rule_id)}</code>"]
        cve = str((f.meta or {}).get("cve") or "").strip()
        cve_html = f'<span class="cve-badge">{esc(cve)}</span>' if cve else ""
        evidence_html = ""
        if f.evidence:
            evidence_html = (
                '<div class="f-row"><div class="k">证据</div>'
                f'<div class="v"><pre class="evidence">{esc(f.evidence)}</pre></div></div>'
            )
        cve_row = ""
        if cve:
            cve_row = f'<div class="f-row"><div class="k">相关漏洞</div><div class="v mono">{esc(cve)}</div></div>'
        search_blob = " ".join([
            f.title, f.rule_id, f.category, f.location, f.evidence, f.impact, f.remediation, cve,
        ]).lower()
        sub_html = '<span class="dot">·</span>'.join(meta_bits)
        cards.append(
            f'<article class="finding sev-{sev}" data-sev="{sev}" data-text="{esc(search_blob)}">'
            '<div class="f-head">'
            f'<span class="badge">{label}</span>'
            '<div class="f-title-wrap">'
            f'<h3>{esc(f.title)}{cve_html}</h3>'
            f'<div class="f-sub">{sub_html}</div>'
            '</div></div>'
            '<div class="f-body">'
            f'<div class="f-row"><div class="k">位置</div><div class="v mono">{_render_location(f.location)}</div></div>'
            f'{evidence_html}{cve_row}'
            f'<div class="f-row"><div class="k">危害</div><div class="v">{esc(f.impact)}</div></div>'
            f'<div class="f-row"><div class="k">修复建议</div><div class="v">{esc(f.remediation)}</div></div>'
            '</div></article>'
        )
    cards_html = "\n".join(cards)
    empty_display = "block" if total == 0 else "none"

    static_notes: list[str] = []
    if report.mode == "har":
        static_notes.append("本报告为离线 HAR 分析：工具没有向任何站点发起网络请求，TLS、CORS、敏感文件、"
                            "Source Map 可访问性等在线探测未执行，结论仅基于 HAR 录制内容。")
    else:
        static_notes.append("在线扫描默认只使用 GET 请求与一次 OPTIONS 方法探测（用于查看 Allow 响应头），"
                            "不发送 TRACE/PUT/DELETE/PATCH，不执行攻击载荷、不修改目标数据。")
        if report.meta.get("tls_fallback_used"):
            static_notes.append("入口站点的 TLS 证书校验失败，本次扫描已自动切换为不校验证书的连接继续；"
                                "证书问题已作为高危结果列出。")
        if report.meta.get("login_used"):
            static_notes.append("本次扫描启用了账号密码登录：扫描前提交了一次登录表单（POST），"
                                "后续请求携带由该登录获得的会话 Cookie；账号密码不会写入报告。")
        else:
            static_notes.append("本次扫描未提交任何表单。")
        if report.meta.get("active_probe"):
            static_notes.append("已启用低影响主动探测（最多 8 个参数、32 次 GET）：惰性标签编码回显、"
                                "单引号数据库报错回显与开放重定向检查；不注入可执行脚本，不做写操作，"
                                "开放重定向只读取 Location 响应头、不跟随到站外。")
    static_notes.append("抓取范围限于目标主机（可选包含同一根域名的子域名），单线程并遵守请求间隔；不会扫描站外主机。")
    static_notes.append("未覆盖深度业务逻辑、权限越权、SQL 注入/命令注入等需要人工验证或主动利用的问题；"
                        "可通过账号登录、Cookie/请求头或登录后的 HAR 文件扩大登录后覆盖范围。")
    static_notes.append("自动检测可能存在误报或漏报，请按“位置/证据”人工复核后再处置，并结合人工安全评估。")

    def list_html(items: list[str]) -> str:
        return "".join(f"<li>{esc(x)}</li>" for x in items)

    errors_html = ""
    if report.errors:
        errors_html = (
            '<div class="errors"><h3>扫描过程中的错误 / 未完成项</h3><ul>'
            + "".join(f"<li>{esc(e)}</li>" for e in report.errors)
            + "</ul></div>"
        )
    urls_html = ""
    if report.scanned_urls:
        urls_html = (
            f'<details class="urls"><summary>已扫描页面（{len(report.scanned_urls)}）</summary><ul>'
            + "".join(f"<li>{esc(u)}</li>" for u in report.scanned_urls)
            + "</ul></details>"
        )
    notes_html = list_html(static_notes + list(report.notes))
    no_findings_html = "" if total else (
        '<div class="note-box">自动检测未发现可确认的问题。自动扫描覆盖范围有限，建议结合人工复核与更深度的授权测试。</div>'
    )
    generated = report.finished_at or datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    parts: list[str] = []
    parts.append('<!DOCTYPE html>')
    parts.append('<html lang="zh-CN">')
    parts.append('<head>')
    parts.append('<meta charset="utf-8">')
    parts.append('<meta name="viewport" content="width=device-width, initial-scale=1">')
    parts.append(f'<title>Web 安全体检报告 — {esc(target_display)}</title>')
    parts.append(f'<style>{REPORT_CSS}</style>')
    parts.append('</head>')
    parts.append('<body>')
    parts.append('<header class="hero"><div class="wrap hero-inner">')
    parts.append('<div class="brand-row">')
    parts.append(f'<div class="brand">◈ {esc(APP_NAME)}<span class="ver">v{esc(VERSION)}</span></div>')
    parts.append(f'<div class="mode-pill">{esc(mode_label)}</div>')
    parts.append('</div>')
    parts.append('<h1>Web 安全体检报告</h1>')
    parts.append(f'<div class="target">{target_html}</div>')
    parts.append('<div class="hero-meta">')
    parts.append(f'<span>开始：{esc(report.started_at or "—")}</span>')
    parts.append(f'<span>耗时：{esc(report.duration_seconds)} 秒</span>')
    parts.append(f'<span>页面：{report.pages_scanned}</span>')
    parts.append(f'<span>请求：{report.requests}</span>')
    if source_line:
        parts.append(source_line)
    parts.append('</div>')
    parts.append('<div class="stats">')
    parts.append(
        '<div class="score-card">'
        f'<div class="grade">{esc(report.grade)}</div>'
        '<div style="flex:1;min-width:0">'
        f'<div class="score-num">{report.score}<span>/100</span></div>'
        '<div class="score-label">风险评分（越高越安全，仅供相对参考）</div>'
        f'<div class="meter"><span style="width:{max(0, min(100, int(report.score)))}%"></span></div>'
        '</div></div>'
    )
    parts.append('<div class="count-grid">' + "".join(count_cards) + '</div>')
    parts.append('</div>')
    parts.append('</div></header>')

    parts.append('<main class="wrap">')
    parts.append('<section class="panel">')
    parts.append('<h2>检测结果 <span class="hint">共 ' + str(total) + ' 项 · 按严重程度排序</span></h2>')
    parts.append(no_findings_html)
    parts.append('<div class="toolbar"><div class="chips">' + "".join(chips) + '</div>')
    parts.append('<input id="search" class="search" type="search" placeholder="搜索标题、位置、证据、建议…" aria-label="搜索检测结果">')
    parts.append('</div>')
    parts.append(f'<div class="result-count">显示 <span id="visible-count">{total}</span> / {total} 项 · 点击顶部统计卡片或标签可筛选</div>')
    parts.append(cards_html)
    parts.append(f'<div id="empty-state" class="empty" style="display:{empty_display}">没有符合条件的结果。</div>')
    parts.append('</section>')

    parts.append('<section class="panel">')
    parts.append('<h2>扫描说明与限制</h2>')
    parts.append(f'<ul class="notes-list">{notes_html}</ul>')
    parts.append(errors_html)
    parts.append(urls_html)
    parts.append('</section>')
    parts.append('</main>')
    parts.append(
        f'<footer>{esc(APP_NAME)} v{esc(VERSION)} · 本报告由本地工具生成，未向任何外部服务上传数据 · 生成时间 {esc(generated)}</footer>'
    )
    parts.append(f'<script>{REPORT_JS}</script>')
    parts.append('</body></html>')
    return "\n".join(parts)


def report_to_dict(report: AuditReport) -> dict:
    counts = severity_counts(report)
    return {
        "tool": f"{APP_NAME} {VERSION}",
        "target": report.target,
        "final_url": report.final_url,
        "mode": report.mode,
        "started_at": report.started_at,
        "finished_at": report.finished_at,
        "duration_seconds": report.duration_seconds,
        "summary": {
            "score": report.score,
            "grade": report.grade,
            "total_findings": len(report.findings),
            "counts": counts,
            "pages_scanned": report.pages_scanned,
            "requests": report.requests,
        },
        "findings": [dataclasses.asdict(f) for f in report.findings],
        "notes": list(report.notes),
        "errors": list(report.errors),
        "scanned_urls": list(report.scanned_urls),
        "meta": dict(report.meta),
        "fatal_error": report.fatal_error,
    }


def save_reports(report: AuditReport, out_dir: str | None = None) -> dict[str, Path]:
    base_dir = Path(out_dir).expanduser() if out_dir else Path(DEFAULT_OUT_DIR)
    base_dir.mkdir(parents=True, exist_ok=True)
    host = host_of(report.final_url or "") or "audit"
    safe_host = re.sub(r"[^A-Za-z0-9._-]+", "_", host)[:60] or "audit"
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    stem = f"audit-{safe_host}-{stamp}"
    suffix = 1
    while (base_dir / f"{stem}.html").exists() or (base_dir / f"{stem}.json").exists():
        suffix += 1
        stem = f"audit-{safe_host}-{stamp}-{suffix}"
    html_path = base_dir / f"{stem}.html"
    json_path = base_dir / f"{stem}.json"
    html_path.write_text(render_html_report(report), encoding="utf-8")
    json_path.write_text(json.dumps(report_to_dict(report), ensure_ascii=False, indent=2), encoding="utf-8")
    return {"html": html_path, "json": json_path}
