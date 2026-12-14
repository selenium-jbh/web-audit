# Web Audit — 本地 Web 安全体检工具

一个**打开即用、完全在本机运行**的网站安全体检工具（独立程序，不依赖 DSH 插件）。
默认只读扫描：只发送 `GET` 请求，不提交表单、不执行攻击载荷、不修改目标数据，
只告诉你**问题在哪、有什么危害、该怎么改**。

- 图形界面 + 命令行两种用法；仅依赖 Python 标准库（含自带的 tkinter），**不需要 pip 安装任何东西**
- 默认只访问目标主机；不向外部服务上传数据；离线也能分析浏览器录制的 HAR 文件
- 输出单文件、可离线打开的 **HTML 报告**（按严重程度筛选、搜索、风险评分）和 **JSON**
- 检测范围覆盖 HTTPS/TLS、安全响应头、Cookie、表单、混合内容、敏感文件暴露、CORS、
  旧版前端组件、硬编码凭据、Source Map、目录列表、调试错误信息等

> 扫描网站本身需要能访问到目标（本机 / 内网 / 外网均可）。完全没有网络时，使用
> **离线 HAR 分析**模式：读取浏览器导出的 `.har` 文件，不发起任何网络请求。

![报告预览](docs/report-preview.png)

---

## 快速开始

环境要求：Windows 10+ / macOS / Linux，Python **3.9+**（Windows 官方安装包已自带 tkinter）。
不需要任何第三方库。

### 方式一：图形界面（推荐）

1. 双击 **`启动扫描器.bat`**（或命令行执行 `python web_audit_gui.py`）。
2. 在“在线体检”标签输入网址（如 `https://example.com`），按需调整选项，点击 **开始体检**。
3. 扫描完成后会**自动在浏览器打开 HTML 报告**；报告同时保存在 `reports/` 目录。

“离线 HAR 分析”标签：选择 `.har` 文件后点击“开始离线分析”，全程不访问网络。

不想扫真实网站？先启动自带的本地演示站点（故意含漏洞，仅监听 127.0.0.1）：

```text
双击 运行演示站点.bat     → 浏览器打开 http://127.0.0.1:8765/
然后扫描 http://127.0.0.1:8765/
```

演示报告可直接查看：[examples/sample-report.html](examples/sample-report.html)。

### 方式二：命令行

```bash
# 被动只读扫描
python web_audit.py https://example.com

# 加上低影响主动探测，并完成后自动打开报告
python web_audit.py https://example.com --active --open

# 离线分析浏览器导出的 HAR（不访问网络）
python web_audit.py --har demo/demo.har

# 扫描需要登录的页面：提供 Cookie 或请求头
python web_audit.py https://example.com --cookie "SESSION=xxxx" --header "Authorization: Bearer xxxx"

# 本地演示站点
python web_audit.py http://127.0.0.1:8765/ --active --delay 0
```

---

## 它检查什么

| 类别 | 检查内容 |
| --- | --- |
| 传输安全 | 未启用 HTTPS；支持 HTTPS 却未强制跳转；HTTPS 站点仍可通过 80 端口明文访问；HTTPS→HTTP 降级重定向；TLS 证书不受信任/域名不匹配、即将过期/已过期、协议版本过旧；HTTPS 页面中的主动/被动混合内容（含 meta refresh） |
| 安全响应头 | 缺少 CSP、CSP 仅报告模式、CSP 含 `unsafe-inline`/`unsafe-eval`/通配符；缺少 X-Frame-Options 且无 frame-ancestors；X-Content-Type-Options 未设为 nosniff；Referrer-Policy 缺失或过宽；Permissions-Policy 缺失；HSTS 缺失或 max-age 过短；Server/X-Powered-By 等泄露版本 |
| Cookie | 缺少 Secure（HTTPS 下）；缺少 HttpOnly；缺少 SameSite；`SameSite=None` 未搭配 Secure；过期删除型 Cookie 自动忽略 |
| 表单与页面 | 密码表单以 GET 提交；HTTPS 页面向 HTTP 地址提交表单；POST 表单缺少 CSRF 令牌（启发式、低置信度）；外链 `target="_blank"` 缺少 `noopener/noreferrer`；HTML 注释含口令/密钥线索；目录列表；调试/错误堆栈（Python/PHP/ASP.NET/Java/数据库等特征）；meta generator 版本泄露 |
| 敏感文件暴露 | 21 条规则：`.git/HEAD`、`.git/config`、`.env`、`.DS_Store`、phpinfo、Apache server-status、Nginx stub status、Swagger UI、Springfox/OpenAPI 文档、Actuator `env`、`backup.zip`/`www.zip`/`backup.tar.gz`/`backup.sql`/`db.sql`、`WEB-INF/web.xml`、`composer.json`、`package.json`、`META-INF/MANIFEST.MF`；会做软 404 基线对比，降低误报 |
| CORS | 反射任意 Origin 且允许凭据（高危）；反射任意 Origin 但不允许凭据（中危）；允许 `Origin: null`；同一种配置跨多个地址只聚合为一条 |
| 前端代码 / 组件 | 从 JS、内联脚本中发现疑似硬编码凭据（私钥、AWS Access Key、GitHub/Slack/Stripe 令牌、Google API Key、JWT、通用口令/密钥赋值，证据自动打码）；识别旧版本 jQuery、Bootstrap 3/4、lodash、Moment.js、DOMPurify、Handlebars 以及已停止维护的 AngularJS 1.x；检测可公开访问的 Source Map；第三方脚本缺少 SRI |
| 其它信息泄露 | robots.txt 里的敏感路径线索（仅提示，不会把 Disallow 路径当作漏洞） |
| 低影响主动探测（`--active`） | 替换 GET 参数值为随机标记，检查是否原样回显（仅作为疑似 XSS 线索，需人工确认）；把跳转参数替换为保留域名 `web-audit.invalid`，检查是否开放重定向 |

规则库在 `rules/` 下，全部为本地 JSON，可自行增删（见“扩展规则”）。

---

## 安全设计与扫描边界

- **默认只读**：只发送 `GET` 请求（以及为验证 HTTP→HTTPS 跳转而发起的只读探测）。
  不提交表单、不发送 POST/PUT/DELETE、不执行攻击载荷、不做口令爆破、不修改目标数据。
- **主动探测是显式选项**（`--active` / 图形界面勾选）：只替换 GET 参数值，观察回显与
  `Location` 跳转，不注入可执行脚本；仅使用保留域名 `web-audit.invalid` 作为跳转目标，
  并且扫描器**不会跟随**该跳转（只读取响应头）。
- **抓取约束**：默认只在目标主机内抓取（`--subdomains` 才允许同根域名的子域名）；
  单线程 + 请求间隔（默认 0.2s）+ 最大页面数/请求数；自动跳过 URL 中含
  `logout / delete / remove / revoke / unsubscribe / checkout / purchase / subscribe` 等
  可能改变状态的链接；入口重定向默认只跟随同域或子域，跨站重定向会停止。
- **不访问站外**：站外链接、第三方脚本不会下载；第三方脚本只根据 URL 做版本指纹与 SRI 检查。
  HAR 模式不会发出任何网络请求（`requests = 0`）。
- 请只对你有权测试的站点使用本工具；它不会替你扩大授权范围。

### 自动检测覆盖不到的部分

这是一个**非破坏性体检工具**，不是完整的渗透测试平台：

- 不做 SQL 注入、命令注入、文件上传绕过、反序列化、越权/业务逻辑等需要主动发包验证的测试；
- 不执行 JavaScript（不会渲染 SPA 动态生成的内容），不解析 CSS 内 `url()`、WebSocket 等；
- 登录后才能访问的页面需通过 `--cookie` / `--header` 提供会话；不处理登录流程与验证码；
- 自动规则存在误报与漏报（例如 CSRF 启发式、旧组件版本、注释/JS 中的“密钥”可能只是示例值）；
  报告里每条都带“证据”和“置信度”，请人工复核；
- HAR 模式只能基于录制内容分析：TLS、CORS、敏感文件探测、Source Map 可访问性等在线检查不会执行。

---

## 图形界面说明

“在线体检”标签：

| 选项 | 说明 |
| --- | --- |
| 目标网址 | 如 `https://example.com`；省略协议时，域名默认按 `https://`，localhost/私网 IP 默认按 `http://` |
| 最大页面数 | 最多抓取多少个 HTML 页面（默认 30） |
| 抓取深度 | 跟随链接的深度（默认 2，0 表示只测入口页） |
| 最大请求数 | 所有网络请求的总上限（默认 400），到上限会提前结束并保留已有结果 |
| 请求间隔（秒） | 每次请求之间的等待（默认 0.2） |
| 低影响主动探测 | 参数回显 + 开放重定向检查，默认关闭 |
| 忽略 TLS 证书错误 | 仅用于自签名/测试环境；开启后不报告“证书校验失败”，但仍检查协议版本与有效期 |
| 包含同根域名的子域名 | 允许抓取同一根域名下的子域名 |
| Cookie | 附加 `Cookie` 请求头 |
| 附加请求头 | 多个用分号分隔，如 `Authorization: Bearer xxx; X-Token: yyy` |

底部“停止扫描”会在当前请求结束后停止，已收集到的结果仍会生成报告。
“完成后自动打开报告”默认开启；可在底部取消勾选。报告输出目录固定为工具目录下的 `reports/`。

**离线 HAR 的导出方法**（Chrome / Edge）：F12 → Network → 勾选 *Preserve log*、刷新页面并操作 →
Network 面板右键 → *Save all as HAR with content*（或 *Export HAR*）。文件需要包含响应正文，
否则可分析的内容会很少。

---

## 命令行参数

```text
python web_audit.py [target] [选项]
```

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `target` | — | 目标网址；与 `--har` 二选一（同时提供时只做 HAR 分析） |
| `--har FILE` | — | 离线分析 HAR 文件，不访问网络 |
| `--active` | 关 | 启用低影响主动探测（参数回显 / 开放重定向） |
| `--cookie TEXT` | 空 | 附加 Cookie 请求头 |
| `--header "Name: Value"` | 可重复 | 附加请求头 |
| `--proxy URL` | 环境代理 | HTTP(S) 代理，如 `http://127.0.0.1:8080` |
| `--insecure` | 关 | 忽略 TLS 证书校验错误（自签名环境） |
| `--subdomains` | 关 | 允许同根域名子域名 |
| `--max-pages N` | 30 | 最多 HTML 页面数 |
| `--max-depth N` | 2 | 抓取深度 |
| `--max-requests N` | 400 | 最大请求数 |
| `--delay SEC` | 0.2 | 请求间隔 |
| `--timeout SEC` | 10 | 单次请求超时 |
| `--no-paths` | — | 跳过常见敏感文件探测 |
| `--no-cors` | — | 跳过 CORS 探测 |
| `--out DIR` | `reports/` | 报告输出目录（工具目录下） |
| `--open` | 关 | 完成后用默认浏览器打开 HTML 报告 |
| `--no-color` / `--quiet` | — | 关闭终端颜色 / 不显示进度 |
| `--version` | — | 版本号 |

退出码：`0` 扫描完成；`2` 目标无法访问或 `--har` 文件无效。

示例：

```bash
# 扫描内网系统（默认 http 用于 localhost/私网 IP）
python web_audit.py 192.168.1.20:8080 --cookie "JSESSIONID=..."

# 使用自签名证书的测试环境
python web_audit.py https://test.internal/ --insecure

# 经代理扫描
python web_audit.py https://example.com --proxy http://127.0.0.1:7890

# 只看结果与 JSON
python web_audit.py https://example.com --quiet --no-paths --out D:\audit\reports
```

---

## 离线 HAR 模式

```bash
python web_audit.py --har demo/synthetic.har
python web_audit.py --har demo/demo.har
```

- 完全离线：只读取本机 `.har` 文件；`requests` 为 0，不进行任何 DNS 解析或网络连接。
- 可检查：响应头安全配置、Cookie 属性、HTML 表单/混合内容/注释/目录列表、调试错误信息、
  旧组件指纹、硬编码凭据、SRI、目录/页面结构；JS 中的 `sourceMappingURL` 会以“提示”列出
  （离线无法验证 `.map` 是否可访问）。
- 不执行：TLS 检查、HTTP/HTTPS 跳转验证、CORS 探测、敏感文件探测、Source Map 拉取、主动探测。
- 若 HAR 中首个 HTML 文档的 URL 是 `http://`，会给出“HAR 录制的页面通过未加密的 HTTP 访问”的
  低危提示；这只基于录制时的 URL 协议，不能代表站点当前状态。

`demo/make_har.py` 可以重新生成两个示例 HAR：
`demo.har` 来自本地演示站点的真实抓取（含页面、JS、API），
`synthetic.har` 是一个合成的 HTTPS 页面（覆盖混合内容、表单、Cookie、组件版本等在线难以在本地复现的场景）。

---

## 报告与风险评分

- 报告保存在 `reports/audit-<host>-<时间>.html` 与同名 `.json`（可用 `--out` 修改目录）。
- HTML 报告是**单文件自包含**（CSS/JS 内联，无外部资源），可离线打开、复制、打印；
  支持按严重程度筛选、关键词搜索、点击顶部统计卡片筛选。
- 严重程度：严重 / 高危 / 中危 / 低危 / 提示。风险评分仅作相对参考：
  `score = max(0, 100 - (严重×22 + 高危×12 + 中危×6 + 低危×2))`，
  等级阈值：A ≥ 90，B ≥ 80，C ≥ 65，D ≥ 50，其余为 E。它不是 CVSS，也不代表完整风险量化。
- HTML/JSON 中每条结果都包含：规则编号、类别、位置、证据、危害、修复建议、置信度（有 CVE 时附带）。

---

## 扩展规则

所有规则都在 `rules/` 目录，改完保存后直接重跑即可生效：

- `sensitive_paths.json`：`path`、`title`、`severity`、`category`、`match`（`regex`/`contains`/`magic`）、
  `pattern`、可选 `flags`（`i`/`m`/`s`）、`range`（用 Range 只取前 4KB 并做 magic 判断）、
  `allow_html`、`impact`、`remediation`、`confidence`。
- `fingerprints.json`：`name`、`url_regex`、`banner_regex`（用命名组 `ver` 捕获版本）、
  `vulnerabilities`（`title`、`min`、`fixed`、`severity`、`cve`、`impact`、`remediation`）、
  可选 `eol`（`below` 版本即停止维护，输出提示）。
- `secret_patterns.json`：`id`、`name`、`regex`、`severity`、`confidence`、`impact`、`remediation`。

修改后运行测试可确认规则 JSON 和正则都合法：

```bash
python tests/test_smoke.py
```

需要新增“页面检查”类规则（例如针对某种响应头）时，可以在 `audit_engine.py` 中仿照
`_analyze_headers` / `_analyze_page` 添加检查并调用 `self.add(...)`。

---

## 项目结构

```text
web-audit/
├─ web_audit.py              # 命令行入口
├─ web_audit_gui.py          # tkinter 图形界面
├─ audit_core.py             # 数据模型、HTML 解析器、HTTP 客户端、规则加载
├─ audit_engine.py           # 扫描引擎与所有检测逻辑
├─ audit_report.py           # HTML/JSON 报告生成与保存
├─ rules/
│  ├─ sensitive_paths.json   # 敏感文件/路径规则（21 条）
│  ├─ fingerprints.json      # 前端组件版本指纹与已知漏洞
│  └─ secret_patterns.json   # 硬编码凭据识别规则
├─ demo/
│  ├─ demo_server.py         # 故意含漏洞的本地演示站点（http://127.0.0.1:8765/）
│  ├─ make_har.py            # 生成 demo.har 与 synthetic.har
│  ├─ demo.har / synthetic.har
├─ tests/
│  ├─ test_smoke.py          # 自动化测试（标准库 unittest）
│  └─ gui_smoke.py           # 图形界面冒烟测试（需要图形环境 + 演示站点）
├─ examples/
│  └─ sample-report.html / sample-report.json
├─ docs/report-preview.png   # 报告截图
├─ 启动扫描器.bat
├─ 运行演示站点.bat
└─ README.md
```

扫描结果默认写入 `reports/`（首次生成报告时自动创建）。

---

## 测试

```bash
# 核心功能测试（会在随机端口自行启动演示站点，全部通过）
python tests/test_smoke.py

# 图形界面端到端冒烟测试（需先启动 demo/demo_server.py，且本机有图形环境）
python demo/demo_server.py          # 另一个终端
python tests/gui_smoke.py

# 重新生成示例 HAR
python demo/make_har.py
```

开发与验证环境：Windows 11 + Python 3.14（标准库）。代码按 Python 3.9+ 语法编写，
未使用任何第三方包。

---

## 常见问题

- **扫描一个 SPA 只看到首页、结果很少？** 工具不执行 JavaScript；可在浏览器里操作一遍
  并导出 HAR 后离线分析，或提供 API/页面 URL 作为目标，或调大 `--max-pages/--max-depth`。
- **目标返回 401/403 / 被 WAF 拦了？** 日志和报告会提示；使用 `--cookie` / `--header` 提供会话，
  或换一个可公开访问的入口；降低 `--delay` 增大等待、调小请求数可避免触发限流（默认已限速）。
- **自签名证书报错？** 加 `--insecure`（GUI 勾选“忽略 TLS 证书错误”）；这仅用于测试环境。
- **需要代理？** 使用 `--proxy`；未指定时会遵循环境变量代理（`HTTP_PROXY`/`HTTPS_PROXY`）。
- **没有 Python？** 安装 Python 3.9+，Windows 安装时勾选 “Add Python to PATH”；或把工具交给
  有 Python 的机器运行（纯标准库，零依赖）。
- **想扫描离线镜像/已保存的站点？** 将站点抓成 HAR（或使用浏览器访问后导出 HAR）再用 `--har`。
