# Web Audit — 本地 Web 安全体检工具

一个**打开即用、完全在本机运行**的网站安全体检工具（独立桌面程序，不是 DSH 插件）。
默认只读扫描：只使用 `GET` 与一次 `OPTIONS` 方法探测，不执行攻击载荷、不修改目标数据，也不提交表单
（显式填写账号密码时除外）。它只告诉你**问题在哪、有什么危害、该怎么改**。填写账号密码后，工具会在
扫描前提交一次普通 HTML 登录表单，并携带登录会话继续检测需要登录后才能访问的页面。

- 图形界面 + 命令行两种用法；仅依赖 Python 标准库（含自带的 tkinter），**不需要 pip 安装任何东西**
- 默认只访问目标主机；不向外部服务上传数据；离线也能分析浏览器录制的 HAR 文件
- HTTPS 证书为自签名、缺少中间证书或与域名不匹配时，默认**自动切换为不校验证书的连接继续扫描**，并在报告中保留高危证书问题；需要严格校验时使用 `--strict-tls`
- 输出单文件、可离线打开的 **HTML 报告**（按严重程度筛选、搜索、风险评分）和 **JSON**
- 版本 1.3.1 检测范围覆盖 HTTPS/TLS、安全响应头（含全站多页面一致性）、Cookie、表单、混合内容（页面与 CSS）、
  敏感文件暴露（41 条规则）、CORS、旧版前端组件、硬编码凭据、Source Map、目录列表、调试错误信息、
  HTTP 方法暴露、JS 接口线索、登录页缓存策略等

仓库：<https://github.com/selenium-jbh/web-audit>

> 扫描网站本身需要能访问到目标（本机 / 内网 / 外网均可）。完全没有网络时，使用
> **离线 HAR 分析**模式：读取浏览器导出的 `.har` 文件，不发起任何网络请求。

![报告预览](docs/report-preview.png)

---

## 快速开始

环境要求：Windows 10+ / macOS / Linux，Python **3.9+**（Windows 官方安装包已自带 tkinter）。
不需要任何第三方库。

### 方式一：图形界面（推荐）

1. 双击 **`启动扫描器.bat`**（或命令行执行 `python web_audit_gui.py`）。
2. 在“在线体检”标签输入网址（如 `https://example.com`）；需要登录时填写“账号登录”区域的登录页地址、
   用户名和密码（登录页留空时尝试使用目标入口页上的登录表单），按需调整其它选项，点击 **开始体检**。
3. 扫描完成后会**自动在浏览器打开 HTML 报告**；报告同时保存在 `reports/` 目录。

“离线 HAR 分析”标签：选择 `.har` 文件后点击“开始离线分析”，全程不访问网络。

不想扫真实网站？先启动自带的本地演示站点（故意含漏洞，仅监听 127.0.0.1）：

```text
双击 运行演示站点.bat     → 浏览器打开 http://127.0.0.1:8765/
然后扫描 http://127.0.0.1:8765/
```

演示站点还带有一个需要登录的会员区，用于验证账号密码登录：

```text
目标地址：http://127.0.0.1:8765/member/
登录页面：http://127.0.0.1:8765/member-login.html
用户名：demo@example.invalid
密码：demo-pass-123
```

以上均为仅用于本地测试的合成账号。演示报告可直接查看：
[examples/sample-report.html](examples/sample-report.html)。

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

# 账号密码登录（密码从标准输入读取 / 交互输入，不写入命令行历史）
python web_audit.py https://example.com/member/ --login-url https://example.com/login --username alice --password-stdin

# 本地演示站点
python web_audit.py http://127.0.0.1:8765/ --active --delay 0

# 本地演示站点的会员区（提示输入密码时输入 demo-pass-123）
python web_audit.py http://127.0.0.1:8765/member/ --login-url http://127.0.0.1:8765/member-login.html --username demo@example.invalid --password-stdin --delay 0
```

---

## 账号密码登录

提供用户名和密码后，扫描器会在正式扫描前完成一次普通表单登录：

1. 获取登录页（`--login-url`，留空时使用目标入口页的最终地址）；
2. 解析页面中包含密码输入框的 `<form>`，自动识别用户名/邮箱与密码字段；
3. 带上表单里的隐藏字段（例如 CSRF 令牌），使用表单的 `action` 与 `POST` 方法提交；
4. 跟随同范围内的登录跳转，把服务器返回的 `Set-Cookie` 保存到内存 Cookie 会话；
5. 使用该会话重新获取入口页，然后继续抓取与检测需要登录的页面；登录后的落地页也会作为抓取入口之一。

- **图形界面**：填写“账号登录”区域的登录页地址（可选）、用户名、密码即可；密码输入框以掩码显示。
- **命令行**：使用 `--username` 配合 `--password-stdin`，或在交互终端中省略密码让程序提示输入（不回显）。
  也支持 `--password`，但它会出现在命令历史/进程参数里，不建议在共享环境使用。
- **字段覆盖**：默认自动识别；特殊表单可用 `--username-field NAME`、`--password-field NAME` 指定字段名，
  用 `--login-field NAME=VALUE`（可重复）补充额外字段。
- **登录成功判断**：默认检查最终页面是否仍包含密码表单；对于 JSON 接口或特殊页面，可用
  `--login-success-text TEXT` 指定登录成功后应出现的文本。
- **失败会中止**：登录页打不开、找不到表单/字段、提交返回 401/403、重定向到站外域名、最终页面仍是密码表单时，
  扫描会带着明确原因中止（命令行退出码 2），避免把未登录的页面误当作登录后结果。
- **账号安全**：账号密码只保存在本次运行的内存中，不写入报告、日志或配置文件；命令行输出和日志不会打印密码或表单字段。
  仍然建议在测试账号上使用，并优先通过 `--password-stdin` / 图形界面输入。

**自动登录的边界**：当前支持普通的 HTML 表单登录（POST，可携带隐藏字段与 Cookie）；以下情况需要先手动登录，
再用 `--cookie` / `--header` 或登录后的 HAR 文件扫描：

- 纯 JavaScript 渲染、前端调用 JSON 接口登录，或表单在页面加载后被脚本改写；
- 图形验证码、短信/邮箱验证码、扫码登录、双因素认证；
- 登录页位于站外域名或跳转到外部 SSO（Google、企业微信等）；
- 使用 GET 提交密码的表单（为避免密码进入 URL 与日志，工具会停止并提示）。

---

---

## 它检查什么

| 类别 | 检查内容 |
| --- | --- |
| 传输安全 | 未启用 HTTPS；支持 HTTPS 却未强制跳转；HTTPS 站点仍可通过 80 端口明文访问；HTTPS→HTTP 降级重定向；TLS 证书不受信任/域名不匹配、即将过期/已过期、协议版本过旧；HTTPS 页面中的主动/被动混合内容（含 meta refresh）；HTTPS **CSS 文件**中 `@import`/`url()` 引用的混合内容 |
| 安全响应头 | 缺少 CSP、CSP 仅报告模式、CSP 含 `unsafe-inline`/`unsafe-eval`/通配符；缺少 X-Frame-Options 且无 frame-ancestors；X-Content-Type-Options 未设为 nosniff；Referrer-Policy 缺失或过宽；Permissions-Policy 缺失；HSTS 缺失或 max-age 过短；Server/X-Powered-By 等泄露版本；**其它页面缺少首页已配置的安全响应头**（全站一致性检查） |
| Cookie | 缺少 Secure（HTTPS 下）；缺少 HttpOnly；缺少 SameSite；`SameSite=None` 未搭配 Secure；过期删除型 Cookie 自动忽略；**重定向响应（3xx）中设置的 Cookie 也会被收集** |
| 表单与页面 | 密码表单以 GET 提交；HTTPS 页面向 HTTP 地址提交表单；POST 表单缺少 CSRF 令牌（启发式、低置信度）；外链 `target="_blank"` 缺少 `noopener/noreferrer`；HTML 注释含口令/密钥线索；目录列表；调试/错误堆栈（Python/PHP/ASP.NET/Java/数据库等特征）；meta generator 版本泄露；**包含登录表单的页面未设置 Cache-Control: no-store** |
| 敏感文件暴露 | **41 条规则**：`.git/HEAD`、`.git/config`、`.git-credentials`、`.env`、`.env.production`、`.env.bak`、`.DS_Store`、`id_rsa`、`wp-config.php.bak`、`appsettings.json`、`web.config`、`Dockerfile`、`docker-compose.yml`、`composer.json`、`package.json`、`WEB-INF/web.xml`、`META-INF/MANIFEST.MF`、phpinfo、Apache server-status、Nginx stub status、Swagger UI、Springfox/OpenAPI 文档、Actuator `env` / `heapdump`、H2 Console、Tomcat Manager、`backup.zip`/`www.zip`/`backup.tar.gz`/`backup.rar`/`backup.7z`/`backup.sql`/`db.sql`/`dump.sql`、常见目录列表（`/uploads/`、`/files/`、`/backup/`、`/logs/`、`/download/`）；会做软 404 基线对比，降低误报 |
| CORS | 反射任意 Origin 且允许凭据（高危）；反射任意 Origin 但不允许凭据（中危）；允许 `Origin: null`；同一种配置跨多个地址只聚合为一条 |
| HTTP 方法 | 通过一次 `OPTIONS /` 检查 `Allow`：发现 `TRACE` 可用、或列出 `PUT/DELETE/PATCH/PROPFIND` 等可写/扩展方法（后者需结合配置确认） |
| 前端代码 / 组件 | 从 JS、内联脚本中发现疑似硬编码凭据（私钥、AWS Access Key、GitHub/Slack/Stripe 令牌、Google API Key/OAuth 客户端密钥、npm 令牌、SendGrid 密钥、带口令的数据库连接串、Slack Webhook、JWT、通用口令/密钥赋值，证据自动打码）；识别旧版本 jQuery、Bootstrap 3/4、lodash、Moment.js、DOMPurify、Handlebars，以及已停止维护的 AngularJS 1.x 与 Vue.js 2.x；检测可公开访问的 Source Map（JS/CSS）；第三方脚本与样式缺少 SRI；**从 JS/内联脚本中提取接口路径线索**（仅提示，供人工测试参考） |
| 其它信息泄露 | robots.txt 里的敏感路径线索（仅提示，不会把 Disallow 路径当作漏洞）；Sitemap 中未被导航链接暴露的页面也会被抓取检查 |

### 抓取与覆盖

- **同域爬虫**：跟随 `a[href]`、`area[href]`、meta refresh、**GET 表单 action**、**同源 iframe**；
  默认只在目标主机内抓取（`--subdomains` 才允许同一根域名的子域名）。
- **Sitemap / robots 发现**：读取 robots.txt 中的 `Sitemap:` 条目，并尝试 `/sitemap.xml`；
  支持 sitemap index；最多取用 150 个站内页面线索。
- **静态资源分析**：抓取同源 JS（最多 12 个）与 CSS（最多 8 个，含 `@import` 链）做凭据、Source Map、
  版本指纹与混合内容检查；站外资源不会下载，只根据 URL 与标记属性检查指纹和 SRI。
- **Cookie 采集**：最终页面、JS/CSS 响应以及重定向响应里的 `Set-Cookie` 都会纳入分析。
- 抓取上限由“最大页面数 / 最大请求数 / 抓取深度”控制，到上限会提前结束并在报告中说明。

规则库在 `rules/` 下，全部为本地 JSON，可自行增删（见“扩展规则”）。

---

## 安全设计与扫描边界

- **默认只读**：只发送 `GET` 请求，并向站点根路径发送 **一次 `OPTIONS`** 用于查看 `Allow` 响应头；
  不发送 TRACE/PUT/DELETE/PATCH，不执行攻击载荷、不做口令爆破、不修改目标数据。
  唯一的表单提交是显式填写账号密码后的**一次登录 POST**（只使用你提供的账号，不尝试其它口令，失败即停止）。
- **主动探测是显式选项**（`--active` / 图形界面勾选）：最多 8 个参数、32 次请求，全部是 `GET`：
  1. **编码回显探测**：参数值替换为“随机标记 + 惰性自定义标签 `<wa-probe x="…">`”，
     只观察是否原样出现在 HTML 中（不注入 `<script>`、不执行脚本）；
  2. **数据库报错回显探测**：在原值后追加一个单引号 `'`，仅在响应出现新的数据库报错特征时给出
     “疑似 SQL 注入”线索；不做时间/布尔盲注，不执行写操作；
  3. **开放重定向探测**：把跳转参数替换为保留域名 `web-audit.invalid`，只读取 `Location` 响应头，
     **不跟随**到站外。
  失败的探测不会重试；遇到 429 会停止后续主动探测。
- **抓取约束**：单线程 + 请求间隔（默认 0.2s）+ 最大页面数/请求数；自动跳过 URL 中含
  `logout / delete / remove / revoke / unsubscribe / checkout / purchase / subscribe /
  reset / transfer / withdraw / pay / refund / approve / confirm / grant / lock / activate` 等
  可能改变状态的链接（主动探测同样使用这套过滤）；带密码的 GET 表单不会被自动索引；
  入口重定向默认只跟随同域或子域，跨站重定向会停止。
- **不访问站外**：站外链接、第三方脚本与样式不会下载；只根据 URL 做版本指纹与 SRI 检查。
  HAR 模式不会发出任何网络请求（`requests = 0`）。
- **TLS 证书错误处理**：入口站点证书校验失败时默认自动降级为不校验证书的连接继续扫描（便于检查自签名、
  内部 CA、缺少中间证书的站点），证书问题仍作为高危结果输出；`--strict-tls` 可关闭自动降级并停止在证书错误，
  `--insecure` 则从一开始跳过证书校验且不报告证书问题。自动降级时，如果你同时配置了账号密码或 Cookie，
  这些信息会经过未校验证书的连接发送，请在可信网络或测试环境中使用。
- 请只对你有权测试的站点使用本工具；它不会替你扩大授权范围。

### 自动检测覆盖不到的部分

这是一个**非破坏性体检工具**，不是完整的渗透测试平台，也不是杀毒或恶意代码查杀产品：

- SQL 注入只做单引号报错回显的浅层线索；不进行时间/布尔/联合查询等深度验证，
  也不做命令注入、文件上传绕过、反序列化、越权/业务逻辑等需要主动发包验证的测试；
- **隐蔽漏洞**：存储型 XSS、盲注 SQL 注入、SSRF、模板注入（SSTI）、请求走私、缓存投毒、
  JWT/OAuth 逻辑缺陷、IDOR/越权、竞态条件、业务逻辑绕过等，需要人工或专门工具在授权范围内
  进一步验证，自动检测未覆盖；
- **病毒 / 木马 / Webshell / 挖矿脚本等恶意代码**：本工具只发送 HTTP 请求并分析响应，不下载、
  不执行样本，也没有主机侧查杀引擎；仅凭外部 HTTP 响应不足以可靠判断服务器是否已被植入
  恶意代码。这类问题需要服务器文件完整性校验、日志审计、EDR/杀毒和人工取证。工具可以发现
  常被用于入侵的暴露面（备份、源码、密钥、调试页面、旧组件等），但不等于“病毒扫描”；
- 不执行 JavaScript（不会渲染 SPA 动态生成的内容）；不解析内联 `style` 属性中的 `url()`、WebSocket 等；
- 账号登录只覆盖普通 HTML 表单（POST、可含隐藏 CSRF 字段）与内存 Cookie 会话；JavaScript 渲染登录、验证码、
  扫码、双因素认证、外部 SSO 等需要先手动登录，再通过 `--cookie` / `--header` 或 HAR 文件扫描；
- 登录后深度业务逻辑、越权/多角色对比、登录流程本身的漏洞（如会话固定、JWT 校验缺陷）仍需人工测试；
- 自动规则存在误报与漏报（例如 CSRF 启发式、旧组件版本、注释/JS 中的“密钥”可能只是示例值、
  `Allow` 列出写方法不代表一定未授权）；报告里每条都带“证据”和“置信度”，请人工复核；
- HAR 模式只能基于录制内容分析：TLS、CORS、敏感文件探测、OPTIONS、Source Map 可访问性等在线检查不会执行。

### 结果真实性与置信度说明

- 报告中的每条结果都来自**实际发送的 HTTP 请求**，或明确标注为 HAR 录制内容；未执行或未覆盖的
  检查会写在报告的“扫描说明与限制”中，不存在为了凑数而生成的虚拟漏洞；
- **旧组件指纹**来自 URL 文件名或资源横幅，可能受版本别名/打包方式影响；**参数回显**、
  **数据库报错**、**CSRF 令牌缺失**属于启发式或浅层线索，报告会标注较低置信度，不能直接等同于
  已确认可利用的漏洞；
- **风险评分仅作相对参考**：`score = 100 - (严重×22 + 高危×12 + 中危×6 + 低危×2)`，不是 CVSS，
  也不是完整的安全结论；
- 示例报告、演示站点、示例 HAR 与自签名测试证书全部来自仓库内的本地/合成数据，不包含真实站点
  或真实凭据；演示站点故意使用弱口令字符串、假令牌和反射型回显，仅用于测试工具。
- 对扫描真实站点时的授权与边界：工具不会扩大你的授权范围，请只扫描你有权测试的站点。

---

## 图形界面说明

“在线体检”标签：

| 选项 | 说明 |
| --- | --- |
| 目标网址 | 如 `https://example.com`；省略协议时，域名默认按 `https://`，localhost/私网 IP 默认按 `http://` |
| 最大页面数 | 最多抓取多少个 HTML 页面（默认 50） |
| 抓取深度 | 跟随链接的深度（默认 2，0 表示只测入口页） |
| 最大请求数 | 所有网络请求的总上限（默认 600），到上限会提前结束并保留已有结果 |
| 请求间隔（秒） | 每次请求之间的等待（默认 0.2） |
| 低影响主动探测 | 编码回显 + 数据库报错回显 + 开放重定向检查，默认关闭 |
| 忽略 TLS 证书错误 | 从一开始跳过 TLS 校验并抑制证书问题（证书过期等仍需手动检查）；默认遇到自签名/不可信证书时会自动降级继续扫描并在报告中保留证书高危，无需勾选 |
| 包含同根域名的子域名 | 允许抓取同一根域名下的子域名 |
| Cookie | 附加 `Cookie` 请求头 |
| 附加请求头 | 多个用分号分隔，如 `Authorization: Bearer xxx; X-Token: yyy` |
| 登录页地址 | 可选；如 `https://example.com/login`。留空时尝试使用目标入口页上的密码表单 |
| 用户名 / 密码 | 填写后会先自动提交一次普通 HTML 登录表单；密码以掩码显示，只保存在内存中 |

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
| `--active` | 关 | 启用低影响主动探测（编码回显 / 数据库报错回显 / 开放重定向） |
| `--cookie TEXT` | 空 | 附加 Cookie 请求头 |
| `--header "Name: Value"` | 可重复 | 附加请求头 |
| `--login-url URL` | 空 | 登录页地址；留空时使用目标入口页（需包含密码表单） |
| `--username TEXT` | 空 | 登录用户名/邮箱 |
| `--password TEXT` | — | 登录密码（不推荐；优先用 `--password-stdin` 或交互输入） |
| `--password-stdin` | — | 从标准输入读取一行作为登录密码 |
| `--username-field NAME` | 自动识别 | 用户名输入框的 `name` |
| `--password-field NAME` | 自动识别 | 密码输入框的 `name` |
| `--login-success-text TEXT` | 空 | 登录成功后响应中应出现的标志文本 |
| `--login-field NAME=VALUE` | 可重复 | 附加登录表单字段 |
| `--proxy URL` | 环境代理 | HTTP(S) 代理，如 `http://127.0.0.1:8080` |
| `--insecure` | 关 | 从一开始忽略 TLS 证书校验（证书问题不报告） |
| `--strict-tls` | 关 | 证书校验失败时停止，不自动降级继续（默认会自动忽略证书错误并继续） |
| `--subdomains` | 关 | 允许同根域名子域名 |
| `--max-pages N` | 50 | 最多 HTML 页面数 |
| `--max-depth N` | 2 | 抓取深度 |
| `--max-requests N` | 600 | 最大请求数 |
| `--max-css N` | 8 | 最多抓取的 CSS 文件数 |
| `--delay SEC` | 0.2 | 请求间隔 |
| `--timeout SEC` | 10 | 单次请求超时 |
| `--no-paths` | — | 跳过常见敏感文件探测 |
| `--no-cors` | — | 跳过 CORS 探测 |
| `--out DIR` | `reports/` | 报告输出目录（工具目录下） |
| `--open` | 关 | 完成后用默认浏览器打开 HTML 报告 |
| `--no-color` / `--quiet` | — | 关闭终端颜色 / 不显示进度 |
| `--version` | — | 版本号 |

退出码：`0` 扫描完成；`2` 目标无法访问、账号登录失败或 `--har` 文件无效。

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

# 调整静态资源抓取数量
python web_audit.py https://example.com --max-css 20
```

---

## 离线 HAR 模式

```bash
python web_audit.py --har demo/synthetic.har
python web_audit.py --har demo/demo.har
```

- 完全离线：只读取本机 `.har` 文件；`requests` 为 0，不进行任何 DNS 解析或网络连接。
- 可检查：响应头安全配置、Cookie 属性、HTML 表单/混合内容/注释/目录列表、调试错误信息、
  旧组件指纹、硬编码凭据、SRI、**CSS 中的混合内容**、JS 接口线索等；
  JS/CSS 中的 `sourceMappingURL` 会以“提示”列出（离线无法验证 `.map` 是否可访问）。
- 不执行：TLS 检查、HTTP/HTTPS 跳转验证、CORS 探测、敏感文件探测、OPTIONS 方法检查、
  Source Map 拉取、主动探测。
- 若 HAR 中首个 HTML 文档的 URL 是 `http://`，会给出“HAR 录制的页面通过未加密的 HTTP 访问”的
  低危提示；这只基于录制时的 URL 协议，不能代表站点当前状态。

`demo/make_har.py` 可以重新生成两个示例 HAR：
`demo.har` 来自本地演示站点的真实抓取（含页面、JS、API），
`synthetic.har` 是一个合成的 HTTPS 场景（覆盖混合内容、CSS 混合内容、表单、Cookie、组件版本等在线场景）。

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

- `sensitive_paths.json`（41 条）：`path`、`title`、`severity`、`category`、`match`
  （`regex`/`contains`/`magic`）、`pattern`、可选 `flags`（`i`/`m`/`s`）、`range`
  （用 Range 只取前 4KB 并做 magic 判断）、`allow_html`、`rule_id`（可选，用于与已有规则合并去重）、
  `impact`、`remediation`、`confidence`。
- `fingerprints.json`（8 个组件）：`name`、`url_regex`、`banner_regex`（用命名组 `ver` 捕获版本）、
  `vulnerabilities`（`title`、`min`、`fixed`、`severity`、`cve`、`impact`、`remediation`）、
  可选 `eol`（`below` 版本即停止维护，输出提示）。
- `secret_patterns.json`（13 条）：`id`、`name`、`regex`、`severity`、`confidence`、`impact`、`remediation`。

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
│  ├─ sensitive_paths.json   # 敏感文件/路径/目录列表规则（41 条）
│  ├─ fingerprints.json      # 前端组件版本指纹与已知漏洞（8 个组件）
│  └─ secret_patterns.json   # 硬编码凭据识别规则（13 条）
├─ demo/
│  ├─ demo_server.py         # 故意含漏洞的本地演示站点（http://127.0.0.1:8765/）
│  ├─ make_har.py            # 生成 demo.har 与 synthetic.har
│  ├─ demo.har / synthetic.har
├─ tests/
│  ├─ test_smoke.py          # 自动化测试（标准库 unittest，11 项）
│  ├─ tls_cert.pem / tls_key.pem  # 仅用于本地 HTTPS 测试的自签名证书
│  └─ gui_smoke.py           # 图形界面冒烟测试（需要图形环境 + 演示站点）
├─ examples/
│  └─ sample-report.html / sample-report.json
├─ docs/report-preview.png   # 报告截图
├─ 启动扫描器.bat
├─ 运行演示站点.bat
├─ .gitattributes            # 保证 .bat 以 CRLF 原样保存与检出
├─ LICENSE                   # MIT License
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

测试覆盖：账号密码登录成功（含 CSRF 隐藏字段、Cookie 会话延续与登录后页面抓取）、登录失败中止、
在线扫描的抓取与全部新增规则、规则正则样例、状态变更类 URL 跳过、
HAR 离线性（requests=0）、示例 HAR 分析、TLS 证书失败自动降级 / `--strict-tls` / `--insecure` 三种模式、
取消事件、无效目标、报告生成与保存。
开发与验证环境：Windows 11 + Python 3.14（标准库）。代码按 Python 3.9+ 语法编写，
未使用任何第三方包（自签名测试证书为静态 PEM 文件，仅用于本地测试）。

> TLS 证书校验失败时的默认行为：记录一条高危“TLS 证书校验失败”结果，并自动切换为不校验证书的连接
> 继续扫描页面。使用 `--strict-tls` 可在证书错误时停止；使用 `--insecure` 会从一开始跳过证书校验，
> 不输出证书问题。自签名证书不再阻止扫描开始。

### 更新记录

- **1.3.1**：修复 HTTPS 证书不是受信任证书（自签名、内部 CA、缺少中间证书、IP 与证书不匹配）时无法进入扫描的问题：
  默认自动降级为不校验证书的连接继续扫描，同时在报告中保留高危证书问题；新增 `--strict-tls` 用于严格校验场景，
  `--insecure` 改为从一开始忽略证书校验。增加自动降级、严格模式、`--insecure` 三种 TLS 模式的回归测试（共 11 项）。
- **1.3.0**：新增**账号密码登录**：支持普通 HTML 表单（自动识别字段、携带隐藏 CSRF 字段、提交 POST、
  跟随登录跳转、保存 Cookie 会话并重新抓取入口页），支持命令行 `--username` / `--password-stdin` /
  `--login-url` / 字段覆盖 / 成功文本，以及图形界面“账号登录”区域；登录失败会中止并给出原因。
  增加内存 Cookie 会话（同时用于重定向/登录过程中的 Cookie 延续）与登录成功/失败自动化测试（共 11 项）。
  新增登录后重新抓取入口页、登录落地页抓取与相关安全说明。
- **1.2.0**：以 **MIT License** 开源并公开仓库；README 增补“自动检测覆盖不到的部分”与
  “结果真实性与置信度说明”（明确不包含杀毒/恶意代码查杀与隐蔽漏洞深度验证）；
  爬虫与主动探测增加更多状态变更类 URL 跳过词（`reset/transfer/withdraw/pay/refund/approve` 等），
  进一步降低误触副作用的风险；新增状态变更 URL 过滤测试（共 9 项）。
- **1.1.1**：修复 Windows 启动脚本（`.bat`）换行符为 LF 时 `cmd.exe` 报“命令语法不正确”并闪退的问题；
  两个批处理改为 CRLF，并加入 `.gitattributes`（`*.bat -text`）确保后续 checkout / 下载打包保持 CRLF。
- **1.1.0**：新增 Sitemap/robots 发现、GET 表单与同源 iframe 抓取、JS/CSS 静态资源抓取与混合内容分析、
  重定向 Cookie 采集、全站响应头一致性检查、登录页 `Cache-Control` 检查、OPTIONS/TRACE 方法检查、
  JS 接口路径线索、Vue.js 2.x EOL、5 类新凭据规则、20 条新敏感路径/目录列表规则；
  主动探测升级为编码回显、数据库报错回显与开放重定向；默认页面数/请求数提升到 50/600；
  证书校验失败时会输出具体的高危结果并提示可用 `--insecure` 续扫。
  修复了 CSS 文档正文未解码、重定向目标重复处理、部分聚合重复等问题。
- **1.0.0**：首个版本：只读爬虫、21 条敏感路径、基础页面/响应头/Cookie/CORS/组件/凭据检查、
  HAR 离线分析、HTML/JSON 报告、图形界面与命令行。

---

## 许可证

本项目基于 [MIT License](LICENSE) 开源。你可以自由使用、修改、分发与商用，保留版权与许可声明即可。

---

## 常见问题

- **扫描一个 SPA 只看到首页、结果很少？** 工具不执行 JavaScript；可在浏览器里操作一遍
  并导出 HAR 后离线分析，或提供 API/页面 URL 作为目标，或调大 `--max-pages/--max-depth`。
- **目标返回 401/403 / 被 WAF 拦了？** 日志和报告会提示；使用 `--cookie` / `--header` 提供会话，
  或换一个可公开访问的入口；调大 `--delay`、调小请求数可避免触发限流（默认已限速）。
- **自签名证书 / 提示“不是私密连接”？** 当前版本默认会自动忽略证书校验错误继续扫描，并在报告中把证书问题标为高危；
  无需手动勾选。如果希望证书错误时直接停止，使用 `--strict-tls`；如果希望完全不报告证书问题，使用 `--insecure`
  （GUI 勾选“忽略 TLS 证书错误”）。
- **需要代理？** 使用 `--proxy`；未指定时会遵循环境变量代理（`HTTP_PROXY`/`HTTPS_PROXY`）。
- **没有 Python？** 安装 Python 3.9+，Windows 安装时勾选 “Add Python to PATH”；或把工具交给
  有 Python 的机器运行（纯标准库，零依赖）。
- **想扫描离线镜像/已保存的站点？** 将站点抓成 HAR（或使用浏览器访问后导出 HAR）再用 `--har`。
