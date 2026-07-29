# Sentinel SAST 2.2.2 代码审计与漏洞扫描平台

本地部署的自动代码审计平台。上传源码目录、单文件或压缩包后，会立即执行流式静态扫描、敏感信息检测、依赖清单解析和 OSV 已知漏洞查询，并为每个命中项给出源码证据、潜在利用点、攻击路径、验证载荷与修复建议。

## 直接下载

- [Windows 版本 ZIP 压缩包](https://github.com/xxl050425/Sentinel-SAST/releases/download/v2.2.2/Sentinel-SAST-v2.2.2-Windows.zip)
- [Linux 版本 ZIP 压缩包](https://github.com/xxl050425/Sentinel-SAST/releases/download/v2.2.2/Sentinel-SAST-v2.2.2-Linux.zip)
- [v2.2.2 双平台发布页与 SHA-256 校验文件](https://github.com/xxl050425/Sentinel-SAST/releases/tag/v2.2.2)

Windows 与 Linux 压缩包来自同一个版本提交，核心功能完全一致。每个包只保留对应平台的启动器和说明文件，不包含本机 CVE 数据库或历史扫描结果。首次启动会创建隔离的 Python 虚拟环境并安装依赖。

## 主要能力

- **多语言 SAST**：Python、JavaScript/TypeScript、PHP、Java、Go、C/C++、C#、Ruby、Vue、SQL、Shell 与常见配置文件。
- **潜在漏洞定位**：命令/SQL/模板注入、XSS、SSRF、路径穿越、XXE、危险反序列化、原型污染、内存破坏、格式化字符串、硬编码凭据、弱密码学、容器危险配置等。
- **前端低噪声扫描**：JavaScript/TypeScript 注释不会触发规则；HTML 仅分析可执行脚本、内联事件与 `javascript:` URL，教程正文和 JSON-LD 等数据块不作为代码扫描。
- **利用点输出**：每个发现包含输入入口、敏感汇点、攻击路径、利用前置条件、无害验证载荷、潜在影响和验证方法。
- **依赖漏洞扫描**：解析 `requirements.txt`、`Pipfile.lock`、`package.json`、`package-lock.json`、`composer.lock`、`Cargo.lock`、`go.mod`、`pom.xml` 等；联网时查询 OSV，离线时使用本地缓存。
- **网址自动取源码**：输入 GitHub、GitLab、Gitee、Bitbucket 等仓库地址会自动浅克隆，也可以输入 ZIP/TAR/7Z 或单个源码文件网址，下载完成后立即扫描。
- **浏览器深度采集**：复用本机 Edge/Chrome，递归访问同源页面并捕获动态 JS/CSS、XHR/Fetch 文本响应、iframe、新标签页、弹窗、运行时 `eval` 脚本和 Source Map 原始源码；Playwright 不可用时自动退回静态递归采集。
- **多源漏洞情报**：OSV/GHSA 用于版本受影响判断，NVD 提供 CVE/CVSS/CWE/CPE，CISA KEV 标记在野利用；CNVD/CNNVD 可通过授权的标准化 JSON Feed 同步中文公告并关联 CVE。
- **全量 CVE 本地库**：可在界面点击“同步全部 CVE”，将 NVD 全量数据存入 SQLite；日常启动执行最近修改 CVE 的增量同步。
- **SBOM/CPE 匹配**：支持 CycloneDX JSON/XML、SPDX JSON 中的 PURL 与 CPE 2.3；使用 NVD CPE 版本范围关联非包管理器产品的 CVE。
- **漏洞库自动完善**：启动和每次扫描时按更新间隔检查自定义规则源；可在“规则与漏洞库”页面手动更新。远程规则仅作为 JSON 数据加载，不执行远程代码。
- **超大项目**：上传与解包均使用磁盘临时文件和分块读取，不再将整个仓库载入内存。
- **扫描任务中心**：扫描在后台队列中运行并持久化任务摘要与完整结果；可在“扫描记录”中查看历史结果、跟踪进度、取消任务或删除记录。
- **基线对比**：每个发现都会生成跨行号漂移稳定的 `trackingKey`；可将历史扫描设为基线，快速区分新增、已修复、未变化和严重级别变化，并把对比结果写入 Markdown/JSON/SARIF 导出。
- **授权渗透复核**：代码审计完成后，可对单个漏洞点执行无害复核与二次审计；执行前必须确认禁止上传 webshell/木马/病毒、禁止利用漏洞获取系统数据、禁止影响业务、禁止私自保留漏洞与厂商数据。动态动作默认仅允许 HEAD 可达性探测，不发送利用载荷、不保留响应正文。
- **模型/API 手动配置**：可在页面“规则、API 与模型配置”中填写 OpenAI 兼容 API 地址、API Key、模型名和用途开关；默认不调用模型，启用后可用于代码审计摘要和安全渗透复核二次复审。
- **压缩包分析**：递归支持 ZIP、TAR、TAR.GZ/TGZ、TAR.BZ2、TAR.XZ 和 7Z，包含路径穿越、成员大小、总解压量、嵌套深度和压缩比防护。
- **标准报告导出**：支持 Markdown、原始 JSON 与 SARIF 2.1.0；SARIF 可接入 GitHub Code Scanning 和兼容的 CI/安全平台。

> “潜在漏洞”不等于已确认可利用。最终结论仍需结合真实输入是否可控、调用链是否可达、部署配置和运行权限复核。平台会尽可能输出可直接验证的位置与条件，但任何纯静态工具都无法保证发现所有漏洞。

> 网站采集只能获得服务器实际发送给浏览器的前端源码、Source Map 和网络响应。未公开的后端源码必须通过源码仓库、源码包或明确的信息泄露入口获得。

## Windows 启动

```powershell
python -m pip install -r requirements.txt
python app.py
```

浏览器访问 <http://127.0.0.1:8765>，也可运行：

```powershell
.\run.ps1
```

服务默认仅监听本机回环地址。仅在已配置访问控制和主机防火墙的受信任网络中，才应显式设置 `$env:SENTINEL_HOST = "0.0.0.0"` 对外监听。

## Linux 启动

需要 Python 3.9 或更高版本，并确保系统已经安装 `python3-venv`。解压 Linux 包后运行：

```bash
chmod +x run.sh
./run.sh
```

然后访问 <http://127.0.0.1:8765>。监听地址和端口可通过环境变量调整：

```bash
SENTINEL_HOST=0.0.0.0 PORT=8765 ./run.sh
```

### Linux Docker 部署

```bash
docker compose up -d --build
```

扫描记录和本地 CVE 数据库存储在 Docker 卷 `sentinel-data` 中。容器默认映射到 <http://127.0.0.1:8765>。

### 网络访问边界

远程源码、规则源、CVE 数据和网站采集默认只允许访问公网 HTTP/HTTPS 地址。平台会校验 DNS 的全部解析结果，并在每次 HTTP 重定向和浏览器网络请求时重新校验，阻止本机、内网、链路本地和保留地址。

仅在受信任的本地开发或内网审计环境中，可按进程显式开启私网目标：

```powershell
$env:SENTINEL_ALLOW_PRIVATE_TARGETS = "1"
```

对外提供服务时不要开启该选项；客户端请求不能自行绕过此限制。

## 在线漏洞库

依赖漏洞默认查询 `https://api.osv.dev/v1/querybatch`，结果缓存在 `instance/vulnerability_db.json`。NVD、CISA KEV 与已配置的 CNVD/CNNVD 公告存储在 `instance/cve_catalog.db`。设置离线模式：

```powershell
$env:SENTINEL_OFFLINE = "1"
```

默认使用 NVD 官方年度压缩包建库，不要求 API Key。若将 `SENTINEL_NVD_SYNC_METHOD` 改为 `api`，NVD 分页接口无 Key 时存在严格限流，建议配置免费的 NVD API Key：

```powershell
$env:NVD_API_KEY = "你的 NVD API Key"
```

启动后会自动进行增量同步。全量同步可通过页面按钮或 API 启动：

```powershell
Invoke-RestMethod -Method Post -ContentType 'application/json' `
  -Body '{"mode":"full"}' http://127.0.0.1:8765/api/cve/sync
```

全量同步在后台运行，状态查询：

```powershell
Invoke-RestMethod http://127.0.0.1:8765/api/cve/status
```

也可以在命令行执行，适合首次建库或加入 Windows 计划任务：

```powershell
python .\sync_cve.py --full
```

CNVD/CNNVD 使用授权或内部转换后的标准化 JSON Feed。配置 URL 后对应源会自动启用，并在上述同步流程中写入同一个 SQLite 目录：

```powershell
$env:SENTINEL_CNVD_FEED_URL = "https://feeds.example.com/cnvd.json"
$env:SENTINEL_CNVD_FEED_TOKEN = "可选 Bearer Token"
$env:SENTINEL_CNNVD_FEED_URL = "https://feeds.example.com/cnnvd.json"
$env:SENTINEL_CNNVD_FEED_TOKEN = "可选 Bearer Token"
```

同步成功后可使用 CVE、CNVD、CNNVD 编号或中文关键词查询。Feed 契约、快照语义与安全边界见 [国内漏洞公告 Feed 接入规范](docs/domestic-advisory-feeds.md)。

可通过 `SENTINEL_RULE_FEEDS` 配置一个或多个逗号分隔的 JSON 规则源：

```powershell
$env:SENTINEL_RULE_FEEDS = "https://example.local/sentinel-rules.json"
```

规则源格式：

```json
{
  "version": "2026.07",
  "rules": [{
    "id": "CUSTOM-001",
    "title": "自定义危险调用",
    "severity": "high",
    "cwe": "CWE-78",
    "languages": ["Python"],
    "pattern": "dangerous_call\\s*\\(",
    "description": "危险调用说明",
    "remediation": "替换为安全接口",
    "confidence": "medium"
  }]
}
```

## 大文件与资源限制

默认值都可通过环境变量调整：

| 变量 | 默认值 | 说明 |
|---|---:|---|
| `SENTINEL_MAX_UPLOAD_BYTES` | 4 GiB | 单次请求上传总量 |
| `SENTINEL_MAX_EXTRACTED_BYTES` | 8 GiB | 压缩包累计解压量 |
| `SENTINEL_MAX_MEMBER_BYTES` | 2 GiB | 单个源码/压缩成员 |
| `SENTINEL_MAX_FILES` | 100000 | 单次扫描文件数 |
| `SENTINEL_MAX_ARCHIVE_DEPTH` | 5 | 嵌套压缩包深度 |
| `SENTINEL_MAX_COMPRESSION_RATIO` | 500 | 压缩炸弹比率阈值 |
| `SENTINEL_MAX_FINDINGS` | 50000 | 单次结果上限 |
| `SENTINEL_UPDATE_INTERVAL` | 21600 秒 | 自定义规则源更新间隔 |
| `SENTINEL_AUTO_CVE_SYNC` | 1 | 启动时自动同步 NVD 最近变更与 CISA KEV |
| `SENTINEL_NVD_MAX_PAGES` | 增量 20 / 全量 500 | 单次 NVD 同步最大页数 |
| `SENTINEL_NVD_PAGE_SIZE` | 2000 | NVD 每页 CVE 数量 |
| `SENTINEL_NVD_SYNC_METHOD` | feeds | `feeds` 使用官方年度压缩包，`api` 使用分页 API |
| `SENTINEL_CNVD_FEED_URL` | 空 | 授权或内部转换后的 CNVD 标准化 JSON Feed |
| `SENTINEL_CNVD_FEED_TOKEN` | 空 | CNVD Feed 可选 Bearer Token，仅发送到首跳请求 |
| `SENTINEL_CNNVD_FEED_URL` | 空 | 授权或内部转换后的 CNNVD 标准化 JSON Feed |
| `SENTINEL_CNNVD_FEED_TOKEN` | 空 | CNNVD Feed 可选 Bearer Token，仅发送到首跳请求 |
| `SENTINEL_MAX_LOCAL_ADVISORIES` | 200000 | 单个国内公告快照允许的最大公告数 |
| `SENTINEL_GIT_TIMEOUT` | 600 秒 | Git 仓库下载超时 |
| `SENTINEL_DOWNLOAD_TIMEOUT` | 120 秒 | 普通网址下载超时 |
| `SENTINEL_WEB_MAX_PAGES` | 100 | 单次网站递归采集页面上限 |
| `SENTINEL_WEB_MAX_ASSETS` | 5000 | 页面、脚本、接口响应和 Source Map 文件上限 |
| `SENTINEL_WEB_MAX_BYTES` | 2 GiB | 单次网站采集总量 |
| `SENTINEL_WEB_TIMEOUT` | 900 秒 | 浏览器深度采集总时间上限 |
| `SENTINEL_BROWSER_PATH` | 自动发现 | Edge/Chrome 可执行文件路径 |
| `SENTINEL_JOB_HISTORY` | 50 | 保留的已结束扫描任务数量 |
| `SENTINEL_MAX_ACTIVE_JOBS` | 8 | 排队、运行或取消中的任务总上限 |
| `SENTINEL_SCAN_WORKERS` | 2 | 本机扫描工作线程数 |
| `SENTINEL_ALLOW_PRIVATE_TARGETS` | 0 | 允许访问私网目标，仅限受信任环境 |
| `SENTINEL_HOST` | 127.0.0.1 | Web 服务监听地址；对外监听前需自行配置访问控制 |
| `SENTINEL_MODEL_ENABLED` | 0 | 启用模型/API 辅助复核 |
| `SENTINEL_MODEL_BASE_URL` | 空 | OpenAI 兼容 API 根地址，例如 `https://api.example.com/v1` |
| `SENTINEL_MODEL_API_KEY` | 空 | 模型服务 API Key；页面保存时写入本机 `instance/model_config.json` |
| `SENTINEL_MODEL_NAME` | 空 | 需要调用的模型名称 |
| `SENTINEL_MODEL_CODE_AUDIT` | 0 | 扫描后使用模型生成代码审计复核摘要 |
| `SENTINEL_MODEL_PENTEST` | 0 | 安全渗透复核后使用模型生成二次复审建议 |
| `SENTINEL_MODEL_ALLOW_PRIVATE` | 0 | 允许模型 API 指向本机/内网接口，例如本地模型网关 |

内置任务管理器会持久化任务元数据与结果，但执行器仍是当前进程内的线程池。生产多进程部署还应在反向代理层调整请求体大小和超时，并改用外部持久任务队列。

## API

- `GET /api/health`：引擎与漏洞库状态
- `GET /api/jobs`：最近扫描任务列表
- `GET /api/jobs/<jobId>`：任务状态与进度
- `GET /api/jobs/<jobId>/result`：读取已完成任务结果
- `POST /api/jobs/<jobId>/cancel`：取消排队或运行中的任务
- `DELETE /api/jobs/<jobId>`：删除已结束任务及结果
- `POST /api/jobs/scan`：异步上传源码，返回 `202` 与 `jobId`
- `POST /api/jobs/scan-url`：异步下载远程源码并扫描
- `POST /api/jobs/scan-web`：异步采集网站并扫描
- `POST /api/jobs/demo`：异步运行内置示例
- `POST /api/scan`：multipart/form-data 的 `files` 字段，可附带 `online=0` 禁止本次联网
- `POST /api/scan-url`：JSON 的 `url`、可选 `branch` 和 `online`，自动下载源码后扫描
- `POST /api/scan-web`：JSON 的 `url`、`maxPages`、`includeThirdParty` 和 `online`，执行浏览器深度采集与扫描
- `POST /api/demo-scan`：运行内置漏洞样例
- `GET /api/vulndb/status`：漏洞库状态
- `POST /api/vulndb/update`：立即更新配置的在线规则源
- `GET /api/cve/status`：NVD/CISA 本地 CVE 库与同步进度
- `GET /api/cve/search?q=CVE-2024-xxxx`：按编号或关键词查询本地 CVE 库
- `POST /api/cve/sync`：`{"mode":"incremental"}` 或 `{"mode":"full"}`
- `GET /api/model-config`：读取模型/API 配置状态（不返回明文 API Key）
- `POST /api/model-config`：保存模型/API 配置，例如 `{"enabled": true, "baseUrl": "https://api.example.com/v1", "model": "your-model", "apiKey": "...", "useForCodeAudit": true}`
- `POST /api/model-config/test`：使用已保存配置进行一次无源码内容的连通性检查
- `POST /api/compare`：对比两个扫描结果或任务编号，例如 `{"current": {...}, "baselineJobId": "ABC123"}`
- `GET /api/pentest/terms`：获取安全渗透复核必须确认的约束条款
- `POST /api/pentest/review`：对单个漏洞点执行无害渗透复核与二次审计，例如 `{"scan": {...}, "findingId": "...", "attestation": {"no_webshell_malware": true, "no_system_data_access": true, "no_business_impact": true, "no_private_retention": true}}`
- `POST /api/report`：根据扫描结果生成 Markdown 报告
- `POST /api/report/sarif`：根据扫描结果生成 SARIF 2.1.0 报告
- `POST /api/report/json`：导出完整 JSON 扫描结果

异步创建接口返回 `202 Accepted`。客户端应轮询任务状态；状态为 `completed` 后再读取结果，也可在执行期间调用取消接口。

### v1 集成接口

`v1` 接口面向第三方系统接入。若设置环境变量 `SENTINEL_API_TOKEN`，所有 `/api/v1/*` 请求需携带：

```bash
Authorization: Bearer <token>
```

常用端点：

- `GET /api/v1/capabilities`：查看审计模式、模型/API 配置状态、安全渗透复核条款与资源限制。
- `POST /api/v1/audit`：提交审计任务，`mode` 支持 `inline`、`url`、`website`、`demo`；`async=false` 时同步返回结果。
- `GET /api/v1/jobs/<jobId>` / `GET /api/v1/jobs/<jobId>/result` / `POST /api/v1/jobs/<jobId>/cancel`：任务状态、结果与取消。
- `GET|POST /api/v1/model-config`：读取或保存模型/API 配置；响应只返回 `hasApiKey` 与脱敏预览。
- `POST /api/v1/model-config/test`：测试模型 API 连通性，不发送源码。
- `POST /api/v1/pentest/review`：对指定漏洞点执行安全渗透复核；仍必须确认四项禁止条款。

同步 inline 审计示例：

```bash
curl -X POST http://127.0.0.1:8765/api/v1/audit \
  -H "Content-Type: application/json" \
  -d '{"mode":"inline","async":false,"online":false,"files":[{"filename":"app.py","content":"eval(input())"}]}'
```

手动保存模型/API 配置示例：

```bash
curl -X POST http://127.0.0.1:8765/api/v1/model-config \
  -H "Content-Type: application/json" \
  -d '{"enabled":true,"provider":"openai-compatible","baseUrl":"https://api.example.com/v1","model":"your-model","apiKey":"YOUR_KEY","useForCodeAudit":true,"useForPentestReview":true}'
```

安全复核示例：

```json
{
  "auditResult": { "...": "扫描结果 JSON" },
  "findingId": "<finding id>",
  "attestation": {
    "no_webshell_malware": true,
    "no_system_data_access": true,
    "no_business_impact": true,
    "no_private_retention": true
  }
}
```

## 漏洞库知名源接入

平台现在内置“知名漏洞库接入矩阵”，用于统一展示和管理主流漏洞情报源：

- 原生已接入：NVD CVE/CPE、CISA KEV、OSV.dev、GitHub Security Advisories（经 OSV 聚合），以及配置标准化 Feed 后的 CNVD/CNNVD 中文公告。
- 已登记可扩展：FIRST EPSS、Exploit-DB、Metasploit 模块库、MITRE CWE/CAPEC、CERT/CC VU、Red Hat、Debian、Ubuntu、Alpine、SUSE、Microsoft MSRC、Apache、WPScan，以及 PyPI/npm/Maven/NuGet/Packagist/RubyGems/RustSec/Go 等生态公告库。
- 默认不会盲目调用所有外部服务；需要额外来源时可通过环境变量启用或接入自定义 JSON 规则 Feed。

常用配置：

```bash
SENTINEL_VULN_SOURCES=all
SENTINEL_DISABLED_VULN_SOURCES=exploit-db,metasploit
SENTINEL_RULE_FEEDS=https://example.local/sentinel-rules.json
SENTINEL_CNVD_FEED_URL=https://feeds.example.local/cnvd.json
SENTINEL_CNNVD_FEED_URL=https://feeds.example.local/cnnvd.json
```

新增接口：

- `GET /api/vulndb/sources`：查看全部知名漏洞源、启用状态、适配器、覆盖范围与是否需要密钥。
- `GET /api/v1/vulndb/sources`：v1 版本漏洞源矩阵接口。
- `GET /api/v1/capabilities`：现在同时返回 `vulnerabilitySources`。

安全约束：API Key/Feed Token 仅从环境变量读取，接口只返回 `hasApiKey` 之类的布尔状态，不返回明文密钥；Token 使用不可重定向请求头，仅发送到配置 URL 的首跳；Exploit-DB/Metasploit 等源只作为 CVE/利用参考登记，平台不会下载或执行 PoC。
