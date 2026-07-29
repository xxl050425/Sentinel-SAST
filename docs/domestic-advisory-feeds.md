# 国内漏洞公告 Feed 接入规范

Sentinel SAST 2.2.1 使用标准化 JSON 快照接入授权的 CNVD/CNNVD 数据或组织内部转换服务。平台不抓取公告网页；适配层只读取结构化数据、校验并保存到 `instance/cve_catalog.db`。

## 配置

配置任一 URL 后，对应源自动启用：

```powershell
$env:SENTINEL_CNVD_FEED_URL = "https://feeds.example.com/cnvd.json"
$env:SENTINEL_CNVD_FEED_TOKEN = "可选 Bearer Token"
$env:SENTINEL_CNNVD_FEED_URL = "https://feeds.example.com/cnnvd.json"
$env:SENTINEL_CNNVD_FEED_TOKEN = "可选 Bearer Token"
```

内网 Feed 仍受默认的私网访问保护。仅在受信任的本地部署中设置 `SENTINEL_ALLOW_PRIVATE_TARGETS=1`。

## 数据契约

根对象必须使用 `1.x` schema，并且 `source` 与配置的源一致：

```json
{
  "schemaVersion": "1.0",
  "source": "CNVD",
  "updatedAt": "2026-07-29T06:00:00Z",
  "advisories": [{
    "id": "CNVD-2026-12345",
    "cveIds": ["CVE-2026-12345"],
    "title": "示例组件远程代码执行漏洞",
    "severity": "high",
    "cvss": 8.8,
    "published": "2026-07-20",
    "modified": "2026-07-28",
    "description": "中文漏洞描述。",
    "references": ["https://vendor.example/security/12345"],
    "affected": [{
      "vendor": "示例厂商",
      "product": "示例组件",
      "versions": ["1.0-1.4"]
    }]
  }]
}
```

约束：

- `id` 必须以 `CNVD-` 或 `CNNVD-` 开头，并与根对象 `source` 一致。
- `cveIds` 必须是数组；公告尚无 CVE 时使用空数组。
- `severity` 接受 `critical/high/medium/low`，也接受“严重、超危、高危、中危、低危”。
- `cvss` 必须位于 0 到 10；可省略。
- `references` 只保留 HTTP/HTTPS URL，最多 50 条。
- `affected` 必须是字符串或对象数组，最多 100 条。
- 单个快照默认最多 200000 条公告，可通过 `SENTINEL_MAX_LOCAL_ADVISORIES` 调整。
- 单条公告最多映射 100 个 CVE，`affected` 序列化后最多 64 KiB。

## 同步语义

每个 Feed 是该来源的完整快照。平台先校验整批数据，再在单个 SQLite 事务中替换该来源；网络失败、schema 不匹配或任一公告无效时，上一版数据保持不变。已有数据时，空快照必须在根对象显式设置 `"allowEmpty": true`，否则同步会保留旧数据并报错。

启动时的增量同步、页面“同步全部 CVE”、`POST /api/cve/sync` 和 `python sync_cve.py` 都会同步已配置的国内源。状态接口返回：

- `localAdvisories`：国内公告总数。
- `localAdvisoriesBySource`：CNVD/CNNVD 分来源数量。
- `cnvdUpdatedAt` / `cnnvdUpdatedAt`：最近成功替换时间。

`GET /api/cve/search?q=...` 支持 CVE、CNVD、CNNVD 编号、标题和描述关键词。CVE 查询结果中的 `localAdvisories` 保存关联的中文公告。

## 凭据与网络边界

Token 作为 `Authorization: Bearer` 的不可重定向请求头发送，只用于配置 URL 的首跳。API 和界面只显示是否已配置凭据，不返回 Token 内容。响应继续受 `SENTINEL_MAX_CVE_RESPONSE_BYTES` 限制，所有重定向和目标地址均经过现有网络安全校验。
