# Sentinel SAST v2.2.1（Windows + Linux）

这是 v2.2 系列的小版本更新。Windows 与 Linux 压缩包来自同一个正式版本标签，核心扫描能力保持一致。

## 本次更新

- CNVD/CNNVD 从“已登记”升级为可配置的标准化 JSON Feed 适配器。
- 国内公告写入本地 SQLite，并可关联、富化对应 CVE。
- 本地漏洞库支持 CVE、CNVD、CNNVD 编号和中文关键词查询。
- 规则页新增国内公告数量、来源状态和公告标签。
- Feed 使用整批校验和事务快照替换，错误响应不会覆盖上一版数据。
- Bearer Token 仅发送到配置 URL 的首跳，重定向不携带凭据。

## 下载选择

- Windows：`Sentinel-SAST-v2.2.1-Windows.zip`
- Linux：`Sentinel-SAST-v2.2.1-Linux.zip`
- 完整性校验：`SHA256SUMS.txt`

发布包不包含开发者本机的 CVE 数据库、历史扫描结果、模型/API 密钥、Feed Token、IDE 配置或缓存。首次运行会在本机创建隔离的 Python 虚拟环境并安装依赖。
