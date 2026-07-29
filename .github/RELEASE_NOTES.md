# Sentinel SAST v2.2.0（Windows + Linux）

Windows 与 Linux 压缩包来自同一个正式版本标签，扫描引擎、规则、界面、任务中心和 CVE 功能保持一致。请按系统下载对应压缩包，不要混用启动脚本。

## 本次更新

- 新增扫描基线对比，跟踪新增、已修复、未变化和严重级别变化。
- 新增 Markdown、原始 JSON 与 SARIF 2.1.0 报告导出。
- 新增 OpenAI 兼容模型配置和脱敏密钥管理。
- 新增单漏洞安全复核与二次审计流程。
- 新增 v1 集成 API、Token 鉴权和能力发现接口。
- 增加知名漏洞情报源矩阵及 CNVD/CNNVD 等可扩展源登记。
- 加固 NVD 同步、重定向凭据保护和压缩数据边界检查。

## 下载选择

- Windows：`Sentinel-SAST-v2.2.0-Windows.zip`
- Linux：`Sentinel-SAST-v2.2.0-Linux.zip`
- 完整性校验：`SHA256SUMS.txt`

发布包不包含开发者本机的 CVE 数据库、历史扫描结果、模型/API 密钥、IDE 配置或缓存。首次运行会在本机创建隔离的 Python 虚拟环境并安装依赖。
