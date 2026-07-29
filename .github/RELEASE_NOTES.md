# Sentinel SAST v2.2.2（Windows + Linux）

这是 v2.2 系列的小版本更新。Windows 与 Linux 压缩包来自同一个正式版本标签，核心扫描能力保持一致。

## 本次更新

- JavaScript/TypeScript 扫描会忽略单行注释与跨行块注释中的规则词，减少示例文字误报。
- HTML 扫描只分析可执行的 `<script>`、内联事件处理器和 `javascript:` URL，不再把教程正文或 `<code>` 标签当作脚本。
- 保留 JSON-LD、模板数据等非 JavaScript `script type` 内容，但不对其执行 JavaScript 规则。
- 使用 OWASP/NodeGoat 提交 `c5cb68a` 完成端到端回归；真实 `eval(req.body...)` 调用保持命中，明显误报已排除。
- 新增 JavaScript 注释与 HTML 可执行区域的自动化回归测试。

## 下载选择

- Windows：`Sentinel-SAST-v2.2.2-Windows.zip`
- Linux：`Sentinel-SAST-v2.2.2-Linux.zip`
- 完整性校验：`SHA256SUMS.txt`

发布包不包含开发者本机的 CVE 数据库、历史扫描结果、模型/API 密钥、Feed Token、IDE 配置或缓存。首次运行会在本机创建隔离的 Python 虚拟环境并安装依赖。
