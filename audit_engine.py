import hashlib
import io
import re
import time
import zipfile
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Dict, Iterable, List, Optional, Sequence, Tuple


MAX_FILE_SIZE = 2 * 1024 * 1024
MAX_TOTAL_SIZE = 30 * 1024 * 1024
MAX_FILES = 1200

EXT_LANG = {
    ".py": "Python",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".php": "PHP",
    ".java": "Java",
    ".go": "Go",
    ".rb": "Ruby",
    ".cs": "C#",
    ".c": "C/C++",
    ".cc": "C/C++",
    ".cpp": "C/C++",
    ".h": "C/C++",
    ".hpp": "C/C++",
    ".vue": "Vue",
    ".sql": "SQL",
    ".sh": "Shell",
    ".yaml": "Config",
    ".yml": "Config",
    ".json": "Config",
    ".xml": "Config",
    ".env": "Config",
    ".ini": "Config",
    ".conf": "Config",
}

IGNORED_PARTS = {
    ".git", ".svn", ".idea", ".vscode", "node_modules", "vendor",
    "dist", "build", "coverage", "__pycache__", ".next", ".nuxt",
}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    cwe: str
    languages: Tuple[str, ...]
    pattern: str
    description: str
    remediation: str
    confidence: str = "high"
    flags: int = re.IGNORECASE


RULES: Sequence[Rule] = (
    Rule("PY-CMD-001", "潜在命令注入", "critical", "CWE-78", ("Python",),
         r"(?:os\.system|os\.popen)\s*\(",
         "代码调用了由 Shell 解释字符串的命令执行入口；参数可控时可形成命令注入。", "使用参数数组调用子进程，避免 shell=True，并对允许的命令和值建立白名单。", "medium"),
    Rule("PY-SHELL-002", "启用 shell=True", "high", "CWE-78", ("Python",),
         r"subprocess\.(?:call|run|Popen|check_output)\s*\([^\n]*shell\s*=\s*True",
         "通过系统 Shell 解释命令会扩大命令拼接与注入风险。", "删除 shell=True，使用参数数组，并将可执行文件路径固定为可信值。"),
    Rule("PY-EVAL-003", "动态代码执行", "critical", "CWE-95", ("Python",),
         r"(?<![\w.])(?:eval|exec)\s*\(",
         "eval/exec 会将字符串作为代码执行，输入可控时可导致任意代码执行。", "改用安全解析器，如 json.loads、ast.literal_eval，或显式映射允许的操作。"),
    Rule("PY-PICKLE-004", "不安全反序列化", "critical", "CWE-502", ("Python",),
         r"(?:pickle|dill|cloudpickle)\.loads?\s*\(",
         "反序列化不可信 Pickle 数据可能触发任意代码执行。", "不要接收不可信 Pickle；改用 JSON，并对结构执行严格校验。"),
    Rule("PY-YAML-005", "不安全 YAML 加载", "high", "CWE-502", ("Python",),
         r"yaml\.load\s*\([^\n]*(?!Loader\s*=\s*(?:SafeLoader|yaml\.SafeLoader))",
         "yaml.load 在缺少安全 Loader 时可能构造危险对象。", "使用 yaml.safe_load 或显式指定 SafeLoader。", "medium"),
    Rule("PY-SSL-006", "TLS 证书校验被禁用", "high", "CWE-295", ("Python",),
         r"(?:requests|httpx)\.(?:get|post|put|delete|request)\s*\([^\n]*verify\s*=\s*False",
         "禁用证书校验会使通信易受中间人攻击。", "启用证书验证，并配置受信任 CA；不要在生产环境使用 verify=False。"),
    Rule("PY-DEBUG-007", "生产调试模式", "high", "CWE-489", ("Python",),
         r"(?:app\.run|run_simple)\s*\([^\n]*debug\s*=\s*True",
         "Web 调试模式可能暴露堆栈、源码，特定配置下还可能提供交互式控制台。", "通过环境区分开发与生产配置，生产环境强制关闭 debug。"),
    Rule("PY-SQL-008", "疑似 SQL 注入", "high", "CWE-89", ("Python",),
         r"(?:execute|executemany)\s*\(\s*(?:f['\"]|['\"][^\n]*%|['\"][^\n]*\.format\s*\(|[^\n]*\+)",
         "SQL 语句疑似通过格式化或字符串拼接构造。", "使用数据库驱动提供的参数化查询占位符，不要手工拼接输入。", "medium"),
    Rule("JS-EVAL-001", "动态 JavaScript 执行", "critical", "CWE-95", ("JavaScript", "TypeScript", "Vue"),
         r"(?:\beval\s*\(|new\s+Function\s*\()",
         "动态执行字符串代码可能形成代码注入。", "移除 eval/new Function，改用显式分支、JSON 解析或安全模板。"),
    Rule("JS-CMD-002", "Node.js 命令注入风险", "critical", "CWE-78", ("JavaScript", "TypeScript"),
         r"(?:child_process\.)?(?:exec|execSync)\s*\([^\n]*(?:req\.|request\.|params|query|body|`[^`]*\$\{)",
         "请求参数可能被拼入系统命令。", "使用 execFile/spawn 参数数组，固定可执行文件并对白名单参数校验。"),
    Rule("JS-XSS-003", "危险 HTML 注入", "high", "CWE-79", ("JavaScript", "TypeScript", "Vue"),
         r"(?:\.innerHTML\s*=|document\.write\s*\(|dangerouslySetInnerHTML|v-html\s*=)",
         "未经净化的数据写入 HTML 解释上下文可能造成 XSS。", "使用 textContent；确需 HTML 时使用成熟净化库并配置严格 CSP。", "medium"),
    Rule("JS-SQL-004", "疑似 SQL 注入", "high", "CWE-89", ("JavaScript", "TypeScript"),
         r"(?:query|execute)\s*\(\s*`[^`]*(?:SELECT|INSERT|UPDATE|DELETE)[^`]*\$\{",
         "SQL 模板字符串包含动态插值。", "改用参数化查询或 ORM 参数绑定。"),
    Rule("JS-JWT-005", "JWT 仅解码未验证", "high", "CWE-347", ("JavaScript", "TypeScript"),
         r"jwt\.decode\s*\(",
         "仅解码 JWT 不会验证签名，攻击者可以伪造声明。", "使用 jwt.verify，并固定允许的算法、签发者和受众。"),
    Rule("PHP-RCE-001", "PHP 动态执行/命令执行", "critical", "CWE-78", ("PHP",),
         r"\b(?:eval|assert|system|exec|shell_exec|passthru|popen|proc_open)\s*\([^\n]*(?:\$_(?:GET|POST|REQUEST|COOKIE)|filter_input)",
         "HTTP 输入可能直接进入动态代码或系统命令执行函数。", "移除动态执行；命令参数采用严格白名单和 escapeshellarg，并隔离执行权限。"),
    Rule("PHP-SQL-002", "PHP SQL 注入", "high", "CWE-89", ("PHP",),
         r"(?:mysql_query|mysqli_query|->query)\s*\([^\n]*(?:\$_(?:GET|POST|REQUEST)|\.\s*\$)",
         "SQL 查询可能与请求参数直接拼接。", "使用 PDO/mysqli 预编译语句并绑定参数。"),
    Rule("PHP-FILE-003", "动态文件包含", "critical", "CWE-98", ("PHP",),
         r"\b(?:include|include_once|require|require_once)\s*\(?\s*\$_(?:GET|POST|REQUEST)",
         "用户输入控制包含文件路径，可能导致本地或远程文件包含。", "使用固定路由到文件的映射，禁止请求参数直接形成路径。"),
    Rule("PHP-DESER-004", "PHP 不安全反序列化", "critical", "CWE-502", ("PHP",),
         r"\bunserialize\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)",
         "反序列化请求数据可能触发对象注入利用链。", "改用 JSON；必要时使用 allowed_classes=false 并验证完整性。"),
    Rule("JAVA-CMD-001", "Java 命令执行风险", "critical", "CWE-78", ("Java",),
         r"(?:Runtime\.getRuntime\(\)\.exec|new\s+ProcessBuilder)\s*\([^\n]*(?:request|getParameter|args\[)",
         "外部输入可能影响操作系统命令。", "使用参数列表、白名单和最小权限账户，避免通过 Shell 执行。"),
    Rule("JAVA-SQL-002", "Java SQL 注入", "high", "CWE-89", ("Java",),
         r"(?:executeQuery|executeUpdate|execute)\s*\([^\n]*(?:\+\s*(?:request|\w+)|String\.format)",
         "SQL 字符串可能通过拼接构造。", "使用 PreparedStatement 及类型化参数绑定。", "medium"),
    Rule("JAVA-DESER-003", "Java 原生反序列化", "high", "CWE-502", ("Java",),
         r"(?:new\s+ObjectInputStream|\.readObject\s*\()",
         "Java 原生反序列化具有对象注入风险。", "避免反序列化不可信对象；采用安全格式与允许类型列表。", "medium"),
    Rule("GO-CMD-001", "Go 命令执行风险", "high", "CWE-78", ("Go",),
         r"exec\.Command\s*\(\s*['\"](?:sh|bash|cmd)['\"][^\n]*(?:Query|FormValue|\+)",
         "通过 Shell 执行包含外部输入的命令可能导致注入。", "直接调用目标程序并分离参数，对参数进行白名单验证。"),
    Rule("GEN-SECRET-001", "疑似硬编码密钥", "high", "CWE-798", tuple(set(EXT_LANG.values())),
         r"\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|token|private[_-]?key)\b\s*[:=]\s*['\"][^'\"\n]{8,}['\"]",
         "源码中存在疑似长期凭据或密钥。", "将密钥迁移到密钥管理服务或环境变量，立即轮换已经提交过的凭据。", "medium"),
    Rule("GEN-AWS-002", "疑似 AWS Access Key", "critical", "CWE-798", tuple(set(EXT_LANG.values())),
         r"\bAKIA[0-9A-Z]{16}\b",
         "检测到符合 AWS Access Key 格式的字符串。", "立即禁用并轮换密钥，检查云审计日志，将凭据移出源码。"),
    Rule("GEN-WEAKHASH-003", "安全场景使用弱哈希", "medium", "CWE-327", tuple(set(EXT_LANG.values())),
         r"\b(?:md5|sha1|MessageDigest\.getInstance\s*\(\s*['\"]SHA-?1|hashlib\.(?:md5|sha1))\s*\(",
         "MD5/SHA-1 不适合密码存储、签名或完整性保护。", "密码使用 Argon2/bcrypt/scrypt；完整性场景使用 SHA-256 以上算法。", "medium"),
    Rule("GEN-PRIVATE-004", "私钥材料进入源码", "critical", "CWE-321", tuple(set(EXT_LANG.values())),
         r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
         "源码包含私钥材料。", "立即轮换密钥，清理版本历史，并改用专用密钥管理系统。"),
)


def _safe_path(name: str) -> Optional[str]:
    cleaned = name.replace("\\", "/").lstrip("/")
    path = PurePosixPath(cleaned)
    if not cleaned or ".." in path.parts or any(part in IGNORED_PARTS for part in path.parts):
        return None
    return str(path)


def _language(path: str) -> Optional[str]:
    p = PurePosixPath(path.lower())
    if p.name in {"dockerfile", "makefile"}:
        return "Config"
    return EXT_LANG.get(p.suffix)


def _decode(data: bytes) -> str:
    if b"\x00" in data[:2048]:
        return ""
    for encoding in ("utf-8-sig", "utf-8", "gb18030", "latin-1"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


def collect_uploads(uploaded_files: Iterable) -> Tuple[List[Tuple[str, str]], List[str]]:
    collected: List[Tuple[str, str]] = []
    warnings: List[str] = []
    total_size = 0

    def add_file(name: str, data: bytes) -> None:
        nonlocal total_size
        safe_name = _safe_path(name)
        if not safe_name or not _language(safe_name):
            return
        if len(data) > MAX_FILE_SIZE:
            warnings.append("已跳过超大文件：%s" % safe_name)
            return
        total_size += len(data)
        if total_size > MAX_TOTAL_SIZE:
            raise ValueError("上传源码总大小不能超过 30 MB")
        text = _decode(data)
        if text:
            collected.append((safe_name, text))

    for storage in uploaded_files:
        if len(collected) >= MAX_FILES:
            warnings.append("文件数量超过上限，仅扫描前 %d 个文件" % MAX_FILES)
            break
        raw = storage.read()
        filename = storage.filename or "source.txt"
        if filename.lower().endswith(".zip"):
            try:
                with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                    for info in archive.infolist():
                        if info.is_dir() or len(collected) >= MAX_FILES:
                            continue
                        if info.file_size > MAX_FILE_SIZE:
                            warnings.append("已跳过 ZIP 内超大文件：%s" % info.filename)
                            continue
                        add_file(info.filename, archive.read(info))
            except (zipfile.BadZipFile, RuntimeError):
                warnings.append("无法读取 ZIP：%s" % filename)
        else:
            add_file(filename, raw)

    if not collected:
        raise ValueError("没有找到可扫描的源码文件")
    return collected, warnings


def _line_number(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _snippet(lines: List[str], line_no: int) -> Dict:
    start = max(1, line_no - 2)
    end = min(len(lines), line_no + 2)
    return {
        "start": start,
        "highlight": line_no,
        "lines": [{"number": n, "text": lines[n - 1][:500]} for n in range(start, end + 1)],
    }


def scan_sources(files: List[Tuple[str, str]], warnings: Optional[List[str]] = None) -> Dict:
    started = time.perf_counter()
    findings = []
    languages = Counter()
    lines_total = 0
    file_tree = []
    rule_hits = defaultdict(int)

    for path, text in files:
        lang = _language(path)
        if not lang:
            continue
        lines = text.splitlines() or [""]
        lines_total += len(lines)
        languages[lang] += len(lines)
        file_findings = 0
        seen = set()

        for rule in RULES:
            if lang not in rule.languages:
                continue
            try:
                matches = re.finditer(rule.pattern, text, rule.flags)
                for match in matches:
                    line_no = _line_number(text, match.start())
                    dedupe = (rule.id, line_no)
                    if dedupe in seen:
                        continue
                    seen.add(dedupe)
                    file_findings += 1
                    rule_hits[rule.id] += 1
                    fingerprint = hashlib.sha1((path + rule.id + str(line_no)).encode("utf-8")).hexdigest()[:12]
                    findings.append({
                        "id": fingerprint,
                        "ruleId": rule.id,
                        "title": rule.title,
                        "severity": rule.severity,
                        "cwe": rule.cwe,
                        "confidence": rule.confidence,
                        "file": path,
                        "language": lang,
                        "line": line_no,
                        "description": rule.description,
                        "remediation": rule.remediation,
                        "evidence": match.group(0).strip()[:260],
                        "snippet": _snippet(lines, line_no),
                        "status": "open",
                    })
            except re.error:
                continue

        file_tree.append({"path": path, "language": lang, "lines": len(lines), "findings": file_findings})

    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda x: (severity_order.get(x["severity"], 9), x["file"], x["line"]))
    severity = Counter(item["severity"] for item in findings)
    weighted = severity["critical"] * 18 + severity["high"] * 9 + severity["medium"] * 3 + severity["low"]
    score = max(0, min(100, round(100 - min(92, weighted * 1.35))))
    duration_ms = round((time.perf_counter() - started) * 1000)

    return {
        "scanId": hashlib.sha1((str(time.time_ns()) + str(len(files))).encode()).hexdigest()[:10].upper(),
        "status": "completed",
        "createdAt": time.strftime("%Y-%m-%d %H:%M:%S"),
        "durationMs": duration_ms,
        "score": score,
        "summary": {
            "files": len(files),
            "lines": lines_total,
            "findings": len(findings),
            "critical": severity["critical"],
            "high": severity["high"],
            "medium": severity["medium"],
            "low": severity["low"],
        },
        "languages": [{"name": name, "lines": count} for name, count in languages.most_common()],
        "files": sorted(file_tree, key=lambda x: (-x["findings"], x["path"])),
        "findings": findings,
        "warnings": warnings or [],
        "engine": {"name": "Sentinel SAST", "version": "1.0.0", "rules": len(RULES)},
    }


DEMO_FILES = [
    ("backend/app.py", """from flask import Flask, request\nimport os, pickle, requests\n\napp = Flask(__name__)\nADMIN_TOKEN = \"super-secret-token-2026\"\n\n@app.get('/ping')\ndef ping():\n    host = request.args.get('host')\n    return os.system('ping -n 1 ' + host)\n\n@app.post('/restore')\ndef restore():\n    return pickle.loads(request.data)\n\n@app.get('/proxy')\ndef proxy():\n    return requests.get(request.args['url'], verify=False).text\n\napp.run(debug=True)\n"""),
    ("frontend/profile.js", """export function renderProfile(user) {\n  document.querySelector('#bio').innerHTML = user.bio;\n}\n\nexport function runAction(action) {\n  return eval(action);\n}\n\nconst api_key = \"AKIAIOSFODNN7EXAMPLE\";\n"""),
    ("legacy/user.php", """<?php\n$id = $_GET['id'];\n$db->query(\"SELECT * FROM users WHERE id = \" . $id);\ninclude $_GET['page'];\nsystem($_POST['cmd']);\n$data = unserialize($_COOKIE['profile']);\n?>\n"""),
]
