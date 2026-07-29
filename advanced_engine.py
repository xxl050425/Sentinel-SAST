"""Scalable upload ingestion and multi-source vulnerability scanning."""

from __future__ import annotations

import codecs
import hashlib
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
import urllib.parse
import urllib.request
import zipfile
import zlib
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

from audit_engine import DEMO_FILES, EXT_LANG, IGNORED_PARTS, RULES, Rule
from cve_catalog import CVE_CATALOG
from network_utils import secure_urlopen, validate_target_url
from scan_jobs import ScanCancelled
from vulnerability_db import VULNERABILITY_DB


ENGINE_VERSION = "2.2.2"
CHUNK_SIZE = 1024 * 1024
MAX_UPLOAD_BYTES = int(os.environ.get("SENTINEL_MAX_UPLOAD_BYTES", str(4 * 1024 ** 3)))
MAX_EXTRACTED_BYTES = int(os.environ.get("SENTINEL_MAX_EXTRACTED_BYTES", str(8 * 1024 ** 3)))
MAX_MEMBER_BYTES = int(os.environ.get("SENTINEL_MAX_MEMBER_BYTES", str(2 * 1024 ** 3)))
MAX_FILES = int(os.environ.get("SENTINEL_MAX_FILES", "100000"))
MAX_ARCHIVE_DEPTH = int(os.environ.get("SENTINEL_MAX_ARCHIVE_DEPTH", "5"))
MAX_COMPRESSION_RATIO = int(os.environ.get("SENTINEL_MAX_COMPRESSION_RATIO", "500"))
MAX_FINDINGS = int(os.environ.get("SENTINEL_MAX_FINDINGS", "50000"))
MAX_MANIFEST_BYTES = int(os.environ.get("SENTINEL_MAX_MANIFEST_BYTES", str(32 * 1024 ** 2)))
SMALL_FILE_BYTES = int(os.environ.get("SENTINEL_SMALL_FILE_BYTES", str(16 * 1024 ** 2)))

ProgressCallback = Optional[Callable[[int, str], None]]
CancellationCallback = Optional[Callable[[], bool]]


def _checkpoint(progress: ProgressCallback, cancelled: CancellationCallback, value: int, stage: str) -> None:
    if cancelled and cancelled():
        raise ScanCancelled()
    if progress:
        progress(value, stage)


MANIFEST_NAMES = {
    "requirements.txt", "requirements-dev.txt", "pipfile.lock", "poetry.lock", "pyproject.toml",
    "package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
    "pom.xml", "build.gradle", "build.gradle.kts", "go.mod", "go.sum",
    "composer.json", "composer.lock", "cargo.lock", "gemfile.lock", "packages.lock.json", "packages.config",
    "bom.json", "sbom.json", "bom.xml", "sbom.xml", "spdx.json",
}
ARCHIVE_SUFFIXES = (".zip", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz", ".7z")
EXTRA_EXT_LANG = {
    ".html": "JavaScript", ".htm": "JavaScript", ".jsp": "Java", ".jspx": "Java",
    ".kt": "Java", ".kts": "Java", ".gradle": "Config", ".tf": "Config",
    ".toml": "Config", ".properties": "Config", ".config": "Config",
    ".txt": "Config", ".css": "Config", ".md": "Config",
}


EXTRA_RULES: Sequence[Rule] = (
    Rule("PY-PATH-009", "潜在路径穿越", "high", "CWE-22", ("Python",),
         r"(?:open|send_file|send_from_directory|Path)\s*\([^\n]*(?:request\.|args\[|form\[|query)",
         "外部输入可能直接参与文件路径构造，攻击者可尝试越权读取或覆盖文件。",
         "对路径做规范化后校验其仍位于允许根目录内，并将可访问文件映射为固定标识。", "medium"),
    Rule("PY-SSRF-010", "服务端请求伪造入口", "high", "CWE-918", ("Python",),
         r"(?:requests|httpx)\.(?:get|post|put|delete|request)\s*\([^\n]*(?:request\.|args\[|form\[|url)",
         "用户可控 URL 可能使服务端访问内网、云元数据或本机管理接口。",
         "仅允许预定义协议、域名和端口；解析 DNS 后再次校验目标 IP，并禁止重定向到私网。", "medium"),
    Rule("PY-TEMPLATE-011", "服务端模板注入候选点", "critical", "CWE-1336", ("Python",),
         r"(?:render_template_string|Template)\s*\([^\n]*(?:request\.|args\[|form\[|input)",
         "外部输入进入模板源码解释器时可能形成服务端模板注入。",
         "模板内容必须固定，外部数据只能作为模板变量传入并启用自动转义。", "high"),
    Rule("PY-XXE-012", "不安全 XML 解析", "high", "CWE-611", ("Python",),
         r"(?:xml\.etree\.ElementTree|lxml\.etree|xml\.dom\.minidom)\.(?:parse|fromstring)\s*\(",
         "通用 XML 解析器可能允许外部实体或超大实体扩展。",
         "使用 defusedxml，禁用 DTD、外部实体和网络访问。", "medium"),
    Rule("JS-PATH-006", "Node.js 路径穿越候选点", "high", "CWE-22", ("JavaScript", "TypeScript"),
         r"(?:readFile|readFileSync|createReadStream|sendFile)\s*\([^\n]*(?:req\.|request\.|params|query|body)",
         "请求参数可能控制服务器文件访问路径。",
         "使用固定根目录和文件标识映射，并在 realpath 后验证目录边界。", "medium"),
    Rule("JS-SSRF-007", "Node.js SSRF 候选点", "high", "CWE-918", ("JavaScript", "TypeScript"),
         r"(?:axios\.(?:get|post)|fetch|https?\.request)\s*\([^\n]*(?:req\.|request\.|params|query|body|url)",
         "外部 URL 可能被后端请求客户端直接访问。",
         "使用目标白名单并阻断回环、链路本地、内网和云元数据地址。", "medium"),
    Rule("JS-PROTO-008", "原型污染候选点", "high", "CWE-1321", ("JavaScript", "TypeScript"),
         r"(?:Object\.assign|merge|defaultsDeep|set)\s*\([^\n]*(?:req\.|request\.|body|query)",
         "不可信对象被深度合并时可能通过 __proto__/constructor/prototype 污染对象原型。",
         "拒绝危险键，使用无原型对象并升级存在原型污染历史的依赖。", "medium"),
    Rule("JAVA-XXE-004", "Java XML 外部实体风险", "high", "CWE-611", ("Java",),
         r"(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory)\.newInstance\s*\(",
         "XML 工厂若未显式关闭外部实体和 DTD，可能读取本地文件或访问内网。",
         "关闭 DOCTYPE、外部通用实体、外部参数实体和外部 schema 访问。", "medium"),
    Rule("JAVA-PATH-005", "Java 路径穿越候选点", "high", "CWE-22", ("Java",),
         r"new\s+(?:File|FileInputStream|FileOutputStream)\s*\([^\n]*(?:request|getParameter|param)",
         "HTTP 参数可能参与本地文件路径构造。",
         "使用固定根目录，normalize/realpath 后验证 startsWith(root)。", "medium"),
    Rule("CS-CMD-001", "C# 命令注入候选点", "critical", "CWE-78", ("C#",),
         r"Process\.Start\s*\([^\n]*(?:Request|Query|Form|Params|\+)",
         "外部输入可能影响进程启动参数。",
         "固定可执行程序，使用 ArgumentList 分离参数并执行白名单校验。", "medium"),
    Rule("CS-DESER-002", "C# 不安全反序列化", "critical", "CWE-502", ("C#",),
         r"(?:BinaryFormatter|LosFormatter|NetDataContractSerializer|ObjectStateFormatter)\b",
         "危险反序列化器可在处理不可信数据时触发对象构造利用链。",
         "移除危险序列化器，采用 JSON 且限制可反序列化类型。", "high"),
    Rule("CPP-BOUNDS-001", "不安全内存复制函数", "high", "CWE-120", ("C/C++",),
         r"\b(?:strcpy|strcat|gets|sprintf|scanf\s*\(\s*['\"]%s)\s*\(",
         "未绑定目标缓冲区长度的复制或格式化操作可能造成栈/堆溢出。",
         "使用显式容量的接口并在写入前验证长度；优先采用安全容器。", "medium"),
    Rule("CPP-FMT-002", "格式化字符串候选点", "high", "CWE-134", ("C/C++",),
         r"\b(?:printf|fprintf|syslog)\s*\(\s*(?!['\"])",
         "非字面量格式字符串可能使攻击者读取或写入进程内存。",
         "使用固定格式串，例如 printf(\"%s\", input)。", "medium"),
    Rule("RUBY-CMD-001", "Ruby 命令注入候选点", "critical", "CWE-78", ("Ruby",),
         r"(?:system|exec|IO\.popen)\s*\([^\n]*(?:params\[|gets|ARGV|#\{)",
         "外部输入可能被拼入系统命令。",
         "使用参数数组调用固定程序，并对白名单参数进行类型和范围校验。", "medium"),
    Rule("CONFIG-CORS-001", "宽松跨域配置", "medium", "CWE-942", ("Config", "JavaScript", "TypeScript", "Python"),
         r"(?:Access-Control-Allow-Origin|allow_origins|origin)\s*[:=]\s*['\"]?\*",
         "允许任意源访问可能扩大敏感接口的跨域攻击面。",
         "配置明确的可信源列表，携带凭据时禁止使用通配符。", "medium"),
    Rule("CONFIG-DOCKER-002", "容器特权模式", "high", "CWE-250", ("Config",),
         r"\bprivileged\s*:\s*true\b",
         "特权容器拥有接近宿主机的设备和内核访问能力。",
         "关闭 privileged，仅授予必要 capability，并启用只读根文件系统。", "high"),
    Rule("CONFIG-K8S-003", "Kubernetes 允许提权", "high", "CWE-250", ("Config",),
         r"allowPrivilegeEscalation\s*:\s*true",
         "容器进程可通过 setuid 或其他方式获得更高权限。",
         "设置 allowPrivilegeEscalation: false，并配置非 root 用户与 seccomp。", "high"),
)


@dataclass
class SourceFile:
    path: str
    disk_path: Path
    size: int
    language: str
    sha256: str


@dataclass(frozen=True)
class Dependency:
    ecosystem: str
    name: str
    version: str
    file: str
    line: int = 1
    cpe: Optional[str] = None


def _tracking_key(*parts: object) -> str:
    normalised = "|".join(" ".join(str(part or "").replace("\\", "/").lower().split()) for part in parts)
    return hashlib.sha1(normalised.encode("utf-8")).hexdigest()[:20]


def _safe_path(name: str) -> Optional[str]:
    cleaned = (name or "").replace("\\", "/").lstrip("/")
    path = PurePosixPath(cleaned)
    lowered = {part.lower() for part in path.parts}
    if not cleaned or ".." in path.parts or lowered.intersection({part.lower() for part in IGNORED_PARTS}):
        return None
    return str(path)


def _language(path: str) -> Optional[str]:
    p = PurePosixPath(path.lower())
    if p.name in MANIFEST_NAMES or p.name.endswith((".spdx.json", ".cdx.json")) or p.suffix in {".csproj", ".fsproj", ".vbproj"} or (p.name.startswith("requirements") and p.suffix == ".txt"):
        return "Dependency"
    if p.name in {"dockerfile", "makefile", "jenkinsfile"}:
        return "Config"
    return EXTRA_EXT_LANG.get(p.suffix) or EXT_LANG.get(p.suffix)


def _is_archive(path: str) -> bool:
    lower = path.lower()
    return any(lower.endswith(suffix) for suffix in ARCHIVE_SUFFIXES)


def _copy_stream(source, destination: Path, limit: int, cancelled: CancellationCallback = None) -> Tuple[int, str]:
    digest = hashlib.sha256()
    total = 0
    with destination.open("wb") as output:
        while True:
            if cancelled and cancelled():
                raise ScanCancelled()
            chunk = source.read(CHUNK_SIZE)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise ValueError("文件超过允许大小（%d 字节）" % limit)
            output.write(chunk)
            digest.update(chunk)
    return total, digest.hexdigest()


class UploadCorpus:
    def __init__(self, uploaded_files: Iterable, progress: ProgressCallback = None, cancelled: CancellationCallback = None) -> None:
        self.uploaded_files = list(uploaded_files)
        self.progress = progress
        self.cancelled = cancelled
        self.temp = None
        self.root = None
        self.files: List[SourceFile] = []
        self.warnings: List[str] = []
        self.input_bytes = 0
        self.extracted_bytes = 0
        self.archives = 0
        self.skipped = 0
        self._names = Counter()
        self._temp_counter = 0

    def __enter__(self) -> "UploadCorpus":
        self.temp = tempfile.TemporaryDirectory(prefix="sentinel-sast-")
        self.root = Path(self.temp.name)
        try:
            for index, storage in enumerate(self.uploaded_files):
                _checkpoint(
                    self.progress,
                    self.cancelled,
                    8 + int(24 * index / max(len(self.uploaded_files), 1)),
                    "正在读取源码文件（%d/%d）" % (index + 1, len(self.uploaded_files)),
                )
                filename = _safe_path(getattr(storage, "filename", "") or "source-%d.txt" % index)
                if not filename:
                    self.skipped += 1
                    continue
                disk_path = self.root / ("upload-%06d.bin" % index)
                size, _ = _copy_stream(storage.stream, disk_path, MAX_UPLOAD_BYTES, self.cancelled)
                self.input_bytes += size
                if self.input_bytes > MAX_UPLOAD_BYTES:
                    raise ValueError("上传内容总大小超过平台限制")
                if _is_archive(filename):
                    self._extract_archive(disk_path, filename, 0)
                else:
                    self._add_source(filename, disk_path, size)
            if not self.files:
                raise ValueError("没有找到可扫描的源码或依赖清单")
            return self
        except Exception:
            self.temp.cleanup()
            raise

    def __exit__(self, *_args) -> None:
        if self.temp:
            self.temp.cleanup()

    def _unique_name(self, display_path: str) -> str:
        count = self._names[display_path]
        self._names[display_path] += 1
        return display_path if count == 0 else "%s#%d" % (display_path, count + 1)

    def _add_source(self, display_path: str, disk_path: Path, size: int, digest: Optional[str] = None) -> None:
        language = _language(display_path)
        if not language:
            self.skipped += 1
            return
        if len(self.files) >= MAX_FILES:
            raise ValueError("可扫描文件数量超过上限 %d" % MAX_FILES)
        if size > MAX_MEMBER_BYTES:
            self.warnings.append("已跳过超大成员：%s" % display_path)
            self.skipped += 1
            return
        if digest is None:
            digest_obj = hashlib.sha256()
            with disk_path.open("rb") as stream:
                for chunk in iter(lambda: stream.read(CHUNK_SIZE), b""):
                    digest_obj.update(chunk)
            digest = digest_obj.hexdigest()
        self.files.append(SourceFile(self._unique_name(display_path), disk_path, size, language, digest))

    def _reserve_member(self, display_path: str, size: int, packed_size: int = 0) -> bool:
        if size < 0 or size > MAX_MEMBER_BYTES:
            self.warnings.append("已跳过超大压缩成员：%s" % display_path)
            self.skipped += 1
            return False
        if packed_size > 0 and size > 10 * 1024 ** 2 and size / max(packed_size, 1) > MAX_COMPRESSION_RATIO:
            self.warnings.append("疑似压缩炸弹，已跳过：%s" % display_path)
            self.skipped += 1
            return False
        if self.extracted_bytes + size > MAX_EXTRACTED_BYTES:
            raise ValueError("压缩包解压后总大小超过安全上限")
        self.extracted_bytes += size
        return True

    def _member_destination(self) -> Path:
        self._temp_counter += 1
        return self.root / ("member-%08d.bin" % self._temp_counter)

    def _extract_archive(self, archive_path: Path, display_name: str, depth: int) -> None:
        _checkpoint(self.progress, self.cancelled, 30, "正在安全解压 %s" % display_name)
        if depth >= MAX_ARCHIVE_DEPTH:
            self.warnings.append("嵌套压缩包深度超过上限：%s" % display_name)
            return
        self.archives += 1
        lower = display_name.lower()
        try:
            if lower.endswith(".zip"):
                with zipfile.ZipFile(str(archive_path)) as archive:
                    for info in archive.infolist():
                        if self.cancelled and self.cancelled():
                            raise ScanCancelled()
                        member = _safe_path(info.filename)
                        if info.is_dir() or not member:
                            continue
                        shown = "%s!/%s" % (display_name, member)
                        if not (_language(member) or _is_archive(member)):
                            self.skipped += 1
                            continue
                        if not self._reserve_member(shown, info.file_size, info.compress_size):
                            continue
                        destination = self._member_destination()
                        with archive.open(info, "r") as stream:
                            size, digest = _copy_stream(stream, destination, min(MAX_MEMBER_BYTES, info.file_size + CHUNK_SIZE), self.cancelled)
                        if _is_archive(member):
                            self._extract_archive(destination, shown, depth + 1)
                        else:
                            self._add_source(shown, destination, size, digest)
                return
            if lower.endswith(".7z"):
                try:
                    import py7zr  # type: ignore
                except ImportError:
                    self.warnings.append("检测到 7z；安装 py7zr 后可自动解压分析：%s" % display_name)
                    return
                extract_root = self.root / ("seven-%d" % self.archives)
                extract_root.mkdir()
                with py7zr.SevenZipFile(str(archive_path), mode="r") as archive:
                    targets = []
                    for info in archive.list():
                        if self.cancelled and self.cancelled():
                            raise ScanCancelled()
                        member = _safe_path(getattr(info, "filename", ""))
                        if not member or getattr(info, "is_directory", False):
                            continue
                        if not (_language(member) or _is_archive(member)):
                            self.skipped += 1
                            continue
                        shown = "%s!/%s" % (display_name, member)
                        size = int(getattr(info, "uncompressed", 0) or 0)
                        packed = int(getattr(info, "compressed", 0) or 0)
                        if self._reserve_member(shown, size, packed):
                            targets.append(getattr(info, "filename"))
                    if targets:
                        archive.extract(path=str(extract_root), targets=targets)
                for item in extract_root.rglob("*"):
                    if self.cancelled and self.cancelled():
                        raise ScanCancelled()
                    if not item.is_file():
                        continue
                    try:
                        item.resolve().relative_to(extract_root.resolve())
                    except ValueError:
                        self.warnings.append("7z 成员越过解压目录，已跳过：%s" % item)
                        continue
                    relative = _safe_path(str(item.relative_to(extract_root)))
                    if not relative:
                        continue
                    shown = "%s!/%s" % (display_name, relative)
                    size = item.stat().st_size
                    if _is_archive(relative):
                        self._extract_archive(item, shown, depth + 1)
                    else:
                        self._add_source(shown, item, size)
                return
            with tarfile.open(str(archive_path), mode="r:*") as archive:
                for info in archive:
                    if self.cancelled and self.cancelled():
                        raise ScanCancelled()
                    member = _safe_path(info.name)
                    if not info.isfile() or not member:
                        continue
                    shown = "%s!/%s" % (display_name, member)
                    if not (_language(member) or _is_archive(member)):
                        self.skipped += 1
                        continue
                    if not self._reserve_member(shown, info.size):
                        continue
                    source = archive.extractfile(info)
                    if source is None:
                        continue
                    destination = self._member_destination()
                    with source:
                        size, digest = _copy_stream(source, destination, min(MAX_MEMBER_BYTES, info.size + CHUNK_SIZE), self.cancelled)
                    if _is_archive(member):
                        self._extract_archive(destination, shown, depth + 1)
                    else:
                        self._add_source(shown, destination, size, digest)
        except ScanCancelled:
            raise
        except (zipfile.BadZipFile, tarfile.TarError, zlib.error, EOFError, OSError, RuntimeError, ValueError) as exc:
            self.warnings.append("无法读取压缩包 %s：%s" % (display_name, exc))

    def stats(self) -> dict:
        return {
            "inputBytes": self.input_bytes,
            "extractedBytes": self.extracted_bytes,
            "archives": self.archives,
            "acceptedFiles": len(self.files),
            "skippedFiles": self.skipped,
            "limits": {
                "maxUploadBytes": MAX_UPLOAD_BYTES,
                "maxExtractedBytes": MAX_EXTRACTED_BYTES,
                "maxFiles": MAX_FILES,
                "maxArchiveDepth": MAX_ARCHIVE_DEPTH,
            },
        }


def _encoding(path: Path) -> Optional[str]:
    with path.open("rb") as stream:
        head = stream.read(65536)
    if b"\x00" in head[:4096]:
        return None
    for encoding in ("utf-8-sig", "utf-8", "gb18030"):
        try:
            head.decode(encoding)
            return encoding
        except UnicodeDecodeError:
            pass
    return "latin-1"


def _iter_lines(path: Path, encoding: str) -> Iterator[Tuple[int, str]]:
    decoder = codecs.getincrementaldecoder(encoding)(errors="replace")
    pending = ""
    number = 0
    with path.open("rb") as stream:
        while True:
            chunk = stream.read(CHUNK_SIZE)
            if not chunk:
                pending += decoder.decode(b"", final=True)
                if pending:
                    number += 1
                    yield number, pending.rstrip("\r")
                break
            pending += decoder.decode(chunk)
            while "\n" in pending:
                line, pending = pending.split("\n", 1)
                number += 1
                yield number, line.rstrip("\r")
            # A generated/minified file may contain a multi-gigabyte logical line.
            # Bound memory while keeping overlapping text for regex matching.
            if len(pending) > 4 * CHUNK_SIZE:
                number += 1
                yield number, pending[:4 * CHUNK_SIZE]
                pending = pending[-8192:]


def _dynamic_rules() -> List[Rule]:
    result = []
    for item in VULNERABILITY_DB.dynamic_rules():
        try:
            re.compile(item["pattern"], re.IGNORECASE)
            result.append(Rule(
                item["id"], item["title"], item["severity"], item["cwe"], tuple(item["languages"]),
                item["pattern"], item["description"], item["remediation"], item.get("confidence", "medium"),
            ))
        except (KeyError, re.error, TypeError):
            continue
    return result


EXPLOIT_GUIDE = {
    "CWE-78": ("命令执行函数", "; whoami  或 Windows: & whoami", "攻击者能控制命令或命令参数", "执行任意系统命令"),
    "CWE-89": ("数据库查询执行点", "' OR '1'='1'--", "输入未经参数化绑定进入 SQL", "读取、篡改或删除数据库数据"),
    "CWE-79": ("HTML/DOM 渲染点", "<img src=x onerror=alert(document.domain)>", "攻击数据能到达浏览器 HTML 上下文", "窃取会话或以用户身份执行操作"),
    "CWE-22": ("文件系统访问函数", "../../../../etc/passwd  或 ..\\..\\Windows\\win.ini", "攻击者控制路径且缺少根目录边界校验", "越权读取或覆盖服务器文件"),
    "CWE-918": ("服务端 HTTP 客户端", "http://127.0.0.1:80/ 或 http://169.254.169.254/", "攻击者控制目标 URL/主机", "探测内网、访问元数据或管理接口"),
    "CWE-502": ("对象反序列化入口", "使用目标语言的无害探测对象验证类型实例化", "不可信字节流进入危险反序列化器且存在可用 gadget", "任意代码执行或业务逻辑绕过"),
    "CWE-95": ("动态代码解释器", "1+1（无害探测），确认后再按目标语法构造输入", "攻击者控制被 eval/exec 的字符串", "在应用进程权限下执行代码"),
    "CWE-611": ("XML 解析入口", "<!DOCTYPE x [<!ENTITY e SYSTEM \"file:///etc/hostname\">]><x>&e;</x>", "解析器允许 DTD/外部实体", "读取本地文件或发起服务端请求"),
    "CWE-798": ("硬编码凭据使用位置", "使用泄露凭据对对应测试环境执行最小权限认证验证", "凭据仍有效且可访问目标服务", "未授权访问关联服务"),
    "CWE-120": ("无边界内存写入", "逐步增加输入长度并在调试器/ASAN 下观察崩溃", "输入长度可控且目标缓冲区固定", "进程崩溃，特定条件下可代码执行"),
    "CWE-134": ("格式字符串参数", "%p.%p.%p（只读探测）", "攻击者控制格式串而非普通参数", "内存泄露，特定条件下任意写"),
    "CWE-1336": ("服务器模板源码", "{{7*7}} 或 ${7*7}（按模板引擎选择）", "攻击者输入被当作模板而非变量", "敏感信息泄露或服务端代码执行"),
    "CWE-1321": ("对象深度合并/属性写入", "{\"__proto__\":{\"sentinelProbe\":true}}", "危险键可进入递归合并逻辑", "权限绕过、拒绝服务或后续代码执行"),
}


VULNERABILITY_TYPES = {
    "CWE-78": "操作系统命令注入",
    "CWE-89": "SQL 注入",
    "CWE-79": "跨站脚本（XSS）",
    "CWE-22": "路径穿越 / 任意文件访问",
    "CWE-918": "服务端请求伪造（SSRF）",
    "CWE-502": "不安全反序列化",
    "CWE-95": "动态代码注入",
    "CWE-611": "XML 外部实体注入（XXE）",
    "CWE-798": "硬编码凭据泄露",
    "CWE-120": "内存越界写入",
    "CWE-134": "格式化字符串漏洞",
    "CWE-1336": "服务端模板注入（SSTI）",
    "CWE-1321": "原型污染",
}


SOURCE_MARKERS = (
    (r"\b(?:location\.(?:hash|search|href)|document\.(?:URL|documentURI|referrer|cookie)|URLSearchParams)\b", "浏览器 URL/DOM 可控输入"),
    (r"\b(?:fetch\s*\(|axios\.|response\.(?:data|json)|\.json\s*\(\))", "HTTP 接口响应数据"),
    (r"\b(?:request\.[\w.]+|req\.[\w.]+|params?\[[^]]+\]|args\[[^]]+\])", "HTTP 请求参数"),
    (r"\$_(?:GET|POST|REQUEST|COOKIE)\[[^]]+\]", "PHP 请求参数"),
    (r"\b(?:input\s*\(|sys\.argv|ARGV|FormValue|Query\s*\(|getParameter)\b", "进程或框架外部输入"),
)


def _vulnerability_type(rule: Rule, evidence: str) -> str:
    if rule.cwe == "CWE-79" and re.search(r"innerHTML|document\.write|dangerouslySetInnerHTML|v-html", evidence, re.I):
        return "DOM 型跨站脚本（DOM XSS）"
    return VULNERABILITY_TYPES.get(rule.cwe, rule.title)


def _source_marker(context: str) -> Tuple[str, bool]:
    for pattern, label in SOURCE_MARKERS:
        match = re.search(pattern, context, re.I)
        if match:
            return "%s：%s" % (label, match.group(0)[:160]), True
    return "尚未在当前前后文中定位到外部输入，需继续追踪右值变量的定义与调用者", False


def _exploit_chain(rule: Rule, entry: str, sink: str, payload: str, source_found: bool) -> List[dict]:
    if rule.cwe == "CWE-79":
        delivery = "把探测载荷写入上述输入来源；若来源是接口响应，则先定位创建/修改该字段的请求，再访问漏洞页面。"
        return [
            {"step": 1, "title": "取得输入控制权", "action": entry, "expected": "确认攻击者能影响到达页面的数据值。"},
            {"step": 2, "title": "确认数据流", "action": "从输入变量逐级追踪赋值、拼接、解码和模板处理，直到 %s。" % sink, "expected": "中间过程没有 HTML 净化或上下文编码。"},
            {"step": 3, "title": "投递无害 PoC", "action": delivery + " 使用载荷：%s" % payload, "expected": "载荷原样进入 HTML 解释上下文。"},
            {"step": 4, "title": "触发与判定", "action": "在隔离浏览器中打开对应页面并触发渲染。", "expected": "页面根节点出现 data-sentinel-xss=confirmed，控制台无 CSP 阻断。"},
            {"step": 5, "title": "验证权限影响", "action": "检查脚本能否读取同源 DOM、localStorage，以及以当前用户身份调用同源敏感接口。", "expected": "确定受害用户权限范围；不要把仅能执行前端脚本误报成服务器 RCE。"},
        ]
    return [
        {"step": 1, "title": "确认输入控制权", "action": entry, "expected": "攻击者可重复控制该输入。"},
        {"step": 2, "title": "确认可达数据流", "action": "沿赋值、参数传递和拼接追踪到敏感汇点：%s" % sink, "expected": "到达汇点前不存在有效白名单、参数化或净化。"},
        {"step": 3, "title": "发送最小验证载荷", "action": payload, "expected": "产生可回滚、无破坏性的差异化响应或副作用。"},
        {"step": 4, "title": "复现与定界", "action": "从干净状态重复请求并记录输入、响应、日志与运行权限。", "expected": "结果可稳定复现，并确认影响边界。"},
    ]


def _exploit(rule: Rule, path: str, line_no: int, evidence: str, context: str) -> dict:
    sink, payload, preconditions, impact = EXPLOIT_GUIDE.get(
        rule.cwe, ("规则命中的敏感操作", "根据数据类型构造最小无害探测值", "外部输入能够到达该操作", rule.description)
    )
    entry, source_found = _source_marker(context)
    vulnerability_type = _vulnerability_type(rule, evidence)
    if rule.cwe == "CWE-79":
        payload = '<img src=x onerror="document.documentElement.dataset.sentinelXss=\'confirmed\'">'
    exploitability = "高可能可利用，仍需动态复现" if source_found else "候选点，尚缺输入可控性证据"
    missing_evidence = [] if source_found else ["右值变量的定义位置", "外部用户控制该变量的请求或存储入口", "输入到敏感汇点之间是否经过净化"]
    return {
        "vulnerabilityType": vulnerability_type,
        "exploitability": exploitability,
        "exploitPoint": "%s:%d 的 %s" % (path, line_no, sink),
        "entryPoint": entry,
        "sink": evidence[:260],
        "attackPath": [entry, "参数传递/拼接", sink],
        "preconditions": preconditions,
        "validationPayload": payload,
        "impact": impact,
        "verification": "按完整链路逐步执行；只有输入可控、数据流可达且成功判据成立时，才将该发现升级为已确认漏洞。",
        "exploitChain": _exploit_chain(rule, entry, evidence[:260] or sink, payload, source_found),
        "successIndicators": [
            "无害探测值稳定到达敏感汇点",
            "应用出现与载荷对应且可重复的响应、DOM 标记或副作用",
            "移除载荷后现象消失，排除缓存和环境噪声",
        ],
        "escalationConditions": [
            "受害者具有可被该漏洞继承的登录态或高权限",
            "目标功能允许访问敏感数据或执行敏感操作",
            "缺少二次认证、严格 CSP、HttpOnly 等纵深防护",
        ] if rule.cwe == "CWE-79" else ["应用进程或当前用户拥有可扩大影响的权限", "敏感操作无需额外认证或隔离边界"],
        "missingEvidence": missing_evidence,
        "boundary": "静态命中只能证明危险操作存在；完整接管结论必须由可控输入、可达调用链、动态成功判据和实际权限共同证明。",
    }


def _context_windows(path: Path, encoding: str):
    iterator = iter(_iter_lines(path, encoding))
    previous = deque(maxlen=2)
    ahead = deque()
    for _index in range(3):
        try:
            ahead.append(next(iterator))
        except StopIteration:
            break
    while ahead:
        current = ahead.popleft()
        window = list(previous) + [current] + list(ahead)[:2]
        yield current[0], current[1], window
        previous.append(current)
        try:
            ahead.append(next(iterator))
        except StopIteration:
            pass


def _snippet(window: Sequence[Tuple[int, str]], line_no: int) -> dict:
    lines = [{"number": number, "text": text[:1000]} for number, text in window]
    return {"start": lines[0]["number"], "highlight": line_no, "lines": lines}


class _ScanLineFilter:
    """Mask non-executable text while preserving offsets used in findings."""

    _SCRIPT_OPEN = re.compile(r"<script\b[^>]*>", re.I)
    _SCRIPT_CLOSE = re.compile(r"</script\s*>", re.I)
    _SCRIPT_TYPE = re.compile(r"\btype\s*=\s*(['\"])(.*?)\1", re.I)
    _EVENT_HANDLER = re.compile(r"\bon[a-z][\w:-]*\s*=\s*(['\"])(.*?)\1", re.I)
    _JAVASCRIPT_URL = re.compile(r"\b(?:href|src|action)\s*=\s*(['\"])\s*javascript\s*:(.*?)\1", re.I)
    _C_STYLE_LANGUAGES = {"JavaScript", "TypeScript", "Vue", "Java", "C#", "C/C++"}

    def __init__(self, source: SourceFile) -> None:
        self.language = source.language
        self.is_html = PurePosixPath(source.path.lower()).suffix in {".html", ".htm"}
        self.html_script_mode: Optional[str] = None
        self.block_comment = False

    @staticmethod
    def _keep(output: List[str], line: str, start: int, end: int) -> None:
        output[start:end] = line[start:end]

    @classmethod
    def _script_is_executable(cls, tag: str) -> bool:
        match = cls._SCRIPT_TYPE.search(tag)
        if not match:
            return True
        script_type = match.group(2).strip().lower()
        return script_type == "module" or "javascript" in script_type or "ecmascript" in script_type

    def _mask_html(self, line: str) -> str:
        output = [" "] * len(line)
        position = 0
        while position < len(line):
            if self.html_script_mode is not None:
                close = self._SCRIPT_CLOSE.search(line, position)
                end = close.start() if close else len(line)
                if self.html_script_mode == "code":
                    self._keep(output, line, position, end)
                if not close:
                    break
                self.html_script_mode = None
                position = close.end()
                continue

            opening = self._SCRIPT_OPEN.search(line, position)
            if not opening:
                break
            self.html_script_mode = "code" if self._script_is_executable(opening.group(0)) else "data"
            position = opening.end()

        for pattern in (self._EVENT_HANDLER, self._JAVASCRIPT_URL):
            for match in pattern.finditer(line):
                self._keep(output, line, match.start(2), match.end(2))
        return "".join(output)

    def _mask_c_style_comments(self, line: str) -> str:
        output = list(line)
        quote = None
        escaped = False
        index = 0
        while index < len(line):
            if self.block_comment:
                end = line.find("*/", index)
                if end < 0:
                    output[index:] = " " * (len(line) - index)
                    break
                output[index:end + 2] = " " * (end + 2 - index)
                self.block_comment = False
                index = end + 2
                continue
            char = line[index]
            if quote:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == quote:
                    quote = None
                index += 1
                continue
            if char in {"'", '"', "`"}:
                quote = char
                index += 1
                continue
            if line.startswith("//", index):
                output[index:] = " " * (len(line) - index)
                break
            if line.startswith("/*", index):
                end = line.find("*/", index + 2)
                if end < 0:
                    output[index:] = " " * (len(line) - index)
                    self.block_comment = True
                    break
                output[index:end + 2] = " " * (end + 2 - index)
                index = end + 2
                continue
            index += 1
        return "".join(output)

    def apply(self, line: str) -> str:
        filtered = self._mask_html(line) if self.is_html else line
        if self.language in self._C_STYLE_LANGUAGES:
            filtered = self._mask_c_style_comments(filtered)
        return filtered


def _scan_code(
    files: Sequence[SourceFile],
    rules: Sequence[Rule],
    progress: ProgressCallback = None,
    cancelled: CancellationCallback = None,
) -> Tuple[List[dict], List[dict], Counter, int, Dict[str, int], List[str]]:
    findings: List[dict] = []
    file_tree = []
    languages = Counter()
    total_lines = 0
    rule_hits = defaultdict(int)
    warnings = []
    by_language = defaultdict(list)
    for rule in rules:
        try:
            compiled = re.compile(rule.pattern, rule.flags)
        except re.error:
            continue
        for language in rule.languages:
            by_language[language].append((rule, compiled))

    source_count = max(len(files), 1)
    for source_index, source in enumerate(files):
        _checkpoint(
            progress,
            cancelled,
            42 + int(30 * source_index / source_count),
            "正在执行静态规则（%d/%d）" % (source_index + 1, len(files)),
        )
        if source.language == "Dependency":
            continue
        encoding = _encoding(source.disk_path)
        if not encoding:
            warnings.append("疑似二进制文件，已跳过文本规则：%s" % source.path)
            continue
        seen = set()
        tracking_occurrences = Counter()
        file_findings = 0
        line_count = 0
        line_filter = _ScanLineFilter(source)
        for line_no, line, window in _context_windows(source.disk_path, encoding):
            if line_no % 1000 == 0 and cancelled and cancelled():
                raise ScanCancelled()
            line_count = line_no
            scan_line = line_filter.apply(line)
            for rule, compiled in by_language.get(source.language, []):
                for match in compiled.finditer(scan_line):
                    dedupe = (rule.id, line_no, match.start())
                    if dedupe in seen:
                        continue
                    seen.add(dedupe)
                    evidence = match.group(0).strip()[:500]
                    context = "\n".join(item[1] for item in window)
                    exploit = _exploit(rule, source.path, line_no, evidence, context)
                    fingerprint = hashlib.sha1((source.sha256 + rule.id + str(line_no) + str(match.start())).encode("utf-8")).hexdigest()[:12]
                    stable_key_base = (source.path, rule.id, evidence)
                    stable_ordinal = tracking_occurrences[stable_key_base]
                    tracking_occurrences[stable_key_base] += 1
                    finding = {
                        "id": fingerprint, "ruleId": rule.id, "title": rule.title,
                        "trackingKey": _tracking_key("sast", source.path, rule.id, evidence, stable_ordinal),
                        "severity": rule.severity, "cwe": rule.cwe, "confidence": rule.confidence,
                        "file": source.path, "language": source.language, "line": line_no,
                        "description": rule.description, "remediation": rule.remediation,
                        "evidence": evidence, "snippet": _snippet(window, line_no),
                        "status": "open", "type": "sast", "exploit": exploit,
                    }
                    findings.append(finding)
                    file_findings += 1
                    rule_hits[rule.id] += 1
                    if len(findings) >= MAX_FINDINGS:
                        warnings.append("发现数量达到上限 %d，已停止继续记录" % MAX_FINDINGS)
                        break
                if len(findings) >= MAX_FINDINGS:
                    break
            if len(findings) >= MAX_FINDINGS:
                break
        total_lines += line_count
        languages[source.language] += line_count
        file_tree.append({
            "path": source.path, "language": source.language, "lines": line_count,
            "size": source.size, "sha256": source.sha256, "findings": file_findings,
        })
        if len(findings) >= MAX_FINDINGS:
            break
    return findings, file_tree, languages, total_lines, rule_hits, warnings


def _read_manifest(source: SourceFile) -> str:
    if source.size > MAX_MANIFEST_BYTES:
        return ""
    encoding = _encoding(source.disk_path)
    if not encoding:
        return ""
    return source.disk_path.read_text(encoding=encoding, errors="replace")


def _clean_version(value: str) -> Optional[str]:
    value = value.strip().strip('"\'')
    value = re.sub(r"^(?:==|=|v)", "", value)
    return value if re.fullmatch(r"\d+(?:\.\d+){0,4}(?:[-+._][0-9A-Za-z.-]+)?", value) else None


def _dependencies_from_manifest(source: SourceFile) -> List[Dependency]:
    text = _read_manifest(source)
    if not text:
        return []
    name = PurePosixPath(source.path.split("!/")[-1]).name.lower()
    deps: List[Dependency] = []
    purl_ecosystems = {"pypi": "PyPI", "npm": "npm", "maven": "Maven", "golang": "Go", "nuget": "NuGet", "gem": "RubyGems", "cargo": "crates.io", "composer": "Packagist"}

    def add_purl(purl: str, line_no: int = 1, cpe: Optional[str] = None) -> bool:
        match = re.match(r"pkg:([^/]+)/(.+?)@([^?#]+)", purl or "", re.I)
        if not match:
            return False
        package_type, package_name, raw_version = match.groups()
        ecosystem = purl_ecosystems.get(package_type.lower())
        version = _clean_version(urllib.parse.unquote(raw_version))
        if not ecosystem or not version:
            return False
        package_name = urllib.parse.unquote(package_name)
        if ecosystem == "Maven" and "/" in package_name:
            group, artifact = package_name.split("/", 1)
            package_name = "%s:%s" % (group, artifact)
        elif ecosystem == "npm" and package_name.startswith("@") and "/" in package_name:
            pass
        deps.append(Dependency(ecosystem, package_name, version, source.path, line_no, cpe))
        return True
    try:
        if name.startswith("requirements"):
            for line_no, line in enumerate(text.splitlines(), 1):
                match = re.match(r"\s*([A-Za-z0-9_.-]+)\s*==\s*([^\s;#]+)", line)
                if match:
                    version = _clean_version(match.group(2))
                    if version:
                        deps.append(Dependency("PyPI", match.group(1), version, source.path, line_no))
        elif name in {"package-lock.json", "npm-shrinkwrap.json"}:
            payload = json.loads(text)
            packages = payload.get("packages", {})
            for key, item in packages.items():
                package_name = item.get("name") or (key.split("node_modules/")[-1] if "node_modules/" in key else "")
                version = _clean_version(str(item.get("version", "")))
                if package_name and version:
                    deps.append(Dependency("npm", package_name, version, source.path))
            if not packages:
                def walk(obj):
                    for package_name, item in (obj or {}).items():
                        version = _clean_version(str(item.get("version", "")))
                        if version:
                            deps.append(Dependency("npm", package_name, version, source.path))
                        walk(item.get("dependencies", {}))
                walk(payload.get("dependencies", {}))
        elif name == "package.json":
            payload = json.loads(text)
            for section in ("dependencies", "devDependencies", "optionalDependencies"):
                for package_name, raw_version in payload.get(section, {}).items():
                    version = _clean_version(str(raw_version).lstrip("~^"))
                    if version:
                        deps.append(Dependency("npm", package_name, version, source.path))
        elif name == "composer.lock":
            payload = json.loads(text)
            for item in payload.get("packages", []) + payload.get("packages-dev", []):
                version = _clean_version(str(item.get("version", "")))
                if item.get("name") and version:
                    deps.append(Dependency("Packagist", item["name"], version, source.path))
        elif name == "composer.json":
            payload = json.loads(text)
            for section in ("require", "require-dev"):
                for package_name, raw_version in payload.get(section, {}).items():
                    if package_name.lower() == "php" or "/" not in package_name:
                        continue
                    version = _clean_version(str(raw_version).lstrip("~^"))
                    if version:
                        deps.append(Dependency("Packagist", package_name, version, source.path))
        elif name == "pipfile.lock":
            payload = json.loads(text)
            for section in ("default", "develop"):
                for package_name, item in payload.get(section, {}).items():
                    version = _clean_version(str(item.get("version", "")))
                    if version:
                        deps.append(Dependency("PyPI", package_name, version, source.path))
        elif name == "pyproject.toml":
            in_poetry = False
            for line_no, line in enumerate(text.splitlines(), 1):
                section = re.match(r"\s*\[([^]]+)\]", line)
                if section:
                    in_poetry = section.group(1) in {"tool.poetry.dependencies", "tool.poetry.group.dev.dependencies"}
                    continue
                if in_poetry:
                    match = re.match(r"\s*([A-Za-z0-9_.-]+)\s*=\s*['\"]([^'\"]+)['\"]", line)
                    if match and match.group(1).lower() != "python":
                        version = _clean_version(match.group(2).lstrip("~^"))
                        if version:
                            deps.append(Dependency("PyPI", match.group(1), version, source.path, line_no))
        elif name == "cargo.lock":
            current = {}
            for line_no, line in enumerate(text.splitlines(), 1):
                if line.strip() == "[[package]]":
                    if current.get("name") and current.get("version"):
                        deps.append(Dependency("crates.io", current["name"], current["version"], source.path, line_no))
                    current = {}
                match = re.match(r'(name|version)\s*=\s*"([^"]+)"', line)
                if match:
                    current[match.group(1)] = match.group(2)
            if current.get("name") and current.get("version"):
                deps.append(Dependency("crates.io", current["name"], current["version"], source.path))
        elif name == "poetry.lock":
            current = {}
            current_line = 1
            for line_no, line in enumerate(text.splitlines(), 1):
                if line.strip() == "[[package]]":
                    if current.get("name") and current.get("version"):
                        deps.append(Dependency("PyPI", current["name"], current["version"], source.path, current_line))
                    current = {}
                    current_line = line_no
                match = re.match(r'(name|version)\s*=\s*"([^"]+)"', line)
                if match:
                    current[match.group(1)] = match.group(2)
            if current.get("name") and current.get("version"):
                deps.append(Dependency("PyPI", current["name"], current["version"], source.path, current_line))
        elif name == "yarn.lock":
            package_name = None
            package_line = 1
            for line_no, line in enumerate(text.splitlines(), 1):
                if line and not line.startswith((" ", "\t", "#")) and line.rstrip().endswith(":"):
                    selector = line.rstrip()[:-1].split(",", 1)[0].strip('"')
                    if selector.startswith("@"):
                        package_name = selector.rsplit("@", 1)[0]
                    else:
                        package_name = selector.split("@", 1)[0]
                    package_line = line_no
                match = re.match(r'\s+version\s+"([^"]+)"', line)
                if package_name and match:
                    version = _clean_version(match.group(1))
                    if version:
                        deps.append(Dependency("npm", package_name, version, source.path, package_line))
                    package_name = None
        elif name == "pnpm-lock.yaml":
            for line_no, line in enumerate(text.splitlines(), 1):
                match = re.match(r"\s{2,}['\"]?/?((?:@[^/\s]+/)?[^@:\s'\"]+)@([0-9][^:\s'\"]*)['\"]?:", line)
                if match:
                    version = _clean_version(match.group(2).split("(", 1)[0])
                    if version:
                        deps.append(Dependency("npm", match.group(1), version, source.path, line_no))
        elif name == "gemfile.lock":
            in_specs = False
            for line_no, line in enumerate(text.splitlines(), 1):
                if line.strip() == "specs:":
                    in_specs = True
                    continue
                if in_specs and line and not line.startswith(" "):
                    in_specs = False
                if in_specs:
                    match = re.match(r"\s{4}([A-Za-z0-9_.-]+) \(([^)]+)\)", line)
                    if match:
                        version = _clean_version(match.group(2).split("-", 1)[0])
                        if version:
                            deps.append(Dependency("RubyGems", match.group(1), version, source.path, line_no))
        elif name == "go.mod":
            for line_no, line in enumerate(text.splitlines(), 1):
                match = re.match(r"\s*([A-Za-z0-9_.\-/]+)\s+v(\d+[^\s]*)", line)
                if match:
                    deps.append(Dependency("Go", match.group(1), match.group(2), source.path, line_no))
        elif name == "go.sum":
            for line_no, line in enumerate(text.splitlines(), 1):
                match = re.match(r"([^\s]+) v([^\s/]+)(?:/go\.mod)? h1:", line)
                if match:
                    deps.append(Dependency("Go", match.group(1), match.group(2), source.path, line_no))
        elif name == "pom.xml":
            for match in re.finditer(r"<dependency>.*?<groupId>([^<]+)</groupId>.*?<artifactId>([^<]+)</artifactId>.*?<version>([^<$]+)</version>.*?</dependency>", text, re.S):
                version = _clean_version(match.group(3))
                if version:
                    deps.append(Dependency("Maven", "%s:%s" % (match.group(1), match.group(2)), version, source.path, text.count("\n", 0, match.start()) + 1))
        elif name in {"build.gradle", "build.gradle.kts"}:
            for line_no, line in enumerate(text.splitlines(), 1):
                match = re.search(r"(?:implementation|api|compileOnly|runtimeOnly|testImplementation)\s*\(?\s*['\"]([^:'\"]+):([^:'\"]+):([^'\"]+)['\"]", line)
                if match:
                    version = _clean_version(match.group(3))
                    if version:
                        deps.append(Dependency("Maven", "%s:%s" % (match.group(1), match.group(2)), version, source.path, line_no))
        elif name == "packages.lock.json":
            payload = json.loads(text)
            for _framework, packages in payload.get("dependencies", {}).items():
                for package_name, item in packages.items():
                    version = _clean_version(str(item.get("resolved") or item.get("requested") or "").lstrip("[" ).rstrip("]"))
                    if version:
                        deps.append(Dependency("NuGet", package_name, version, source.path))
        elif name == "packages.config" or name.endswith((".csproj", ".fsproj", ".vbproj")):
            patterns = [
                r'<package\s+[^>]*id="([^"]+)"[^>]*version="([^"]+)"',
                r'<PackageReference\s+[^>]*Include="([^"]+)"[^>]*Version="([^"]+)"',
            ]
            for pattern in patterns:
                for match in re.finditer(pattern, text, re.I):
                    version = _clean_version(match.group(2))
                    if version:
                        deps.append(Dependency("NuGet", match.group(1), version, source.path, text.count("\n", 0, match.start()) + 1))
        elif name in {"bom.json", "sbom.json", "spdx.json"} or name.endswith((".spdx.json", ".cdx.json")):
            payload = json.loads(text)
            for component in payload.get("components", []):
                component_cpe = component.get("cpe")
                if add_purl(component.get("purl", ""), cpe=component_cpe):
                    continue
                version = _clean_version(str(component.get("version", "")))
                package_name = component.get("name")
                package_type = str(component.get("type", "")).lower()
                ecosystem = purl_ecosystems.get(package_type)
                if ecosystem and package_name and version:
                    deps.append(Dependency(ecosystem, package_name, version, source.path, 1, component_cpe))
                elif component_cpe:
                    cpe_parts = component_cpe.split(":")
                    cpe_version = version or (urllib.parse.unquote(cpe_parts[5]) if len(cpe_parts) > 5 else None)
                    if cpe_version:
                        deps.append(Dependency("CPE", package_name or component_cpe, cpe_version, source.path, 1, component_cpe))
            for package in payload.get("packages", []):
                found = False
                for external in package.get("externalRefs", []) + package.get("external_refs", []):
                    locator = external.get("referenceLocator") or external.get("reference_locator") or ""
                    if locator.startswith("pkg:") and add_purl(locator):
                        found = True
                        break
                    if locator.startswith("cpe:2.3:"):
                        cpe_parts = locator.split(":")
                        version = _clean_version(str(package.get("versionInfo") or package.get("version_info") or (cpe_parts[5] if len(cpe_parts) > 5 else "")))
                        if version:
                            deps.append(Dependency("CPE", package.get("name") or locator, version, source.path, 1, locator))
                            found = True
                            break
                if not found:
                    package_name = package.get("name")
                    version = _clean_version(str(package.get("versionInfo") or package.get("version_info") or ""))
                    if package_name and version:
                        # SPDX without a PURL has no reliable ecosystem mapping; do not guess.
                        pass
        elif name in {"bom.xml", "sbom.xml"}:
            for component in re.finditer(r"<component\b.*?</component>", text, re.I | re.S):
                block = component.group(0)
                purl_match = re.search(r"<purl>([^<]+)</purl>", block, re.I)
                cpe_match = re.search(r"<cpe>([^<]+)</cpe>", block, re.I)
                line_no = text.count("\n", 0, component.start()) + 1
                if purl_match and add_purl(purl_match.group(1), line_no, cpe_match.group(1) if cpe_match else None):
                    continue
                if cpe_match:
                    parts = cpe_match.group(1).split(":")
                    version = _clean_version(urllib.parse.unquote(parts[5]) if len(parts) > 5 else "")
                    if version:
                        deps.append(Dependency("CPE", cpe_match.group(1), version, source.path, line_no, cpe_match.group(1)))
    except (ValueError, TypeError):
        return deps
    unique = {}
    for dep in deps:
        unique[(dep.ecosystem.lower(), dep.name.lower(), dep.version, dep.cpe or "")] = dep
    return list(unique.values())


def _severity_from_osv(vuln: dict) -> str:
    text = " ".join(str(item) for item in [vuln.get("summary", ""), vuln.get("details", ""), vuln.get("database_specific", {})]).lower()
    if "critical" in text:
        return "critical"
    if "moderate" in text or "medium" in text:
        return "medium"
    if "low" in text:
        return "low"
    return "high"


def _scan_dependencies(
    files: Sequence[SourceFile],
    online: bool,
    progress: ProgressCallback = None,
    cancelled: CancellationCallback = None,
) -> Tuple[List[dict], List[Dependency], List[str]]:
    dependencies = []
    _checkpoint(progress, cancelled, 74, "正在解析依赖清单与 SBOM")
    for source in files:
        if source.language == "Dependency":
            dependencies.extend(_dependencies_from_manifest(source))
    queries = [{"ecosystem": d.ecosystem, "name": d.name, "version": d.version} for d in dependencies if d.ecosystem != "CPE"]
    _checkpoint(progress, cancelled, 80, "正在关联 OSV 与 GitHub 安全公告")
    advisory_map = VULNERABILITY_DB.query_dependencies(queries, online=online) if queries else {}
    cve_ids = set()
    for advisories in advisory_map.values():
        for advisory in advisories:
            candidates = [advisory.get("id")] + list(advisory.get("aliases", []))
            cve_ids.update(item.upper() for item in candidates if item and item.upper().startswith("CVE-"))
    _checkpoint(progress, cancelled, 86, "正在关联 NVD CVE 与 CISA KEV")
    cve_details = CVE_CATALOG.ensure_cves(cve_ids, online=online)
    findings = []
    finding_keys = set()
    warnings = []
    for dep in dependencies:
        key = VULNERABILITY_DB._cache_key(dep.ecosystem, dep.name, dep.version)
        for vuln in advisory_map.get(key, []):
            vuln_id = vuln.get("id", "OSV-UNKNOWN")
            aliases = vuln.get("aliases", [])
            related_cves = [item.upper() for item in [vuln_id] + aliases if item and item.upper().startswith("CVE-")]
            catalog_records = [cve_details[item] for item in related_cves if item in cve_details]
            primary_cve = catalog_records[0] if catalog_records else {}
            known_exploited = any(item.get("knownExploited") for item in catalog_records)
            references = [item.get("url") for item in vuln.get("references", []) if item.get("url")]
            for record in catalog_records:
                references.extend(record.get("references", []))
            references = list(dict.fromkeys(references))[:15]
            severity = _severity_from_osv(vuln)
            nvd_severity = primary_cve.get("severity")
            if nvd_severity in {"critical", "high", "medium", "low"}:
                severity = nvd_severity
            if known_exploited and severity in {"medium", "low"}:
                severity = "high"
            cwes = primary_cve.get("cwes", [])
            kev = next((item.get("kev") for item in catalog_records if item.get("kev")), None)
            fingerprint = hashlib.sha1((dep.file + dep.name + dep.version + vuln_id).encode("utf-8")).hexdigest()[:12]
            finding_keys.update((dep.file, cve_id) for cve_id in related_cves)
            findings.append({
                "id": fingerprint, "ruleId": "DEP-%s" % vuln_id, "title": "%s %s 存在已知漏洞%s" % (dep.name, dep.version, "（CISA 已知在野利用）" if known_exploited else ""),
                "trackingKey": _tracking_key("dependency", dep.file, dep.ecosystem, dep.name, dep.version, vuln_id),
                "severity": severity, "cwe": cwes[0] if cwes else "CWE-1104", "confidence": "high", "file": dep.file,
                "language": "Dependency", "line": dep.line, "description": primary_cve.get("description") or vuln.get("summary") or vuln.get("details", "已被公开漏洞库标记为受影响版本。")[:1200],
                "remediation": "升级到 OSV 受影响范围之外的版本，并结合调用链确认可达性。",
                "evidence": "%s@%s (%s)" % (dep.name, dep.version, dep.ecosystem),
                "snippet": {"start": dep.line, "highlight": dep.line, "lines": [{"number": dep.line, "text": "%s==%s" % (dep.name, dep.version)}]},
                "status": "open", "type": "dependency", "aliases": aliases, "references": references,
                "cves": related_cves, "cvss": primary_cve.get("cvss"), "knownExploited": known_exploited,
                "kev": kev, "catalogRecords": catalog_records,
                "exploit": {
                    "exploitPoint": "%s:%d 引入的 %s@%s" % (dep.file, dep.line, dep.name, dep.version),
                    "entryPoint": "调用该依赖受影响 API 的业务入口",
                    "sink": "%s / %s" % (vuln_id, ", ".join(aliases[:3]) or "无别名"),
                    "attackPath": ["外部输入", "项目对依赖 API 的调用", "%s@%s 漏洞实现" % (dep.name, dep.version)],
                    "preconditions": "依赖代码在运行时实际可达，且满足公告描述的触发条件" + ("；该 CVE 已进入 CISA KEV，应按在野利用处理" if known_exploited else ""),
                    "validationPayload": "参照公告/补丁差异构造最小无害复现；平台不自动对生产目标发送利用载荷",
                    "impact": primary_cve.get("description") or vuln.get("summary", "取决于该公开漏洞的影响范围"),
                    "verification": (kev.get("requiredAction") + "；" if kev and kev.get("requiredAction") else "") + "检查公告与修复提交，再对项目调用链进行可达性验证。",
                },
            })
    cpe_dependencies = [dep for dep in dependencies if dep.cpe]
    _checkpoint(progress, cancelled, 90, "正在匹配 CPE 受影响版本范围")
    cpe_map = CVE_CATALOG.match_cpes([{"cpe": dep.cpe, "version": dep.version} for dep in cpe_dependencies]) if cpe_dependencies else {}
    for dep in cpe_dependencies:
        for record in cpe_map.get(dep.cpe, []):
            cve_id = record.get("id")
            if not cve_id or (dep.file, cve_id) in finding_keys:
                continue
            finding_keys.add((dep.file, cve_id))
            kev = record.get("kev")
            known_exploited = bool(record.get("knownExploited"))
            severity = record.get("severity") if record.get("severity") in {"critical", "high", "medium", "low"} else "high"
            fingerprint = hashlib.sha1((dep.file + dep.cpe + cve_id).encode("utf-8")).hexdigest()[:12]
            findings.append({
                "id": fingerprint, "ruleId": "NVD-%s" % cve_id,
                "title": "%s %s 命中 %s%s" % (dep.name, dep.version, cve_id, "（CISA 已知在野利用）" if known_exploited else ""),
                "trackingKey": _tracking_key("cve-cpe", dep.file, dep.cpe, dep.version, cve_id),
                "severity": severity, "cwe": (record.get("cwes") or ["CWE-1104"])[0], "confidence": "high",
                "file": dep.file, "language": "Dependency", "line": dep.line,
                "description": record.get("description") or "SBOM/CPE 产品版本命中 NVD 受影响范围。",
                "remediation": (kev.get("requiredAction") if kev else None) or "升级至厂商公告确认不受影响的版本，并验证替换后的 SBOM。",
                "evidence": "%s；CPE=%s" % (dep.version, dep.cpe),
                "snippet": {"start": dep.line, "highlight": dep.line, "lines": [{"number": dep.line, "text": dep.cpe}]},
                "status": "open", "type": "cve-cpe", "aliases": [cve_id], "cves": [cve_id],
                "cvss": record.get("cvss"), "knownExploited": known_exploited, "kev": kev,
                "references": record.get("references", []), "catalogRecords": [record],
                "exploit": {
                    "exploitPoint": "%s:%d 声明的产品组件 %s %s" % (dep.file, dep.line, dep.name, dep.version),
                    "entryPoint": "调用或暴露该产品受影响功能的业务/网络入口",
                    "sink": "%s 对应的 CPE 受影响版本范围" % cve_id,
                    "attackPath": ["攻击者可访问入口", "受影响产品功能", cve_id],
                    "preconditions": "运行环境中的实际产品版本与 SBOM/CPE 一致，并满足 NVD 公告触发条件" + ("；该漏洞已有在野利用证据" if known_exploited else ""),
                    "validationPayload": "依据厂商公告或公开 PoC 构造最小无害验证，禁止直接对生产环境执行破坏性利用",
                    "impact": record.get("description") or "影响取决于 CVE 公告",
                    "verification": (kev.get("requiredAction") + "；" if kev and kev.get("requiredAction") else "") + "核对运行版本、配置、公开公告与补丁差异。",
                },
            })
    if dependencies and online and VULNERABILITY_DB.status().get("lastError"):
        warnings.append("在线漏洞库不可用或部分查询失败，已使用本地缓存：%s" % VULNERABILITY_DB.status()["lastError"])
    return findings, dependencies, warnings


def _finish_result(
    files: Sequence[SourceFile],
    ingestion: dict,
    warnings: List[str],
    started: float,
    online: bool = True,
    progress: ProgressCallback = None,
    cancelled: CancellationCallback = None,
) -> dict:
    _checkpoint(progress, cancelled, 36, "正在加载静态规则与漏洞库")
    VULNERABILITY_DB.update_rule_feeds(force=False)
    rules = list(RULES) + list(EXTRA_RULES) + _dynamic_rules()
    findings, file_tree, languages, total_lines, rule_hits, scan_warnings = _scan_code(
        files, rules, progress=progress, cancelled=cancelled,
    )
    dependency_findings, dependencies, dependency_warnings = _scan_dependencies(
        files, online=online, progress=progress, cancelled=cancelled,
    )
    findings.extend(dependency_findings)
    for item in dependency_findings:
        rule_hits[item["ruleId"]] += 1
    manifest_paths = {source.path for source in files if source.language == "Dependency"}
    for source in files:
        if source.path in manifest_paths and not any(item["path"] == source.path for item in file_tree):
            file_tree.append({"path": source.path, "language": "Dependency", "lines": 0, "size": source.size, "sha256": source.sha256, "findings": sum(1 for f in dependency_findings if f["file"] == source.path)})
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda item: (severity_order.get(item["severity"], 9), item["file"], item["line"]))
    severity = Counter(item["severity"] for item in findings)
    potential_findings = sum(1 for item in findings if item.get("type") == "sast")
    known_cve_findings = sum(1 for item in findings if item.get("cves") or item.get("type") in {"dependency", "cve-cpe"})
    kev_findings = sum(1 for item in findings if item.get("knownExploited"))
    weighted = severity["critical"] * 18 + severity["high"] * 9 + severity["medium"] * 3 + severity["low"]
    score = max(0, min(100, round(100 - min(92, weighted * 1.35))))
    duration_ms = round((time.perf_counter() - started) * 1000)
    all_warnings = list(dict.fromkeys(warnings + scan_warnings + dependency_warnings))
    _checkpoint(progress, cancelled, 96, "正在整理证据与生成报告")
    return {
        "scanId": hashlib.sha1((str(time.time_ns()) + str(len(files))).encode()).hexdigest()[:10].upper(),
        "status": "completed", "createdAt": time.strftime("%Y-%m-%d %H:%M:%S"),
        "durationMs": duration_ms, "score": score,
        "summary": {
            "files": len(files), "lines": total_lines, "findings": len(findings),
            "critical": severity["critical"], "high": severity["high"],
            "medium": severity["medium"], "low": severity["low"],
            "dependencies": len(dependencies), "dependencyFindings": len(dependency_findings),
            "potentialFindings": potential_findings, "knownCveFindings": known_cve_findings,
            "kevFindings": kev_findings,
        },
        "languages": [{"name": name, "lines": count} for name, count in languages.most_common()],
        "files": sorted(file_tree, key=lambda item: (-item["findings"], item["path"])),
        "findings": findings, "warnings": all_warnings, "ingestion": ingestion,
        "engine": {
            "name": "Sentinel SAST", "version": ENGINE_VERSION, "rules": len(rules),
            "builtInRules": len(RULES) + len(EXTRA_RULES), "dynamicRules": len(rules) - len(RULES) - len(EXTRA_RULES),
            "scanners": ["streaming-sast", "secret-scan", "dependency-osv-ghsa", "nvd-cve", "cisa-kev", "archive-recursion"],
            "ruleHits": dict(rule_hits), "vulnerabilityDb": VULNERABILITY_DB.status(), "cveCatalog": CVE_CATALOG.status(),
        },
    }


def scan_uploads(
    uploaded_files: Iterable,
    online: Optional[bool] = None,
    progress: ProgressCallback = None,
    cancelled: CancellationCallback = None,
) -> dict:
    started = time.perf_counter()
    if online is None:
        online = os.environ.get("SENTINEL_OFFLINE", "0") != "1"
    _checkpoint(progress, cancelled, 5, "正在建立上传文件索引")
    with UploadCorpus(uploaded_files, progress=progress, cancelled=cancelled) as corpus:
        return _finish_result(
            corpus.files, corpus.stats(), corpus.warnings, started, online=online,
            progress=progress, cancelled=cancelled,
        )


def _public_url(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname or ""
    if parts.port:
        host = "%s:%d" % (host, parts.port)
    return urllib.parse.urlunsplit((parts.scheme, host, parts.path, parts.query, ""))


def _repository_url(url: str) -> Tuple[str, Optional[str]]:
    """Normalize common repository tree URLs into clone URLs."""
    parts = urllib.parse.urlsplit(url)
    path = parts.path.rstrip("/")
    branch = None
    for marker in ("/tree/", "/-/tree/"):
        if marker in path:
            path, branch = path.split(marker, 1)
            branch = urllib.parse.unquote(branch.split("/", 1)[0])
            break
    normalized = urllib.parse.urlunsplit((parts.scheme, parts.netloc, path, "", ""))
    return normalized, branch


def _raw_source_url(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "").lower()
    path = parts.path
    if host == "github.com" and "/blob/" in path:
        prefix, suffix = path.split("/blob/", 1)
        return urllib.parse.urlunsplit((parts.scheme, "raw.githubusercontent.com", prefix + "/" + suffix, parts.query, ""))
    if ("gitlab" in host or "gitee" in host) and "/blob/" in path:
        path = path.replace("/blob/", "/raw/", 1)
        return urllib.parse.urlunsplit((parts.scheme, parts.netloc, path, parts.query, ""))
    return url


def _looks_like_repository(url: str) -> bool:
    parts = urllib.parse.urlsplit(url)
    path = parts.path.lower()
    if path.endswith(".git"):
        return True
    if any(path.endswith(suffix) for suffix in ARCHIVE_SUFFIXES):
        return False
    if PurePosixPath(path).suffix in set(EXT_LANG) | set(EXTRA_EXT_LANG):
        return False
    host = (parts.hostname or "").lower()
    return any(name in host for name in ("github", "gitlab", "gitee", "bitbucket"))


def _corpus_from_directory(
    root: Path,
    display_prefix: str = "repository",
    progress: ProgressCallback = None,
    cancelled: CancellationCallback = None,
) -> UploadCorpus:
    corpus = UploadCorpus([], progress=progress, cancelled=cancelled)
    corpus.root = root / ".sentinel-extracted"
    corpus.root.mkdir(exist_ok=True)
    for index, item in enumerate(root.rglob("*")):
        if index % 100 == 0:
            _checkpoint(progress, cancelled, min(34, 24 + index // 500), "正在索引远程仓库文件")
        if not item.is_file() or corpus.root in item.parents:
            continue
        try:
            relative = item.relative_to(root).as_posix()
        except ValueError:
            continue
        safe = _safe_path(relative)
        if not safe:
            corpus.skipped += 1
            continue
        size = item.stat().st_size
        corpus.input_bytes += size
        shown = "%s/%s" % (display_prefix, safe)
        if _is_archive(safe):
            corpus._extract_archive(item, shown, 0)
        elif _language(safe):
            corpus._add_source(shown, item, size)
        else:
            corpus.skipped += 1
        if corpus.input_bytes > MAX_UPLOAD_BYTES:
            raise ValueError("远程仓库大小超过平台配置上限")
    if not corpus.files:
        raise ValueError("远程仓库中没有找到可扫描的源码或依赖清单")
    return corpus


def _clone_repository(
    url: str,
    destination: Path,
    branch: Optional[str],
    cancelled: CancellationCallback = None,
) -> Tuple[bool, str]:
    timeout = int(os.environ.get("SENTINEL_GIT_TIMEOUT", "600"))
    # urllib requests validate every redirect. Keep Git from introducing a
    # second, unvalidated redirect path after the repository URL is checked.
    base = ["git", "-c", "http.followRedirects=false", "clone", "--depth", "1", "--single-branch"]
    if branch:
        base.extend(["--branch", branch])
    attempts = [base + ["--filter=blob:none", url, str(destination)], base + [url, str(destination)]]
    errors = []
    env = os.environ.copy()
    env.update({"GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1"})
    for command in attempts:
        if destination.exists():
            shutil.rmtree(str(destination), ignore_errors=True)
        try:
            process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, text=True)
            started = time.monotonic()
            while True:
                if cancelled and cancelled():
                    process.kill()
                    process.communicate()
                    raise ScanCancelled()
                try:
                    stdout, stderr = process.communicate(timeout=0.25)
                    break
                except subprocess.TimeoutExpired:
                    if time.monotonic() - started >= timeout:
                        process.kill()
                        stdout, stderr = process.communicate()
                        raise subprocess.TimeoutExpired(command, timeout, output=stdout, stderr=stderr)
            result_code = process.returncode
        except ScanCancelled:
            raise
        except (OSError, subprocess.TimeoutExpired) as exc:
            errors.append(str(exc))
            continue
        if result_code == 0:
            return True, stderr[-2000:]
        errors.append((stderr or stdout)[-2000:])
    return False, " | ".join(errors)


def _remote_filename(response, url: str) -> str:
    disposition = response.headers.get("Content-Disposition", "")
    match = re.search(r"filename\*?=(?:UTF-8''|\")?([^\";]+)", disposition, re.I)
    if match:
        return urllib.parse.unquote(match.group(1).strip())
    name = PurePosixPath(urllib.parse.urlsplit(response.geturl() or url).path).name
    if name:
        return name
    content_type = (response.headers.get("Content-Type", "").split(";", 1)[0]).lower()
    return {
        "text/html": "index.html", "application/xhtml+xml": "index.html",
        "application/json": "remote.json", "text/javascript": "remote.js",
        "application/javascript": "remote.js", "text/css": "remote.css",
    }.get(content_type, "remote-source.txt")


def _download_remote(url: str, destination: Path, cancelled: CancellationCallback = None) -> Tuple[str, int, str]:
    request = urllib.request.Request(url, headers={"User-Agent": "Sentinel-SAST/2.0", "Accept": "*/*"})
    timeout = int(os.environ.get("SENTINEL_DOWNLOAD_TIMEOUT", "120"))
    with secure_urlopen(request, timeout=timeout) as response:
        filename = _safe_path(_remote_filename(response, url)) or "remote-source.zip"
        size, _digest = _copy_stream(response, destination, MAX_UPLOAD_BYTES, cancelled)
        return filename, size, response.geturl()


def scan_remote_url(
    url: str,
    branch: Optional[str] = None,
    online: Optional[bool] = None,
    progress: ProgressCallback = None,
    cancelled: CancellationCallback = None,
) -> dict:
    started = time.perf_counter()
    _checkpoint(progress, cancelled, 5, "正在验证远程源码地址")
    url = (url or "").strip()
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        raise ValueError("请输入有效的 HTTP/HTTPS 源码仓库或压缩包网址")
    validate_target_url(url)
    if online is None:
        online = os.environ.get("SENTINEL_OFFLINE", "0") != "1"
    url = _raw_source_url(url)
    normalized, detected_branch = _repository_url(url)
    for target in {url, normalized}:
        validate_target_url(target)
    branch = (branch or detected_branch or "").strip() or None
    if branch and (len(branch) > 200 or branch.startswith("-")):
        raise ValueError("分支名称不合法")

    with tempfile.TemporaryDirectory(prefix="sentinel-remote-") as temp_name:
        temp_root = Path(temp_name)
        clone_error = ""
        if _looks_like_repository(normalized):
            _checkpoint(progress, cancelled, 12, "正在浅克隆远程仓库")
            repository = temp_root / "repository"
            cloned, clone_error = _clone_repository(normalized, repository, branch, cancelled=cancelled)
            clone_error = clone_error.replace(normalized, _public_url(normalized))
            if cloned:
                corpus = _corpus_from_directory(repository, progress=progress, cancelled=cancelled)
                result = _finish_result(
                    corpus.files, corpus.stats(), corpus.warnings, started, online=online,
                    progress=progress, cancelled=cancelled,
                )
                result["source"] = {"type": "git", "url": _public_url(normalized), "branch": branch or "default", "downloaded": True}
                return result

        download_path = temp_root / "download.bin"
        try:
            _checkpoint(progress, cancelled, 18, "正在下载远程源码")
            filename, size, final_url = _download_remote(url, download_path, cancelled=cancelled)
        except ScanCancelled:
            raise
        except Exception as exc:
            detail = "；Git 克隆信息：%s" % clone_error if clone_error else ""
            raise ValueError("无法下载源码：%s%s" % (exc, detail))
        corpus = UploadCorpus([], progress=progress, cancelled=cancelled)
        corpus.root = temp_root / "extracted"
        corpus.root.mkdir()
        corpus.input_bytes = size
        if _is_archive(filename):
            corpus._extract_archive(download_path, filename, 0)
        else:
            corpus._add_source(filename, download_path, size)
        if not corpus.files:
            detail = "；Git 克隆信息：%s" % clone_error if clone_error else ""
            raise ValueError("下载内容不是受支持的源码文件或压缩包%s" % detail)
        result = _finish_result(
            corpus.files, corpus.stats(), corpus.warnings, started, online=online,
            progress=progress, cancelled=cancelled,
        )
        result["source"] = {"type": "download", "url": _public_url(final_url), "filename": filename, "downloaded": True}
        return result


def scan_demo(progress: ProgressCallback = None, cancelled: CancellationCallback = None) -> dict:
    started = time.perf_counter()
    _checkpoint(progress, cancelled, 8, "正在准备内置漏洞样例")
    temp = tempfile.TemporaryDirectory(prefix="sentinel-demo-")
    try:
        root = Path(temp.name)
        sources = []
        for index, (name, text) in enumerate(DEMO_FILES):
            path = root / ("demo-%d.txt" % index)
            data = text.encode("utf-8")
            path.write_bytes(data)
            sources.append(SourceFile(name, path, len(data), _language(name) or "Config", hashlib.sha256(data).hexdigest()))
        ingestion = {"inputBytes": sum(item.size for item in sources), "extractedBytes": 0, "archives": 0, "acceptedFiles": len(sources), "skippedFiles": 0, "limits": {"maxUploadBytes": MAX_UPLOAD_BYTES, "maxExtractedBytes": MAX_EXTRACTED_BYTES, "maxFiles": MAX_FILES, "maxArchiveDepth": MAX_ARCHIVE_DEPTH}}
        return _finish_result(
            sources, ingestion, [], started, online=False,
            progress=progress, cancelled=cancelled,
        )
    finally:
        temp.cleanup()
