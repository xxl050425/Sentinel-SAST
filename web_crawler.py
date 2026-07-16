"""Browser-assisted website source collection and audit orchestration."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import tempfile
import time
import urllib.parse
import urllib.request
from collections import deque
from html.parser import HTMLParser
from pathlib import Path, PurePosixPath
from typing import Dict, List, Optional, Set, Tuple

from advanced_engine import (
    CancellationCallback,
    ProgressCallback,
    SourceFile,
    _checkpoint,
    _finish_result,
)
from network_utils import UnsafeTargetError, secure_urlopen, validate_target_url


MAX_WEB_PAGES = int(os.environ.get("SENTINEL_WEB_MAX_PAGES", "100"))
MAX_WEB_ASSETS = int(os.environ.get("SENTINEL_WEB_MAX_ASSETS", "5000"))
MAX_WEB_BYTES = int(os.environ.get("SENTINEL_WEB_MAX_BYTES", str(2 * 1024 ** 3)))
MAX_WEB_RESOURCE_BYTES = int(os.environ.get("SENTINEL_WEB_MAX_RESOURCE_BYTES", str(64 * 1024 ** 2)))
WEB_TIMEOUT_SECONDS = int(os.environ.get("SENTINEL_WEB_TIMEOUT", "900"))
PAGE_TIMEOUT_MS = int(os.environ.get("SENTINEL_WEB_PAGE_TIMEOUT_MS", "45000"))


TEXT_MIME_EXTENSIONS = {
    "text/html": ".html", "application/xhtml+xml": ".html", "text/javascript": ".js",
    "application/javascript": ".js", "application/x-javascript": ".js", "text/css": ".css",
    "application/json": ".json", "application/ld+json": ".json", "application/xml": ".xml",
    "text/xml": ".xml", "text/plain": ".txt", "application/wasm": ".wasm",
}
SOURCE_EXTENSIONS = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".html", ".htm", ".css", ".json", ".map", ".xml", ".txt", ".wasm"}


class LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: List[str] = []

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        for key in ("href", "src", "data-src", "action"):
            if values.get(key):
                self.links.append(values[key])
        if values.get("srcset"):
            self.links.extend(item.strip().split(" ", 1)[0] for item in values["srcset"].split(","))


def _edge_path() -> Optional[str]:
    configured = os.environ.get("SENTINEL_BROWSER_PATH")
    candidates = [
        configured,
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    ]
    return next((item for item in candidates if item and Path(item).exists()), None)


def _safe_public_url(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname or ""
    try:
        if parts.port:
            host += ":%d" % parts.port
    except ValueError:
        pass
    return urllib.parse.urlunsplit((parts.scheme, host, parts.path, parts.query, ""))


def _same_origin(left: str, right: str) -> bool:
    try:
        a, b = urllib.parse.urlsplit(left), urllib.parse.urlsplit(right)
        return (a.scheme.lower(), a.hostname, a.port or (443 if a.scheme == "https" else 80)) == (b.scheme.lower(), b.hostname, b.port or (443 if b.scheme == "https" else 80))
    except ValueError:
        return False


class WebsiteCollector:
    def __init__(
        self,
        root: Path,
        start_url: str,
        max_pages: int,
        include_third_party: bool,
        progress: ProgressCallback = None,
        cancelled: CancellationCallback = None,
    ) -> None:
        self.root = root
        self.start_url = start_url
        self.max_pages = max(1, min(max_pages, MAX_WEB_PAGES))
        self.include_third_party = include_third_party
        self.progress = progress
        self.cancelled = cancelled
        self.files: List[SourceFile] = []
        self.urls: Set[str] = set()
        self.pages: Set[str] = set()
        self.popups: Set[str] = set()
        self.source_maps = 0
        self.runtime_scripts = 0
        self.total_bytes = 0
        self.warnings: List[str] = []
        self._counter = 0
        self._map_candidates: Set[str] = set()
        self.link_candidates = 0
        self.same_origin_links = 0

    @staticmethod
    def _extension(url: str, content_type: str, resource_type: str = "") -> str:
        suffix = PurePosixPath(urllib.parse.urlsplit(url).path).suffix.lower()
        if suffix in SOURCE_EXTENSIONS:
            return ".json" if suffix == ".map" else suffix
        mime = (content_type or "").split(";", 1)[0].lower()
        if mime in TEXT_MIME_EXTENSIONS:
            return TEXT_MIME_EXTENSIONS[mime]
        return {"script": ".js", "stylesheet": ".css", "document": ".html", "xhr": ".json", "fetch": ".json"}.get(resource_type.lower(), ".txt")

    @staticmethod
    def _language(extension: str) -> str:
        if extension in {".js", ".mjs", ".cjs", ".html", ".htm"}:
            return "JavaScript"
        if extension in {".ts", ".tsx"}:
            return "TypeScript"
        if extension == ".jsx":
            return "JavaScript"
        if extension == ".vue":
            return "Vue"
        return "Config"

    def add(self, url: str, body: bytes, content_type: str = "", resource_type: str = "", label: str = "resource") -> bool:
        if not body or url in self.urls or len(self.files) >= MAX_WEB_ASSETS:
            return False
        if len(body) > MAX_WEB_RESOURCE_BYTES:
            self.warnings.append("已跳过超大网页资源：%s" % _safe_public_url(url))
            return False
        if b"\x00" in body[:4096] and "wasm" not in content_type:
            return False
        if self.total_bytes + len(body) > MAX_WEB_BYTES:
            raise ValueError("网页采集内容超过平台配置上限")
        extension = self._extension(url, content_type, resource_type)
        self._counter += 1
        basename = PurePosixPath(urllib.parse.urlsplit(url).path).name or label
        basename = re.sub(r"[^A-Za-z0-9_.-]", "_", basename)[:80]
        if not PurePosixPath(basename).suffix:
            basename += extension
        digest = hashlib.sha256(body).hexdigest()
        disk_path = self.root / ("web-%06d-%s" % (self._counter, basename))
        disk_path.write_bytes(body)
        host = urllib.parse.urlsplit(url).hostname or "website"
        display = "website/%s/%s-%s" % (host, digest[:10], basename)
        self.files.append(SourceFile(display, disk_path, len(body), self._language(extension), digest))
        self.urls.add(url)
        self.total_bytes += len(body)
        if extension in {".js", ".mjs", ".cjs"}:
            text = body.decode("utf-8", errors="ignore")
            for match in re.finditer(r"[#@]\s*sourceMappingURL\s*=\s*([^\s*]+)", text):
                self._map_candidates.add(urllib.parse.urljoin(url, match.group(1).strip()))
        return True

    def add_source_map(self, map_url: str, body: bytes) -> None:
        try:
            if map_url.startswith("data:"):
                header, data = map_url.split(",", 1)
                body = base64.b64decode(data) if ";base64" in header else urllib.parse.unquote_to_bytes(data)
            payload = json.loads(body.decode("utf-8", errors="replace"))
        except (ValueError, TypeError):
            return
        self.add(map_url, body, "application/json", "sourcemap", "source-map.json")
        sources = payload.get("sources", [])
        contents = payload.get("sourcesContent", [])
        for index, content in enumerate(contents):
            if content is None or index >= len(sources):
                continue
            source_url = urllib.parse.urljoin(map_url, sources[index])
            self.add("sourcemap-source:" + source_url, str(content).encode("utf-8"), "text/plain", "script", PurePosixPath(sources[index]).name or "source.js")
        self.source_maps += 1

    def _extract_links(self, html: str, base_url: str) -> List[str]:
        parser = LinkParser()
        try:
            parser.feed(html)
        except Exception:
            pass
        result = []
        for raw in parser.links:
            url = urllib.parse.urljoin(base_url, raw)
            parts = urllib.parse.urlsplit(url)
            if parts.scheme in {"http", "https"}:
                result.append(urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, "")))
        return result

    def browser_crawl(self) -> dict:
        try:
            from playwright.sync_api import TimeoutError as PlaywrightTimeoutError
            from playwright.sync_api import sync_playwright
        except ImportError:
            raise RuntimeError("缺少 playwright，已切换静态递归采集")
        browser_path = _edge_path()
        if not browser_path:
            raise RuntimeError("未找到 Edge/Chrome，已切换静态递归采集")
        started = time.time()
        queue = deque([(self.start_url, 0)])
        queued = {self.start_url}
        inspected_pages = set()
        response_errors = set()
        blocked_requests = set()
        pending_responses = []
        pending_document_links = []
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                executable_path=browser_path, headless=True,
                args=["--disable-gpu", "--disable-background-networking", "--no-first-run", "--disable-features=Translate"],
            )
            context = browser.new_context(ignore_https_errors=False, service_workers="allow")

            def guard_route(route):
                target = route.request.url
                scheme = urllib.parse.urlsplit(target).scheme.lower()
                if scheme in {"http", "https"}:
                    try:
                        validate_target_url(target)
                    except UnsafeTargetError as exc:
                        safe_target = _safe_public_url(target)
                        if safe_target not in blocked_requests:
                            blocked_requests.add(safe_target)
                            self.warnings.append("已阻止不安全的浏览器请求 %s：%s" % (safe_target, exc))
                        route.abort("blockedbyclient")
                        return
                elif scheme not in {"about", "blob", "data"}:
                    route.abort("blockedbyclient")
                    return
                route.continue_()

            context.route("**/*", guard_route)

            def register_page(page):
                def capture(response):
                    if len(self.files) >= MAX_WEB_ASSETS:
                        return
                    request = response.request
                    resource_type = request.resource_type
                    content_type = response.headers.get("content-type", "")
                    textual = resource_type in {"document", "script", "stylesheet", "xhr", "fetch", "manifest"} or any(item in content_type.lower() for item in ("text/", "javascript", "json", "xml", "wasm"))
                    if not textual or (not self.include_third_party and not _same_origin(self.start_url, response.url)):
                        return
                    try:
                        validate_target_url(response.url)
                    except UnsafeTargetError:
                        return
                    pending_responses.append((response, content_type, resource_type))
                page.on("response", capture)
                if page.opener() and page.url.startswith(("http://", "https://")):
                    self.popups.add(page.url)

            context.on("page", register_page)

            def drain_responses():
                while pending_responses:
                    response, content_type, resource_type = pending_responses.pop(0)
                    try:
                        validate_target_url(response.url)
                        body = response.body()
                        self.add(response.url, body, content_type, resource_type)
                        if resource_type == "document" or "html" in content_type.lower():
                            pending_document_links.extend(self._extract_links(body.decode("utf-8", errors="replace"), response.url))
                    except Exception as exc:
                        key = "%s: %s" % (_safe_public_url(response.url), exc)
                        if key not in response_errors:
                            response_errors.add(key)

            while queue and len(self.pages) < self.max_pages and time.time() - started < WEB_TIMEOUT_SECONDS:
                url, depth = queue.popleft()
                if url in self.pages or not _same_origin(self.start_url, url):
                    continue
                _checkpoint(
                    self.progress,
                    self.cancelled,
                    12 + int(22 * len(self.pages) / max(self.max_pages, 1)),
                    "正在采集网站页面（%d/%d）" % (len(self.pages) + 1, self.max_pages),
                )
                page = context.new_page()
                cdp = context.new_cdp_session(page)
                parsed_scripts = []
                cdp.on("Debugger.scriptParsed", lambda event: parsed_scripts.append((event.get("scriptId"), event.get("url", ""))))
                cdp.send("Debugger.enable")
                try:
                    page.goto(url, wait_until="domcontentloaded", timeout=PAGE_TIMEOUT_MS)
                    try:
                        page.wait_for_load_state("networkidle", timeout=min(PAGE_TIMEOUT_MS, 12000))
                    except PlaywrightTimeoutError:
                        pass
                    page.wait_for_timeout(750)
                    drain_responses()
                    final_url = page.url
                    validate_target_url(final_url)
                    self.pages.add(final_url)
                    html = page.content()
                    self.add("dom:" + final_url, html.encode("utf-8"), "text/html", "document", "rendered.html")
                    links = page.eval_on_selector_all("a[href],iframe[src],script[src],link[href]", "els => els.map(e => e.href || e.src).filter(Boolean)")
                    links.extend(self._extract_links(html, final_url))
                    links.extend(pending_document_links)
                    pending_document_links.clear()
                    for script_id, script_url in parsed_scripts[:2000]:
                        if not script_id or (script_url and script_url in self.urls):
                            continue
                        if script_url.startswith(("http://", "https://")) and not self.include_third_party and not _same_origin(self.start_url, script_url):
                            continue
                        try:
                            source = cdp.send("Debugger.getScriptSource", {"scriptId": script_id}).get("scriptSource", "")
                            if source.strip():
                                runtime_url = script_url or "runtime-script:%s/%s" % (hashlib.sha1(final_url.encode("utf-8")).hexdigest()[:10], script_id)
                                if self.add(runtime_url, source.encode("utf-8"), "text/javascript", "script", "runtime.js"):
                                    self.runtime_scripts += 1
                        except Exception:
                            continue
                    self.link_candidates += len(links)
                    for link in links:
                        clean = urllib.parse.urldefrag(link)[0]
                        if _same_origin(self.start_url, clean) and clean not in queued and len(queued) < self.max_pages * 10:
                            self.same_origin_links += 1
                            suffix = PurePosixPath(urllib.parse.urlsplit(clean).path).suffix.lower()
                            if suffix not in SOURCE_EXTENSIONS or suffix in {".html", ".htm"}:
                                queued.add(clean)
                                queue.append((clean, depth + 1))
                    for other in list(context.pages):
                        if other is page or other in inspected_pages or other.is_closed():
                            continue
                        inspected_pages.add(other)
                        try:
                            other.wait_for_load_state("domcontentloaded", timeout=5000)
                            popup_url = other.url
                            if popup_url.startswith(("http://", "https://")):
                                validate_target_url(popup_url)
                                if not self.include_third_party and not _same_origin(self.start_url, popup_url):
                                    continue
                                self.popups.add(popup_url)
                                self.add("dom:" + popup_url, other.content().encode("utf-8"), "text/html", "document", "popup.html")
                        except Exception:
                            pass
                except Exception as exc:
                    self.warnings.append("页面访问失败 %s：%s" % (_safe_public_url(url), exc))
                finally:
                    try:
                        cdp.detach()
                    except Exception:
                        pass
                    if not page.is_closed():
                        page.close()
            drain_responses()
            for map_url in list(self._map_candidates):
                _checkpoint(self.progress, self.cancelled, 34, "正在还原 Source Map 原始源码")
                try:
                    if map_url.startswith("data:"):
                        self.add_source_map(map_url, b"")
                    else:
                        if not self.include_third_party and not _same_origin(self.start_url, map_url):
                            continue
                        request = urllib.request.Request(map_url, headers={"User-Agent": "Sentinel-SAST/2.1 Website Collector"})
                        with secure_urlopen(request, timeout=max(1, PAGE_TIMEOUT_MS // 1000)) as response:
                            body = response.read(MAX_WEB_RESOURCE_BYTES + 1)
                            if len(body) <= MAX_WEB_RESOURCE_BYTES:
                                self.add_source_map(response.geturl(), body)
                except Exception:
                    continue
            browser.close()
        if time.time() - started >= WEB_TIMEOUT_SECONDS:
            self.warnings.append("网页采集达到时间上限，已返回当前已收集源码")
        return {"mode": "browser", "pages": len(self.pages), "popups": len(self.popups), "assets": len(self.files), "sourceMaps": self.source_maps, "runtimeScripts": self.runtime_scripts, "queuedRemaining": len(queue), "discoveredUrls": len(queued), "linkCandidates": self.link_candidates, "sameOriginLinks": self.same_origin_links, "maxPages": self.max_pages}

    def static_crawl(self) -> dict:
        queue = deque([self.start_url])
        queued = {self.start_url}
        while queue and len(self.pages) < self.max_pages:
            url = queue.popleft()
            if url in self.pages or not _same_origin(self.start_url, url):
                continue
            _checkpoint(
                self.progress,
                self.cancelled,
                12 + int(22 * len(self.pages) / max(self.max_pages, 1)),
                "正在递归采集页面（%d/%d）" % (len(self.pages) + 1, self.max_pages),
            )
            try:
                request = urllib.request.Request(url, headers={"User-Agent": "Sentinel-SAST/2.1 Website Collector"})
                with secure_urlopen(request, timeout=30) as response:
                    body = response.read(MAX_WEB_RESOURCE_BYTES + 1)
                    content_type = response.headers.get("Content-Type", "")
                    final_url = response.geturl()
                if len(body) > MAX_WEB_RESOURCE_BYTES:
                    self.warnings.append("网页资源超过单文件限制：%s" % _safe_public_url(url))
                    continue
                self.pages.add(final_url)
                self.add(final_url, body, content_type, "document")
                if "html" in content_type.lower() or b"<html" in body[:2048].lower():
                    for link in self._extract_links(body.decode("utf-8", errors="replace"), final_url):
                        suffix = PurePosixPath(urllib.parse.urlsplit(link).path).suffix.lower()
                        if suffix in SOURCE_EXTENSIONS and suffix not in {".html", ".htm"}:
                            if not self.include_third_party and not _same_origin(self.start_url, link):
                                continue
                            try:
                                asset_request = urllib.request.Request(link, headers={"User-Agent": "Sentinel-SAST/2.1 Website Collector"})
                                with secure_urlopen(asset_request, timeout=30) as asset_response:
                                    asset_body = asset_response.read(MAX_WEB_RESOURCE_BYTES + 1)
                                    asset_url = asset_response.geturl()
                                    if self.include_third_party or _same_origin(self.start_url, asset_url):
                                        self.add(asset_url, asset_body, asset_response.headers.get("Content-Type", ""), "resource")
                            except Exception:
                                pass
                        elif link not in queued and _same_origin(self.start_url, link):
                            queued.add(link)
                            queue.append(link)
            except Exception as exc:
                self.warnings.append("页面下载失败 %s：%s" % (_safe_public_url(url), exc))
        for map_url in list(self._map_candidates):
            _checkpoint(self.progress, self.cancelled, 34, "正在还原 Source Map 原始源码")
            try:
                if map_url.startswith("data:"):
                    self.add_source_map(map_url, b"")
                else:
                    if not self.include_third_party and not _same_origin(self.start_url, map_url):
                        continue
                    request = urllib.request.Request(map_url, headers={"User-Agent": "Sentinel-SAST/2.1 Website Collector"})
                    with secure_urlopen(request, timeout=30) as response:
                        self.add_source_map(response.geturl(), response.read(MAX_WEB_RESOURCE_BYTES + 1))
            except Exception:
                continue
        return {"mode": "static-fallback", "pages": len(self.pages), "popups": 0, "assets": len(self.files), "sourceMaps": self.source_maps, "runtimeScripts": 0}


def scan_website(
    url: str,
    max_pages: int = 30,
    include_third_party: bool = True,
    online: bool = True,
    progress: ProgressCallback = None,
    cancelled: CancellationCallback = None,
) -> dict:
    started = time.perf_counter()
    _checkpoint(progress, cancelled, 5, "正在验证网站地址与采集范围")
    parts = urllib.parse.urlsplit((url or "").strip())
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        raise ValueError("请输入有效的 HTTP/HTTPS 网站地址")
    clean_url = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))
    validate_target_url(clean_url)
    with tempfile.TemporaryDirectory(prefix="sentinel-web-") as temp_name:
        collector = WebsiteCollector(
            Path(temp_name), clean_url, int(max_pages), bool(include_third_party),
            progress=progress, cancelled=cancelled,
        )
        try:
            crawl_stats = collector.browser_crawl()
        except Exception as exc:
            collector.warnings.append(str(exc))
            crawl_stats = collector.static_crawl()
        if not collector.files:
            raise ValueError("未能从网址采集到可分析的前端源码：%s" % "; ".join(collector.warnings[:3]))
        ingestion = {
            "inputBytes": collector.total_bytes, "extractedBytes": 0, "archives": 0,
            "acceptedFiles": len(collector.files), "skippedFiles": 0,
            "limits": {"maxPages": collector.max_pages, "maxAssets": MAX_WEB_ASSETS, "maxBytes": MAX_WEB_BYTES},
            "web": crawl_stats,
        }
        result = _finish_result(
            collector.files, ingestion, collector.warnings, started, online=online,
            progress=progress, cancelled=cancelled,
        )
        result["source"] = {
            "type": "website-crawl", "url": _safe_public_url(clean_url), **crawl_stats,
            "note": "仅包含浏览器可访问的前端源码、动态资源、Source Map 和网络文本响应",
        }
        return result
