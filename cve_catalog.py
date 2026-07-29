"""SQLite-backed catalog for NVD, CISA KEV, and normalized local advisories."""

from __future__ import annotations

import datetime as dt
import gzip
import io
import json
import os
import re
import sqlite3
import threading
import time
import urllib.parse
import urllib.request
from contextlib import contextmanager
from pathlib import Path
from typing import Dict, Iterable, List, Optional

from network_utils import secure_urlopen
from vulnerability_sources import known_source_summary


NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_API_HOST = urllib.parse.urlsplit(NVD_API).hostname
DOMESTIC_ADVISORY_SOURCES = {
    "CNVD": ("SENTINEL_CNVD_FEED_URL", "SENTINEL_CNVD_FEED_TOKEN"),
    "CNNVD": ("SENTINEL_CNNVD_FEED_URL", "SENTINEL_CNNVD_FEED_TOKEN"),
}


class _NVDFeedSizeError(ValueError):
    """Raised when an NVD feed exceeds a configured decompression boundary."""


class CVECatalog:
    SYNC_STALE_AFTER = dt.timedelta(minutes=15)
    SYNC_TIME_FORMAT = "%Y-%m-%d %H:%M:%S"

    def __init__(self, path: Optional[Path] = None) -> None:
        self.path = path or Path(__file__).resolve().parent / "instance" / "cve_catalog.db"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.sync_state = {"running": False, "mode": None, "startedAt": None, "progress": 0, "total": None, "lastError": None}
        self._init_db()

    def _connect(self):
        connection = sqlite3.connect(str(self.path), timeout=30)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA synchronous=NORMAL")
        return connection

    @contextmanager
    def _db(self):
        connection = self._connect()
        try:
            yield connection
            connection.commit()
        finally:
            connection.close()

    def _init_db(self) -> None:
        with self._db() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS cves (
                    cve_id TEXT PRIMARY KEY,
                    published TEXT,
                    modified TEXT,
                    severity TEXT,
                    cvss REAL,
                    cwes TEXT,
                    description TEXT,
                    references_json TEXT,
                    source TEXT NOT NULL DEFAULT 'NVD',
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS kev (
                    cve_id TEXT PRIMARY KEY,
                    vendor TEXT,
                    product TEXT,
                    vulnerability_name TEXT,
                    date_added TEXT,
                    due_date TEXT,
                    required_action TEXT,
                    ransomware TEXT,
                    notes TEXT,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS metadata (
                    key TEXT PRIMARY KEY,
                    value TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_cves_modified ON cves(modified);
                CREATE INDEX IF NOT EXISTS idx_cves_severity ON cves(severity);
                CREATE TABLE IF NOT EXISTS cpe_matches (
                    cve_id TEXT NOT NULL,
                    criteria TEXT NOT NULL,
                    vendor TEXT,
                    product TEXT,
                    criteria_version TEXT,
                    version_start_including TEXT,
                    version_start_excluding TEXT,
                    version_end_including TEXT,
                    version_end_excluding TEXT,
                    PRIMARY KEY(cve_id, criteria)
                );
                CREATE INDEX IF NOT EXISTS idx_cpe_product ON cpe_matches(vendor,product);
                CREATE TABLE IF NOT EXISTS local_advisories (
                    source TEXT NOT NULL,
                    advisory_id TEXT NOT NULL,
                    cve_id TEXT NOT NULL DEFAULT '',
                    title TEXT,
                    severity TEXT,
                    cvss REAL,
                    published TEXT,
                    modified TEXT,
                    description TEXT,
                    references_json TEXT,
                    affected_json TEXT,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY(source, advisory_id, cve_id)
                );
                CREATE INDEX IF NOT EXISTS idx_local_advisories_cve ON local_advisories(cve_id);
                CREATE INDEX IF NOT EXISTS idx_local_advisories_id ON local_advisories(advisory_id);
            """)

    @staticmethod
    def _fetch_json(url: str, timeout: int = 30, first_hop_headers: Optional[dict] = None) -> dict:
        headers = {"Accept": "application/json", "User-Agent": "Sentinel-SAST/2.2.2"}
        api_key = os.environ.get("NVD_API_KEY")
        request = urllib.request.Request(url, headers=headers)
        try:
            target = urllib.parse.urlsplit(url)
            target_port = target.port
        except ValueError:
            target = None
            target_port = None
        if (
            api_key
            and target is not None
            and target.scheme.lower() == "https"
            and (target.hostname or "").lower() == NVD_API_HOST
            and target_port in (None, 443)
        ):
            # urllib copies ordinary request headers to redirected requests.
            # An unredirected header is sent on the first request only, so an
            # NVD redirect cannot disclose the API key to another origin.
            request.add_unredirected_header("apiKey", api_key)
        for name, value in (first_hop_headers or {}).items():
            if value:
                request.add_unredirected_header(str(name), str(value))
        with secure_urlopen(request, timeout=timeout) as response:
            max_bytes = int(os.environ.get("SENTINEL_MAX_CVE_RESPONSE_BYTES", str(64 * 1024 ** 2)))
            raw = response.read(max_bytes + 1)
            if len(raw) > max_bytes:
                raise ValueError("CVE 数据响应超过大小限制")
            return json.loads(raw.decode("utf-8"))

    def _metadata(self, key: str) -> Optional[str]:
        with self._db() as db:
            row = db.execute("SELECT value FROM metadata WHERE key=?", (key,)).fetchone()
            return row["value"] if row else None

    def _set_metadata(self, key: str, value: str) -> None:
        with self._db() as db:
            db.execute("INSERT INTO metadata(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))

    @classmethod
    def _sync_progress(cls, raw: Optional[str]) -> dict:
        try:
            progress = json.loads(raw) if raw else {}
        except (TypeError, ValueError):
            return {}
        return progress if isinstance(progress, dict) else {}

    @classmethod
    def _has_live_sync(cls, progress: dict, now: Optional[dt.datetime] = None) -> bool:
        if not progress.get("running"):
            return False
        try:
            updated_at = dt.datetime.strptime(progress.get("updatedAt", ""), cls.SYNC_TIME_FORMAT)
        except (TypeError, ValueError):
            return False
        age = (now or dt.datetime.now()) - updated_at
        return dt.timedelta(0) <= age <= cls.SYNC_STALE_AFTER

    def _claim_sync(self, full: bool) -> Optional[dict]:
        """Atomically reserve the catalog sync slot across app processes."""
        started_at = time.strftime(self.SYNC_TIME_FORMAT)
        progress = {
            "running": True,
            "mode": "full" if full else "incremental",
            "startedAt": started_at,
            "updatedAt": started_at,
            "progress": 0,
            "total": None,
        }
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT value FROM metadata WHERE key=?", ("nvd_sync_progress",)).fetchone()
            existing = self._sync_progress(row["value"] if row else None)
            if self._has_live_sync(existing):
                return None
            db.execute(
                "INSERT INTO metadata(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                ("nvd_sync_progress", json.dumps(progress)),
            )
        return progress

    def _finish_sync(self, full: bool, errors: List[str], finished_at: str) -> None:
        """Persist completion even when the worker exits before NVD writes progress."""
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT value FROM metadata WHERE key=?", ("nvd_sync_progress",)).fetchone()
            progress = self._sync_progress(row["value"] if row else None)
            progress.update({
                "running": False,
                "mode": "full" if full else "incremental",
                "finishedAt": finished_at,
                "updatedAt": finished_at,
                "errors": list(errors),
            })
            db.execute(
                "INSERT INTO metadata(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                ("nvd_sync_progress", json.dumps(progress)),
            )

    @staticmethod
    def _metric(cve: dict) -> tuple:
        metrics = cve.get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            items = metrics.get(key) or []
            if not items:
                continue
            data = items[0].get("cvssData", {})
            score = data.get("baseScore")
            severity = data.get("baseSeverity") or items[0].get("baseSeverity")
            return (str(severity or "unknown").lower(), float(score) if score is not None else None)
        return ("unknown", None)

    @staticmethod
    def _description(cve: dict) -> str:
        descriptions = cve.get("descriptions", [])
        for item in descriptions:
            if item.get("lang") == "en":
                return item.get("value", "")
        return descriptions[0].get("value", "") if descriptions else ""

    def _upsert_nvd(self, vulnerabilities: List[dict], replace_cpes: bool = True) -> int:
        rows = []
        cpe_rows = []
        now = time.strftime("%Y-%m-%d %H:%M:%S")
        for wrapper in vulnerabilities:
            cve = wrapper.get("cve", wrapper)
            cve_id = cve.get("id")
            if not cve_id:
                continue
            severity, score = self._metric(cve)
            cwes = sorted({item.get("value") for weakness in cve.get("weaknesses", []) for item in weakness.get("description", []) if item.get("value", "").startswith("CWE-")})
            references = [item.get("url") for item in cve.get("references", []) if item.get("url")][:30]
            rows.append((
                cve_id.upper(), cve.get("published"), cve.get("lastModified"), severity, score,
                ",".join(cwes), self._description(cve)[:12000], json.dumps(references, ensure_ascii=False), "NVD", now,
            ))
            def walk_nodes(value):
                if isinstance(value, dict):
                    for match in value.get("cpeMatch", []):
                        if match.get("vulnerable") is False:
                            continue
                        criteria = match.get("criteria", "")
                        parts = criteria.split(":")
                        if len(parts) >= 6:
                            cpe_rows.append((
                                cve_id.upper(), criteria, urllib.parse.unquote(parts[3]).lower(),
                                urllib.parse.unquote(parts[4]).lower(), urllib.parse.unquote(parts[5]),
                                match.get("versionStartIncluding"), match.get("versionStartExcluding"),
                                match.get("versionEndIncluding"), match.get("versionEndExcluding"),
                            ))
                    for child in value.get("nodes", []):
                        walk_nodes(child)
                elif isinstance(value, list):
                    for child in value:
                        walk_nodes(child)
            walk_nodes(cve.get("configurations", []))
        if rows:
            with self._db() as db:
                db.executemany("""
                    INSERT INTO cves(cve_id,published,modified,severity,cvss,cwes,description,references_json,source,updated_at)
                    VALUES(?,?,?,?,?,?,?,?,?,?)
                    ON CONFLICT(cve_id) DO UPDATE SET
                      published=excluded.published, modified=excluded.modified, severity=excluded.severity,
                      cvss=excluded.cvss, cwes=excluded.cwes, description=excluded.description,
                      references_json=excluded.references_json, source=excluded.source, updated_at=excluded.updated_at
                """, rows)
                if replace_cpes:
                    db.executemany("DELETE FROM cpe_matches WHERE cve_id=?", [(row[0],) for row in rows])
                if cpe_rows:
                    db.executemany("""
                        INSERT OR REPLACE INTO cpe_matches(
                          cve_id,criteria,vendor,product,criteria_version,version_start_including,
                          version_start_excluding,version_end_including,version_end_excluding
                        ) VALUES(?,?,?,?,?,?,?,?,?)
                    """, cpe_rows)
        return len(rows)

    def update_kev(self) -> int:
        payload = self._fetch_json(os.environ.get("SENTINEL_CISA_KEV_URL", CISA_KEV_URL), timeout=30)
        now = time.strftime("%Y-%m-%d %H:%M:%S")
        rows = []
        for item in payload.get("vulnerabilities", []):
            cve_id = item.get("cveID")
            if not cve_id:
                continue
            rows.append((
                cve_id.upper(), item.get("vendorProject"), item.get("product"), item.get("vulnerabilityName"),
                item.get("dateAdded"), item.get("dueDate"), item.get("requiredAction"),
                item.get("knownRansomwareCampaignUse"), item.get("notes"), now,
            ))
        with self._db() as db:
            db.executemany("""
                INSERT INTO kev(cve_id,vendor,product,vulnerability_name,date_added,due_date,required_action,ransomware,notes,updated_at)
                VALUES(?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(cve_id) DO UPDATE SET
                  vendor=excluded.vendor, product=excluded.product, vulnerability_name=excluded.vulnerability_name,
                  date_added=excluded.date_added, due_date=excluded.due_date, required_action=excluded.required_action,
                  ransomware=excluded.ransomware, notes=excluded.notes, updated_at=excluded.updated_at
            """, rows)
        self._set_metadata("kev_updated_at", now)
        return len(rows)

    @staticmethod
    def _local_severity(value) -> str:
        aliases = {
            "critical": "critical", "严重": "critical", "超危": "critical",
            "high": "high", "高": "high", "高危": "high",
            "medium": "medium", "moderate": "medium", "中": "medium", "中危": "medium",
            "low": "low", "低": "low", "低危": "low",
        }
        return aliases.get(str(value or "").strip().lower(), "unknown")

    @staticmethod
    def _local_text(value, limit: int) -> str:
        return str(value or "").strip()[:limit]

    @classmethod
    def _normalize_local_advisory(cls, source: str, item: dict) -> dict:
        if not isinstance(item, dict):
            raise ValueError("%s Feed 公告必须是对象" % source)
        advisory_id = cls._local_text(item.get("id"), 128).upper()
        if not re.fullmatch(r"%s-[A-Z0-9][A-Z0-9._-]{2,120}" % source, advisory_id):
            raise ValueError("%s Feed 包含无效公告编号" % source)
        cve_ids = item.get("cveIds", [])
        if not isinstance(cve_ids, list):
            raise ValueError("%s %s 的 cveIds 必须是数组" % (source, advisory_id))
        if len(cve_ids) > 100:
            raise ValueError("%s %s 的 CVE 映射超过限制" % (source, advisory_id))
        normalized_cves = []
        for value in cve_ids:
            cve_id = cls._local_text(value, 32).upper()
            if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", cve_id):
                raise ValueError("%s %s 包含无效 CVE 编号" % (source, advisory_id))
            normalized_cves.append(cve_id)
        references = item.get("references", [])
        if not isinstance(references, list):
            raise ValueError("%s %s 的 references 必须是数组" % (source, advisory_id))
        normalized_references = []
        for entry in references[:50]:
            url = entry.get("url") if isinstance(entry, dict) else entry
            url = cls._local_text(url, 2048)
            parsed = urllib.parse.urlsplit(url)
            if url and parsed.scheme.lower() in {"http", "https"} and parsed.hostname:
                normalized_references.append(url)
        affected = item.get("affected", [])
        if not isinstance(affected, list):
            raise ValueError("%s %s 的 affected 必须是数组" % (source, advisory_id))
        affected = [entry for entry in affected[:100] if isinstance(entry, (dict, str))]
        if len(json.dumps(affected, ensure_ascii=False)) > 64 * 1024:
            raise ValueError("%s %s 的 affected 数据超过限制" % (source, advisory_id))
        score = item.get("cvss")
        if score in (None, ""):
            score = None
        else:
            try:
                score = float(score)
            except (TypeError, ValueError) as exc:
                raise ValueError("%s %s 的 CVSS 无效" % (source, advisory_id)) from exc
            if not 0 <= score <= 10:
                raise ValueError("%s %s 的 CVSS 超出范围" % (source, advisory_id))
        return {
            "source": source,
            "id": advisory_id,
            "cveIds": sorted(set(normalized_cves)),
            "title": cls._local_text(item.get("title"), 1000),
            "severity": cls._local_severity(item.get("severity")),
            "cvss": score,
            "published": cls._local_text(item.get("published"), 64),
            "modified": cls._local_text(item.get("modified"), 64),
            "description": cls._local_text(item.get("description"), 12000),
            "references": normalized_references,
            "affected": affected,
        }

    def _replace_local_advisories(self, source: str, advisories: List[dict]) -> int:
        now = time.strftime(self.SYNC_TIME_FORMAT)
        rows = []
        for advisory in advisories:
            cve_ids = advisory["cveIds"] or [""]
            for cve_id in cve_ids:
                rows.append((
                    source, advisory["id"], cve_id, advisory["title"], advisory["severity"],
                    advisory["cvss"], advisory["published"], advisory["modified"],
                    advisory["description"], json.dumps(advisory["references"], ensure_ascii=False),
                    json.dumps(advisory["affected"], ensure_ascii=False), now,
                ))
        with self._db() as db:
            db.execute("DELETE FROM local_advisories WHERE source=?", (source,))
            if rows:
                db.executemany("""
                    INSERT INTO local_advisories(
                      source,advisory_id,cve_id,title,severity,cvss,published,modified,
                      description,references_json,affected_json,updated_at
                    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
                """, rows)
        self._set_metadata("%s_updated_at" % source.lower(), now)
        return len(advisories)

    def sync_local_advisory_source(self, source: str) -> int:
        source = source.upper()
        if source not in DOMESTIC_ADVISORY_SOURCES:
            raise ValueError("不支持的本地公告源：%s" % source)
        url_env, token_env = DOMESTIC_ADVISORY_SOURCES[source]
        url = os.environ.get(url_env, "").strip()
        if not url:
            return 0
        token = os.environ.get(token_env, "").strip()
        headers = {"Authorization": "Bearer %s" % token} if token else None
        payload = self._fetch_json(url, timeout=30, first_hop_headers=headers)
        if not isinstance(payload, dict):
            raise ValueError("%s Feed 根节点必须是对象" % source)
        schema_version = str(payload.get("schemaVersion", "")).strip()
        if not re.fullmatch(r"1(?:\.[0-9]+)*", schema_version):
            raise ValueError("%s Feed schemaVersion 必须为 1.x" % source)
        if str(payload.get("source", "")).strip().upper() != source:
            raise ValueError("%s Feed source 字段不匹配" % source)
        items = payload.get("advisories")
        if not isinstance(items, list):
            raise ValueError("%s Feed advisories 必须是数组" % source)
        max_items = max(1, int(os.environ.get("SENTINEL_MAX_LOCAL_ADVISORIES", "200000")))
        if len(items) > max_items:
            raise ValueError("%s Feed 公告数量超过限制" % source)
        if not items and not payload.get("allowEmpty"):
            with self._db() as db:
                existing = db.execute(
                    "SELECT 1 FROM local_advisories WHERE source=? LIMIT 1", (source,)
                ).fetchone()
            if existing:
                raise ValueError("%s Feed 空快照需要 allowEmpty=true" % source)
        normalized = [self._normalize_local_advisory(source, item) for item in items]
        return self._replace_local_advisories(source, normalized)

    @staticmethod
    def _iso(value: dt.datetime) -> str:
        return value.astimezone(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")

    @staticmethod
    def _decode_nvd_feed(compressed: bytes, max_expanded: int, max_ratio: int) -> dict:
        if max_expanded <= 0 or max_ratio <= 0:
            raise ValueError("NVD feed decompression limits must be positive")

        ratio_limit = len(compressed) * max_ratio
        expanded_limit = min(max_expanded, ratio_limit)
        expanded = bytearray()
        with gzip.GzipFile(fileobj=io.BytesIO(compressed), mode="rb") as archive:
            while True:
                remaining = expanded_limit - len(expanded) + 1
                chunk = archive.read(min(1024 ** 2, remaining))
                if not chunk:
                    break
                expanded.extend(chunk)
                if len(expanded) > expanded_limit:
                    raise _NVDFeedSizeError(
                        "NVD feed exceeds expanded-size or compression-ratio limit"
                    )
        payload = json.loads(expanded)
        if not isinstance(payload, dict):
            raise ValueError("NVD feed root must be a JSON object")
        return payload

    def _sync_nvd_feeds(self, full: bool) -> int:
        current_year = dt.datetime.now().year
        labels = [str(year) for year in range(2002, current_year + 1)] if full else ["modified"]
        completed_labels = []
        if full:
            try:
                completed_labels = json.loads(self._metadata("nvd_feed_completed_years") or "[]")
            except ValueError:
                completed_labels = []
            labels = [label for label in labels if label not in completed_labels]
        template = os.environ.get("SENTINEL_NVD_FEED_TEMPLATE", "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{label}.json.gz")
        imported = 0
        max_compressed = int(os.environ.get("SENTINEL_MAX_NVD_FEED_BYTES", str(256 * 1024 ** 2)))
        max_expanded = int(os.environ.get("SENTINEL_MAX_NVD_FEED_EXPANDED_BYTES", str(512 * 1024 ** 2)))
        max_ratio = int(os.environ.get("SENTINEL_MAX_NVD_FEED_COMPRESSION_RATIO", "100"))
        for index, label in enumerate(labels, 1):
            url = template.format(label=label)
            request = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (compatible; Sentinel-SAST/2.1; CVE sync)"})
            last_error = None
            payload = None
            for attempt in range(3):
                try:
                    with secure_urlopen(request, timeout=180) as response:
                        compressed = response.read(max_compressed + 1)
                    if len(compressed) > max_compressed:
                        raise ValueError("NVD %s 数据包超过大小限制" % label)
                    payload = self._decode_nvd_feed(compressed, max_expanded, max_ratio)
                    break
                except _NVDFeedSizeError as exc:
                    # Retrying the same oversized feed only repeats the CPU and
                    # memory cost of the rejected decompression.
                    last_error = exc
                    payload = None
                    break
                except Exception as exc:
                    last_error = exc
                    payload = None
                    if attempt < 2:
                        time.sleep(2 ** attempt)
            if payload is None:
                raise RuntimeError("NVD %s 数据包下载或校验失败：%s" % (label, last_error))
            vulnerabilities = payload.get("vulnerabilities", [])
            # A full feed is authoritative too: removed configurations must not
            # leave stale product-to-CVE matches behind.
            imported += self._upsert_nvd(vulnerabilities, replace_cpes=True)
            if full:
                completed_labels.append(label)
                self._set_metadata("nvd_feed_completed_years", json.dumps(sorted(set(completed_labels))))
            progress = {"running": True, "mode": "full" if full else "incremental", "progress": index, "total": len(labels), "label": label, "cvesImported": imported, "updatedAt": time.strftime("%Y-%m-%d %H:%M:%S")}
            with self.lock:
                self.sync_state.update({"progress": index, "total": len(labels)})
            self._set_metadata("nvd_sync_progress", json.dumps(progress))
        now_iso = self._iso(dt.datetime.now(dt.timezone.utc))
        self._set_metadata("nvd_full_at" if full else "nvd_incremental_at", now_iso)
        if full:
            # Completed-year markers are only an interrupted-run checkpoint.
            # Keeping them after success would make every later full refresh a
            # no-op because all annual feeds would appear already imported.
            self._set_metadata("nvd_feed_completed_years", "[]")
        self._set_metadata("nvd_last_total", str(imported))
        self._set_metadata("nvd_partial", "")
        self._set_metadata("nvd_sync_progress", json.dumps({"running": False, "mode": "full" if full else "incremental", "progress": len(labels), "total": len(labels), "cvesImported": imported, "updatedAt": time.strftime("%Y-%m-%d %H:%M:%S"), "completed": True}))
        return imported

    def sync_nvd(self, full: bool = False) -> int:
        if os.environ.get("SENTINEL_NVD_SYNC_METHOD", "feeds").lower() == "feeds":
            return self._sync_nvd_feeds(full)
        base = os.environ.get("SENTINEL_NVD_URL", NVD_API)
        page_size = int(os.environ.get("SENTINEL_NVD_PAGE_SIZE", "2000"))
        max_pages = int(os.environ.get("SENTINEL_NVD_MAX_PAGES", "500"))
        query = {"resultsPerPage": page_size, "startIndex": 0}
        if not full:
            last = self._metadata("nvd_incremental_at")
            end = dt.datetime.now(dt.timezone.utc)
            try:
                start = dt.datetime.fromisoformat(last.replace("Z", "+00:00")) if last else end - dt.timedelta(days=7)
            except ValueError:
                start = end - dt.timedelta(days=7)
            # NVD limits last-modified ranges; seven days keeps automatic refresh small.
            query["lastModStartDate"] = self._iso(start - dt.timedelta(minutes=5))
            query["lastModEndDate"] = self._iso(end)
        total_imported = 0
        pages = 0
        total_results = None
        completed = False
        delay = float(os.environ.get("SENTINEL_NVD_DELAY", "0.7" if os.environ.get("NVD_API_KEY") else "6.2"))
        while pages < max_pages:
            url = base + "?" + urllib.parse.urlencode(query)
            payload = self._fetch_json(url, timeout=60)
            vulnerabilities = payload.get("vulnerabilities", [])
            total_results = int(payload.get("totalResults", len(vulnerabilities)))
            total_imported += self._upsert_nvd(vulnerabilities)
            pages += 1
            with self.lock:
                self.sync_state.update({"progress": query["startIndex"] + len(vulnerabilities), "total": total_results})
            self._set_metadata("nvd_sync_progress", json.dumps({
                "running": True, "mode": "full" if full else "incremental",
                "progress": query["startIndex"] + len(vulnerabilities), "total": total_results,
                "updatedAt": time.strftime("%Y-%m-%d %H:%M:%S"),
            }))
            query["startIndex"] += len(vulnerabilities)
            if not vulnerabilities or query["startIndex"] >= total_results:
                completed = True
                break
            time.sleep(delay)
        now_iso = self._iso(dt.datetime.now(dt.timezone.utc))
        if completed:
            self._set_metadata("nvd_full_at" if full else "nvd_incremental_at", now_iso)
            self._set_metadata("nvd_partial", "")
        else:
            self._set_metadata("nvd_partial", json.dumps({"full": full, "imported": total_imported, "total": total_results, "at": now_iso}))
        self._set_metadata("nvd_sync_progress", json.dumps({
            "running": False, "mode": "full" if full else "incremental",
            "progress": query["startIndex"], "total": total_results,
            "updatedAt": time.strftime("%Y-%m-%d %H:%M:%S"), "completed": completed,
        }))
        self._set_metadata("nvd_last_total", str(total_results or 0))
        return total_imported

    def _sync_worker(self, full: bool) -> None:
        errors = []
        kev_count = 0
        nvd_count = 0
        local_counts = {}
        try:
            try:
                kev_count = self.update_kev()
            except Exception as exc:
                errors.append("CISA KEV: %s" % exc)
            source_items = known_source_summary().get("items", [])
            active_local_sources = {
                item.get("id", "").upper() for item in source_items
                if item.get("active") and item.get("adapter") == "normalized-advisory-feed"
            }
            for source in sorted(active_local_sources):
                try:
                    local_counts[source] = self.sync_local_advisory_source(source)
                except Exception as exc:
                    errors.append("%s: %s" % (source, exc))
            try:
                nvd_count = self.sync_nvd(full=full)
            except Exception as exc:
                errors.append("NVD: %s" % exc)
        except BaseException as exc:
            errors.append("sync worker: %s" % exc)
            raise
        finally:
            finished_at = time.strftime(self.SYNC_TIME_FORMAT)
            try:
                self._set_metadata("last_sync_summary", json.dumps({
                    "kev": kev_count, "nvd": nvd_count, "full": full,
                    "localAdvisories": local_counts, "errors": errors, "at": finished_at,
                }, ensure_ascii=False))
            except Exception as exc:
                errors.append("sync summary: %s" % exc)
            try:
                self._finish_sync(full, errors, finished_at)
            except Exception as exc:
                errors.append("sync progress: %s" % exc)
            with self.lock:
                self.sync_state["lastError"] = "; ".join(errors) if errors else None
                self.sync_state["running"] = False
                self.sync_state["finishedAt"] = finished_at

    def start_sync(self, full: bool = False) -> dict:
        with self.lock:
            if self.sync_state["running"]:
                return self.status()
            progress = self._claim_sync(full)
            if progress is None:
                return self.status()
            self.sync_state.update({
                "running": True, "mode": progress["mode"], "startedAt": progress["startedAt"],
                "progress": 0, "total": None, "lastError": None,
            })
        try:
            threading.Thread(target=self._sync_worker, args=(full,), daemon=True).start()
        except Exception as exc:
            error = "sync worker: %s" % exc
            finished_at = time.strftime(self.SYNC_TIME_FORMAT)
            self._finish_sync(full, [error], finished_at)
            with self.lock:
                self.sync_state.update({"running": False, "lastError": error, "finishedAt": finished_at})
        return self.status()

    def ensure_cves(self, cve_ids: Iterable[str], online: bool = True) -> Dict[str, dict]:
        ids = sorted({item.upper() for item in cve_ids if item and item.upper().startswith("CVE-")})
        existing = self.lookup(ids)
        missing = [item for item in ids if item not in existing]
        if online and os.environ.get("SENTINEL_NVD_ON_DEMAND", "0") == "1":
            max_fetch = int(os.environ.get("SENTINEL_NVD_ON_DEMAND_MAX", "20"))
            delay = 0.7 if os.environ.get("NVD_API_KEY") else 6.2
            for index, cve_id in enumerate(missing[:max_fetch]):
                try:
                    url = os.environ.get("SENTINEL_NVD_URL", NVD_API) + "?" + urllib.parse.urlencode({"cveId": cve_id})
                    payload = self._fetch_json(url, timeout=20)
                    self._upsert_nvd(payload.get("vulnerabilities", []))
                    if index + 1 < min(len(missing), max_fetch):
                        time.sleep(delay)
                except Exception:
                    break
            existing = self.lookup(ids)
        return existing

    def lookup(self, cve_ids: Iterable[str]) -> Dict[str, dict]:
        ids = sorted({item.upper() for item in cve_ids if item})
        if not ids:
            return {}
        placeholders = ",".join("?" for _ in ids)
        with self._db() as db:
            rows = db.execute("""
                SELECT c.*, k.vendor, k.product, k.vulnerability_name, k.date_added, k.due_date,
                       k.required_action, k.ransomware, k.notes
                FROM cves c LEFT JOIN kev k ON c.cve_id=k.cve_id
                WHERE c.cve_id IN (%s)
            """ % placeholders, ids).fetchall()
            # KEV can contain a CVE before its NVD record has been synchronized.
            kev_only = db.execute("SELECT * FROM kev WHERE cve_id IN (%s)" % placeholders, ids).fetchall()
            local_rows = db.execute(
                "SELECT * FROM local_advisories WHERE cve_id IN (%s) ORDER BY source,advisory_id" % placeholders,
                ids,
            ).fetchall()
        result = {}
        for row in rows:
            result[row["cve_id"]] = {
                "id": row["cve_id"], "published": row["published"], "modified": row["modified"],
                "severity": row["severity"], "cvss": row["cvss"],
                "cwes": [item for item in (row["cwes"] or "").split(",") if item],
                "description": row["description"], "references": json.loads(row["references_json"] or "[]"),
                "knownExploited": row["date_added"] is not None,
                "kev": {"vendor": row["vendor"], "product": row["product"], "name": row["vulnerability_name"], "dateAdded": row["date_added"], "dueDate": row["due_date"], "requiredAction": row["required_action"], "ransomware": row["ransomware"], "notes": row["notes"]} if row["date_added"] else None,
            }
        for row in kev_only:
            if row["cve_id"] not in result:
                result[row["cve_id"]] = {"id": row["cve_id"], "knownExploited": True, "kev": {"vendor": row["vendor"], "product": row["product"], "name": row["vulnerability_name"], "dateAdded": row["date_added"], "dueDate": row["due_date"], "requiredAction": row["required_action"], "ransomware": row["ransomware"], "notes": row["notes"]}}
        for row in local_rows:
            advisory = {
                "id": row["advisory_id"], "source": row["source"], "title": row["title"],
                "severity": row["severity"], "cvss": row["cvss"], "published": row["published"],
                "modified": row["modified"], "description": row["description"],
                "references": json.loads(row["references_json"] or "[]"),
                "affected": json.loads(row["affected_json"] or "[]"),
            }
            current = result.setdefault(row["cve_id"], {
                "id": row["cve_id"], "published": row["published"], "modified": row["modified"],
                "severity": row["severity"], "cvss": row["cvss"], "cwes": [],
                "description": row["description"] or row["title"], "references": advisory["references"],
                "knownExploited": False, "kev": None,
            })
            current.setdefault("localAdvisories", []).append(advisory)
        return result

    @staticmethod
    def _version_key(version: str):
        parts = []
        for item in __import__("re").split(r"([0-9]+)", (version or "").lower()):
            if item.isdigit():
                parts.append((1, int(item)))
            elif item:
                parts.append((0, item))
        return tuple(parts)

    @classmethod
    def _version_matches(cls, version: str, row) -> bool:
        criterion = row["criteria_version"]
        if criterion not in {"", "*", "-"} and version != criterion:
            return False
        current = cls._version_key(version)
        checks = (
            ("version_start_including", lambda value: current >= cls._version_key(value)),
            ("version_start_excluding", lambda value: current > cls._version_key(value)),
            ("version_end_including", lambda value: current <= cls._version_key(value)),
            ("version_end_excluding", lambda value: current < cls._version_key(value)),
        )
        return all(not row[key] or predicate(row[key]) for key, predicate in checks)

    def match_cpes(self, products: Iterable[dict]) -> Dict[str, List[dict]]:
        """Match CycloneDX/SPDX CPE fingerprints against synchronized NVD ranges."""
        result = {}
        with self._db() as db:
            for product in products:
                cpe = product.get("cpe", "")
                parts = cpe.split(":")
                if len(parts) < 6:
                    continue
                vendor = urllib.parse.unquote(parts[3]).lower()
                name = urllib.parse.unquote(parts[4]).lower()
                version = product.get("version") or urllib.parse.unquote(parts[5])
                rows = db.execute("SELECT * FROM cpe_matches WHERE vendor=? AND product=?", (vendor, name)).fetchall()
                matched_ids = [row["cve_id"] for row in rows if self._version_matches(version, row)]
                details = self.lookup(matched_ids)
                result[cpe] = [details[item] for item in matched_ids if item in details]
        return result

    def search(self, query: str, limit: int = 50) -> List[dict]:
        query = (query or "").strip()
        if not query:
            return []
        limit = max(1, min(int(limit), 100))
        if query.upper().startswith("CVE-"):
            exact = self.lookup([query.upper()])
            if exact:
                return list(exact.values())
        needle = "%%%s%%" % query
        with self._db() as db:
            rows = db.execute("""
                SELECT cve_id FROM cves
                WHERE cve_id LIKE ? OR description LIKE ?
                ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END,
                         published DESC
                LIMIT ?
            """, (needle.upper(), needle, limit)).fetchall()
            local_rows = db.execute("""
                SELECT * FROM local_advisories
                WHERE advisory_id LIKE ? OR title LIKE ? OR description LIKE ? OR cve_id LIKE ?
                ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END,
                         published DESC
                LIMIT ?
            """, (needle.upper(), needle, needle, needle.upper(), limit)).fetchall()
        details = self.lookup([row["cve_id"] for row in rows])
        results = [details[row["cve_id"]] for row in rows if row["cve_id"] in details]
        local_items = {}
        for row in local_rows:
            key = (row["source"], row["advisory_id"])
            item = local_items.setdefault(key, {
                "id": row["advisory_id"], "type": "local-advisory", "source": row["source"],
                "title": row["title"], "severity": row["severity"], "cvss": row["cvss"],
                "published": row["published"], "modified": row["modified"],
                "description": row["description"], "references": json.loads(row["references_json"] or "[]"),
                "affected": json.loads(row["affected_json"] or "[]"), "cveIds": [], "cwes": [],
                "knownExploited": False,
            })
            if row["cve_id"]:
                item["cveIds"].append(row["cve_id"])
        results.extend(local_items.values())
        return results[:limit]

    def status(self) -> dict:
        with self._db() as db:
            cves = db.execute("SELECT COUNT(*) FROM cves").fetchone()[0]
            kev = db.execute("SELECT COUNT(*) FROM kev").fetchone()[0]
            cpe_matches = db.execute("SELECT COUNT(*) FROM cpe_matches").fetchone()[0]
            severity_rows = db.execute("SELECT severity,COUNT(*) AS count FROM cves GROUP BY severity").fetchall()
            local_rows = db.execute(
                "SELECT source,COUNT(DISTINCT advisory_id) AS count FROM local_advisories GROUP BY source"
            ).fetchall()
        with self.lock:
            state = dict(self.sync_state)
        progress_raw = self._metadata("nvd_sync_progress")
        try:
            catalog_progress = json.loads(progress_raw) if progress_raw else None
        except ValueError:
            catalog_progress = None
        source_summary = known_source_summary()
        active_source_names = [item["name"] for item in source_summary["items"] if item.get("active")]
        return {
            "cves": cves, "knownExploited": kev, "cpeMatches": cpe_matches,
            "localAdvisories": sum(row["count"] for row in local_rows),
            "localAdvisoriesBySource": {row["source"]: row["count"] for row in local_rows},
            "severity": {row["severity"]: row["count"] for row in severity_rows},
            "nvdIncrementalAt": self._metadata("nvd_incremental_at"),
            "nvdFullAt": self._metadata("nvd_full_at"),
            "kevUpdatedAt": self._metadata("kev_updated_at"),
            "cnvdUpdatedAt": self._metadata("cnvd_updated_at"),
            "cnnvdUpdatedAt": self._metadata("cnnvd_updated_at"),
            "lastSyncSummary": self._metadata("last_sync_summary"),
            "partialSync": self._metadata("nvd_partial"),
            "sync": state,
            "catalogProgress": catalog_progress,
            "sources": active_source_names,
            "knownSources": source_summary,
        }


CVE_CATALOG = CVECatalog()
