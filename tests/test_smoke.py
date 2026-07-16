import functools
import gzip
import http.server
import io
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
os.environ["SENTINEL_AUTO_CVE_SYNC"] = "0"
os.environ["SENTINEL_OFFLINE"] = "1"

from app import app  # noqa: E402
from cve_catalog import CVECatalog  # noqa: E402
from cve_catalog import CVE_CATALOG  # noqa: E402
from network_utils import PRIVATE_TARGETS_ENV  # noqa: E402
from vulnerability_db import VULNERABILITY_DB  # noqa: E402


class SentinelSmokeTests(unittest.TestCase):
    def setUp(self):
        app.config.update(TESTING=True)
        self.client = app.test_client()

    def test_demo_scan_contains_exploit_guidance(self):
        response = self.client.post("/api/demo-scan")
        self.assertEqual(response.status_code, 200, msg=response.get_data(as_text=True))
        data = response.get_json()
        self.assertGreater(data["summary"]["findings"], 0)
        self.assertEqual(data["engine"]["version"], "2.2.0-dev")
        self.assertEqual(data["summary"]["potentialFindings"], data["summary"]["findings"])
        self.assertEqual(data["summary"]["knownCveFindings"], 0)
        self.assertIn("exploitPoint", data["findings"][0]["exploit"])
        self.assertIn("vulnerabilityType", data["findings"][0]["exploit"])
        self.assertGreaterEqual(len(data["findings"][0]["exploit"]["exploitChain"]), 4)

    def test_xss_result_includes_forward_context_type_and_complete_chain(self):
        source = b"""async function renderArticle() {
  const response = await fetch('/api/article');
  const article = await response.json();
  document.getElementById('article-content').innerHTML =
    article.content;
}
"""
        response = self.client.post(
            "/api/scan",
            data={"online": "0", "files": (io.BytesIO(source), "article.js")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        findings = [item for item in response.get_json()["findings"] if item["ruleId"] == "JS-XSS-003"]
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        exploit = finding["exploit"]
        self.assertEqual(exploit["vulnerabilityType"], "DOM 型跨站脚本（DOM XSS）")
        self.assertIn("高可能可利用", exploit["exploitability"])
        self.assertEqual(exploit["missingEvidence"], [])
        self.assertEqual(len(exploit["exploitChain"]), 5)
        self.assertTrue(any("article.content" in line["text"] for line in finding["snippet"]["lines"]))

    def test_zip_is_scanned_and_traversal_member_is_rejected(self):
        payload = io.BytesIO()
        with zipfile.ZipFile(payload, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("src/vuln.py", "import os\nos.system(input())\n")
            archive.writestr("requirements.txt", "flask==1.0.0\n")
            archive.writestr("../escape.py", "eval(input())\n")
        payload.seek(0)
        response = self.client.post(
            "/api/scan",
            data={"online": "0", "files": (payload, "project.zip")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        paths = [item["path"] for item in data["files"]]
        self.assertTrue(any(path.endswith("src/vuln.py") for path in paths))
        self.assertFalse(any("escape.py" in path for path in paths))
        self.assertEqual(data["ingestion"]["archives"], 1)
        self.assertEqual(data["summary"]["dependencies"], 1)

    def test_broken_ssl_keylog_path_does_not_break_dependency_scan(self):
        payload = io.BytesIO(b"flask==1.0.0\n")
        with mock.patch.dict(os.environ, {
            "SENTINEL_OFFLINE": "0",
            "SENTINEL_OSV_URL": "https://127.0.0.1:1/v1/querybatch",
            "SSLKEYLOGFILE": r"Z:\not-writable\tls_key.txt",
        }):
            response = self.client.post(
                "/api/scan",
                data={"files": (payload, "requirements.txt")},
                content_type="multipart/form-data",
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["summary"]["dependencies"], 1)

    def test_known_cve_and_kev_are_counted_separately(self):
        advisory = {"id": "GHSA-test", "aliases": ["CVE-2099-0001"], "summary": "known dependency issue", "references": []}
        cve = {
            "id": "CVE-2099-0001", "severity": "critical", "cvss": 9.8, "cwes": ["CWE-78"],
            "description": "known exploited test issue", "references": [], "knownExploited": True,
            "kev": {"vendor": "Vendor", "product": "Product", "requiredAction": "Update", "dueDate": "2099-01-01"},
        }
        payload = io.BytesIO(b"flask==1.0.0\n")
        key = VULNERABILITY_DB._cache_key("PyPI", "flask", "1.0.0")
        with mock.patch.object(VULNERABILITY_DB, "query_dependencies", return_value={key: [advisory]}), \
                mock.patch.object(CVE_CATALOG, "ensure_cves", return_value={"CVE-2099-0001": cve}):
            response = self.client.post(
                "/api/scan", data={"online": "0", "files": (payload, "requirements.txt")},
                content_type="multipart/form-data",
            )
        data = response.get_json()
        self.assertEqual(data["summary"]["knownCveFindings"], 1)
        self.assertEqual(data["summary"]["kevFindings"], 1)
        self.assertEqual(data["findings"][0]["cves"], ["CVE-2099-0001"])

    def test_markdown_report_includes_exploit_section(self):
        scan = self.client.post("/api/demo-scan").get_json()
        response = self.client.post("/api/report", json=scan)
        self.assertEqual(response.status_code, 200)
        self.assertIn("利用点与验证".encode("utf-8"), response.data)
        self.assertIn(("sentinel-%s.md" % scan["scanId"]), response.headers["Content-Disposition"])

    def test_sarif_report_contains_rules_locations_and_fingerprints(self):
        scan = self.client.post("/api/demo-scan").get_json()
        response = self.client.post("/api/report/sarif", json=scan)
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        self.assertEqual(response.mimetype, "application/sarif+json")
        sarif = response.get_json()
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["version"], "2.2.0-dev")
        self.assertEqual(len(run["results"]), scan["summary"]["findings"])
        self.assertEqual(len({rule["id"] for rule in run["tool"]["driver"]["rules"]}), len(run["tool"]["driver"]["rules"]))
        first = run["results"][0]
        self.assertIn(first["level"], {"error", "warning", "note"})
        self.assertGreaterEqual(first["locations"][0]["physicalLocation"]["region"]["startLine"], 1)
        self.assertIn("sentinelFindingId/v1", first["partialFingerprints"])
        self.assertIn("security-severity", run["tool"]["driver"]["rules"][0]["properties"])

    def test_json_report_round_trips_scan_and_rejects_invalid_findings(self):
        scan = self.client.post("/api/demo-scan").get_json()
        response = self.client.post("/api/report/json", json=scan)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["scanId"], scan["scanId"])
        self.assertIn(("sentinel-%s.json" % scan["scanId"]), response.headers["Content-Disposition"])
        invalid = self.client.post("/api/report/sarif", json={"findings": "invalid"})
        self.assertEqual(invalid.status_code, 400)

    def test_7z_archive_when_py7zr_is_available(self):
        try:
            import py7zr
        except ImportError:
            self.skipTest("py7zr is optional")
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "sample.py"
            archive_path = Path(temp) / "sample.7z"
            source.write_text("eval(input())\n", encoding="utf-8")
            with py7zr.SevenZipFile(str(archive_path), "w") as archive:
                archive.write(str(source), arcname="src/sample.py")
            payload = io.BytesIO(archive_path.read_bytes())
        response = self.client.post(
            "/api/scan",
            data={"online": "0", "files": (payload, "sample.7z")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertTrue(any(item["path"].endswith("src/sample.py") for item in data["files"]))

    def test_remote_archive_url_is_downloaded_and_scanned(self):
        class QuietHandler(http.server.SimpleHTTPRequestHandler):
            def log_message(self, *_args):
                pass

        with tempfile.TemporaryDirectory() as temp:
            archive_path = Path(temp) / "source.zip"
            with zipfile.ZipFile(str(archive_path), "w", zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("src/remote.py", "import os\nos.system(input())\n")
            handler = functools.partial(QuietHandler, directory=temp)
            server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with mock.patch.dict(os.environ, {PRIVATE_TARGETS_ENV: "1"}):
                    response = self.client.post("/api/scan-url", json={"url": "http://127.0.0.1:%d/source.zip" % server.server_port, "online": False})
            finally:
                server.shutdown()
                server.server_close()
        self.assertEqual(response.status_code, 200, msg=response.get_data(as_text=True))
        data = response.get_json()
        self.assertEqual(data["source"]["type"], "download")
        self.assertTrue(any(item["path"].endswith("src/remote.py") for item in data["files"]))

    def test_website_crawl_collects_pages_assets_and_source_maps(self):
        class QuietHandler(http.server.SimpleHTTPRequestHandler):
            def log_message(self, *_args):
                pass

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "index.html").write_text('<html><body><a target="_blank" href="/popup.html">popup</a><script src="/app.js"></script></body></html>', encoding="utf-8")
            (root / "popup.html").write_text('<html><body><script>eval(location.hash.slice(1))</script></body></html>', encoding="utf-8")
            (root / "app.js").write_text('eval("window.runtimeProbe=1"); document.body.innerHTML = location.search;\n//# sourceMappingURL=app.js.map', encoding="utf-8")
            source_map = {"version": 3, "sources": ["src/original.js"], "sourcesContent": ["eval(userInput);"], "names": [], "mappings": ""}
            (root / "app.js.map").write_text(json.dumps(source_map), encoding="utf-8")
            handler = functools.partial(QuietHandler, directory=temp)
            server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with mock.patch.dict(os.environ, {PRIVATE_TARGETS_ENV: "1"}):
                    response = self.client.post("/api/scan-web", json={
                        "url": "http://127.0.0.1:%d/index.html" % server.server_port,
                        "maxPages": 5, "includeThirdParty": True, "online": False,
                    })
            finally:
                server.shutdown()
                server.server_close()
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["source"]["type"], "website-crawl")
        self.assertGreaterEqual(data["source"]["pages"], 2, msg=str({"source": data.get("source"), "warnings": data.get("warnings")}))
        self.assertGreaterEqual(data["source"]["sourceMaps"], 1)
        if data["source"]["mode"] == "browser":
            self.assertGreaterEqual(data["source"]["runtimeScripts"], 1)
        self.assertGreater(data["summary"]["potentialFindings"], 0)

    def test_sqlite_cve_catalog_and_kev_enrichment(self):
        with tempfile.TemporaryDirectory() as temp:
            catalog = CVECatalog(Path(temp) / "catalog.db")
            catalog._upsert_nvd([{"cve": {
                "id": "CVE-2099-0001", "published": "2099-01-01", "lastModified": "2099-01-02",
                "descriptions": [{"lang": "en", "value": "test vulnerability"}],
                "weaknesses": [{"description": [{"value": "CWE-78"}]}],
                "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]},
                "references": [{"url": "https://example.test/CVE-2099-0001"}],
                "configurations": [{"nodes": [{"cpeMatch": [{
                    "vulnerable": True, "criteria": "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*",
                    "versionStartIncluding": "1.0.0", "versionEndExcluding": "2.0.0",
                }]}]}],
            }}])
            with catalog._db() as db:
                db.execute("INSERT INTO kev(cve_id,vendor,product,vulnerability_name,date_added,due_date,required_action,ransomware,notes,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)", (
                    "CVE-2099-0001", "Vendor", "Product", "Test", "2099-01-03", "2099-01-10", "Update", "Known", "", "2099-01-03",
                ))
            item = catalog.lookup(["CVE-2099-0001"])["CVE-2099-0001"]
            self.assertEqual(item["severity"], "critical")
            self.assertTrue(item["knownExploited"])
            matches = catalog.match_cpes([{"cpe": "cpe:2.3:a:vendor:product:1.5.0:*:*:*:*:*:*:*", "version": "1.5.0"}])
            self.assertEqual(matches["cpe:2.3:a:vendor:product:1.5.0:*:*:*:*:*:*:*"][0]["id"], "CVE-2099-0001")
            self.assertEqual(catalog.search("CVE-2099-0001")[0]["cvss"], 9.8)

    def test_full_nvd_feed_replaces_stale_cpe_rows(self):
        cve_id = "CVE-2099-0002"
        existing = {"cve": {
            "id": cve_id,
            "configurations": [{"nodes": [{"cpeMatch": [{
                "vulnerable": True,
                "criteria": "cpe:2.3:a:vendor:retired-product:*:*:*:*:*:*:*:*",
            }]}]}],
        }}
        refreshed = {"cve": {"id": cve_id, "configurations": []}}
        compressed = gzip.compress(json.dumps({"vulnerabilities": [refreshed]}).encode("utf-8"))

        class FeedResponse:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                pass

            def read(self, _limit):
                return compressed

        with tempfile.TemporaryDirectory() as temp:
            catalog = CVECatalog(Path(temp) / "catalog.db")
            catalog._upsert_nvd([existing])
            current_year = int(time.strftime("%Y"))
            catalog._set_metadata(
                "nvd_feed_completed_years",
                json.dumps([str(year) for year in range(2002, current_year)]),
            )
            with mock.patch("cve_catalog.secure_urlopen", return_value=FeedResponse()), \
                    mock.patch.dict(os.environ, {
                        "SENTINEL_NVD_FEED_TEMPLATE": "https://example.test/nvdcve-{label}.json.gz",
                    }):
                self.assertEqual(catalog._sync_nvd_feeds(full=True), 1)
            with catalog._db() as db:
                self.assertEqual(db.execute(
                    "SELECT COUNT(*) FROM cpe_matches WHERE cve_id=?", (cve_id,),
                ).fetchone()[0], 0)

    def test_failed_sync_worker_releases_persistent_claim(self):
        class InlineThread:
            def __init__(self, target=None, args=(), daemon=None):
                self.target = target
                self.args = args

            def start(self):
                self.target(*self.args)

        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "catalog.db"
            catalog = CVECatalog(path)
            catalog._set_metadata("nvd_sync_progress", json.dumps({
                "running": True,
                "mode": "incremental",
                "updatedAt": "2000-01-01 00:00:00",
            }))
            with mock.patch("cve_catalog.threading.Thread", InlineThread), \
                    mock.patch.object(catalog, "update_kev", side_effect=RuntimeError("KEV unavailable")), \
                    mock.patch.object(catalog, "sync_nvd", side_effect=RuntimeError("NVD unavailable")):
                status = catalog.start_sync(full=False)
            self.assertFalse(status["sync"]["running"])
            self.assertFalse(status["catalogProgress"]["running"])
            self.assertEqual(len(status["catalogProgress"]["errors"]), 2)

            reopened = CVECatalog(path)
            with mock.patch("cve_catalog.threading.Thread") as thread:
                restarted = reopened.start_sync(full=False)
            thread.assert_called_once()
            self.assertTrue(restarted["sync"]["running"])

    def test_cve_sync_claim_is_atomic_across_catalog_instances(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "catalog.db"
            CVECatalog(path)
            barrier = threading.Barrier(6)

            def claim(_index):
                catalog = CVECatalog(path)
                barrier.wait()
                return catalog._claim_sync(full=False)

            with ThreadPoolExecutor(max_workers=6) as executor:
                claims = list(executor.map(claim, range(6)))
            self.assertEqual(sum(item is not None for item in claims), 1)


if __name__ == "__main__":
    unittest.main()
