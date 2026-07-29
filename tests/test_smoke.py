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
import importlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
os.environ["SENTINEL_AUTO_CVE_SYNC"] = "0"
os.environ["SENTINEL_OFFLINE"] = "1"

from app import app  # noqa: E402
app_module = importlib.import_module("app")  # noqa: E402
from cve_catalog import CVECatalog  # noqa: E402
from cve_catalog import CVE_CATALOG  # noqa: E402
from model_config import ModelConfigStore  # noqa: E402
from network_utils import PRIVATE_TARGETS_ENV  # noqa: E402
from vulnerability_db import VULNERABILITY_DB  # noqa: E402
from vulnerability_sources import known_source_summary  # noqa: E402


class SentinelSmokeTests(unittest.TestCase):
    def setUp(self):
        app.config.update(TESTING=True)
        self.client = app.test_client()

    def test_demo_scan_contains_exploit_guidance(self):
        response = self.client.post("/api/demo-scan")
        self.assertEqual(response.status_code, 200, msg=response.get_data(as_text=True))
        data = response.get_json()
        self.assertGreater(data["summary"]["findings"], 0)
        self.assertEqual(data["engine"]["version"], "2.2.2")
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

    def test_javascript_comments_do_not_create_rule_findings(self):
        source = b"""// eval(commentOnly)
/* eval(blockComment)
eval(stillBlockComment)
*/
const value = eval(userInput);
"""
        response = self.client.post(
            "/api/scan",
            data={"online": "0", "files": (io.BytesIO(source), "comments.js")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        findings = [item for item in response.get_json()["findings"] if item["ruleId"] == "JS-EVAL-001"]
        self.assertEqual([(item["line"], item["evidence"]) for item in findings], [(5, "eval(")])

    def test_html_scans_only_executable_javascript_regions(self):
        source = b"""<p>Documentation: <code>eval(userInput)</code></p>
<script type="application/ld+json">{"example":"eval(data)"}</script>
<button onclick="eval(action)">Run</button>
<script>
// eval(commentOnly)
eval(location.hash);
</script>
"""
        response = self.client.post(
            "/api/scan",
            data={"online": "0", "files": (io.BytesIO(source), "index.html")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        findings = [item for item in response.get_json()["findings"] if item["ruleId"] == "JS-EVAL-001"]
        self.assertEqual([item["line"] for item in findings], [3, 6])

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
        self.assertEqual(run["tool"]["driver"]["version"], "2.2.2")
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

    def test_baseline_compare_tracks_findings_across_line_drift(self):
        baseline_response = self.client.post(
            "/api/scan",
            data={"online": "0", "files": (io.BytesIO(b"eval(input())\n"), "app.py")},
            content_type="multipart/form-data",
        )
        current_response = self.client.post(
            "/api/scan",
            data={"online": "0", "files": (io.BytesIO(b"# inserted line\nimport os\nos.system(input())\neval(input())\n"), "app.py")},
            content_type="multipart/form-data",
        )
        self.assertEqual(baseline_response.status_code, 200)
        self.assertEqual(current_response.status_code, 200)
        baseline = baseline_response.get_json()
        current = current_response.get_json()
        self.assertTrue(all(item.get("trackingKey") for item in current["findings"]))
        comparison_response = self.client.post("/api/compare", json={"current": current, "baseline": baseline})
        self.assertEqual(comparison_response.status_code, 200, comparison_response.get_data(as_text=True))
        comparison = comparison_response.get_json()
        self.assertEqual(comparison["summary"]["new"], 1)
        self.assertEqual(comparison["summary"]["resolved"], 0)
        self.assertEqual(comparison["summary"]["unchanged"], 1)
        self.assertEqual({item["ruleId"] for item in comparison["newFindings"]}, {"PY-CMD-001"})
        self.assertEqual({item["ruleId"] for item in comparison["unchangedFindings"]}, {"PY-EVAL-003"})

    def test_markdown_report_includes_baseline_comparison(self):
        scan = self.client.post("/api/demo-scan").get_json()
        scan["baselineComparison"] = {
            "currentScanId": scan["scanId"],
            "baselineScanId": "BASELINE",
            "summary": {
                "status": "regressed",
                "new": 2,
                "resolved": 1,
                "unchanged": 3,
                "severityChanged": 0,
                "riskWeightDelta": 9,
                "scoreDelta": -4,
            },
        }
        response = self.client.post("/api/report", json=scan)
        self.assertEqual(response.status_code, 200)
        self.assertIn("基线对比".encode("utf-8"), response.data)
        self.assertIn("BASELINE".encode("utf-8"), response.data)

    def test_safe_pentest_review_requires_terms_and_reaudits_finding(self):
        scan = self.client.post("/api/demo-scan").get_json()
        finding = scan["findings"][0]
        terms = self.client.get("/api/pentest/terms")
        self.assertEqual(terms.status_code, 200)
        self.assertEqual(len(terms.get_json()["items"]), 4)

        rejected = self.client.post("/api/pentest/review", json={
            "scan": scan,
            "findingId": finding["id"],
            "attestation": {},
        })
        self.assertEqual(rejected.status_code, 400)

        accepted = self.client.post("/api/pentest/review", json={
            "scan": scan,
            "findingId": finding["id"],
            "attestation": {
                "no_webshell_malware": True,
                "no_system_data_access": True,
                "no_business_impact": True,
                "no_private_retention": True,
            },
        })
        self.assertEqual(accepted.status_code, 200, accepted.get_data(as_text=True))
        review = accepted.get_json()
        self.assertTrue(review["policy"]["accepted"])
        self.assertFalse(review["dynamicReview"]["payloadSent"])
        self.assertFalse(review["dynamicReview"]["bodyRetained"])
        self.assertIn(review["conclusion"]["verdict"], {
            "known_vulnerability_confirmed",
            "likely_true_positive",
            "plausible_needs_runtime_context",
            "inconclusive",
            "likely_false_positive",
        })

    def test_markdown_report_includes_safe_pentest_review(self):
        scan = self.client.post("/api/demo-scan").get_json()
        scan["findings"][0]["pentestReview"] = {
            "reviewId": "REVIEW1",
            "conclusion": {"verdict": "likely_true_positive", "confidence": "high", "summary": "safe review"},
            "staticReview": {"score": 90},
            "dynamicReview": {"mode": "not_requested", "payloadSent": False, "bodyRetained": False},
        }
        response = self.client.post("/api/report", json=scan)
        self.assertEqual(response.status_code, 200)
        self.assertIn("安全渗透复核".encode("utf-8"), response.data)
        self.assertIn("REVIEW1".encode("utf-8"), response.data)

    def test_api_v1_inline_audit_and_pentest_review(self):
        response = self.client.post("/api/v1/audit", json={
            "mode": "inline",
            "async": False,
            "online": False,
            "files": [{"filename": "api.py", "content": "eval(input())\n"}],
        })
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        payload = response.get_json()
        self.assertTrue(payload["ok"])
        result = payload["result"]
        self.assertGreaterEqual(result["summary"]["findings"], 1)
        finding_id = result["findings"][0]["id"]
        review_response = self.client.post("/api/v1/pentest/review", json={
            "auditResult": result,
            "findingId": finding_id,
            "attestation": {
                "no_webshell_malware": True,
                "no_system_data_access": True,
                "no_business_impact": True,
                "no_private_retention": True,
            },
        })
        self.assertEqual(review_response.status_code, 200, review_response.get_data(as_text=True))
        review_payload = review_response.get_json()
        self.assertTrue(review_payload["ok"])
        self.assertFalse(review_payload["review"]["dynamicReview"]["payloadSent"])

    def test_api_v1_token_is_enforced_when_configured(self):
        with mock.patch.dict(os.environ, {"SENTINEL_API_TOKEN": "secret-token"}):
            denied = self.client.get("/api/v1/capabilities")
            self.assertEqual(denied.status_code, 401)
            allowed = self.client.get("/api/v1/capabilities", headers={"Authorization": "Bearer secret-token"})
            self.assertEqual(allowed.status_code, 200)
            self.assertTrue(allowed.get_json()["auth"]["required"])
            self.assertIn("modelApi", allowed.get_json())
            self.assertIn("vulnerabilitySources", allowed.get_json())

    def test_known_vulnerability_source_registry_and_api(self):
        summary = known_source_summary(["https://feeds.example/sentinel-rules.json"])
        ids = {item["id"] for item in summary["items"]}
        self.assertIn("nvd", ids)
        self.assertIn("cisa-kev", ids)
        self.assertIn("osv", ids)
        self.assertIn("github-ghsa", ids)
        self.assertIn("epss", ids)
        self.assertIn("exploit-db", ids)
        self.assertIn("cnvd", ids)
        self.assertIn("cnnvd", ids)
        self.assertTrue(any(item["adapter"] == "generic-json-rule-feed" for item in summary["items"]))
        self.assertGreaterEqual(summary["total"], 20)
        self.assertGreaterEqual(summary["active"], 4)

        response = self.client.get("/api/vulndb/sources")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertIn("items", payload)
        self.assertIn("coverage", payload)
        self.assertFalse(any("apiKey" in item for item in payload["items"]))

        capabilities = self.client.get("/api/v1/capabilities")
        self.assertEqual(capabilities.status_code, 200)
        self.assertIn("vulnerabilitySources", capabilities.get_json())

    def test_domestic_advisory_feed_is_active_enriched_and_searchable(self):
        feed = {
            "schemaVersion": "1.0",
            "source": "CNVD",
            "advisories": [{
                "id": "CNVD-2099-4321",
                "cveIds": ["CVE-2099-12345"],
                "title": "示例组件远程代码执行漏洞",
                "severity": "高危",
                "cvss": 8.8,
                "published": "2099-01-02",
                "description": "用于验证国内公告与 CVE 的关联。",
                "references": ["https://example.test/CNVD-2099-4321"],
                "affected": [{"vendor": "示例厂商", "product": "示例组件"}],
            }],
        }
        with tempfile.TemporaryDirectory() as temp:
            catalog = CVECatalog(Path(temp) / "catalog.db")
            with mock.patch.dict(os.environ, {
                "SENTINEL_CNVD_FEED_URL": "https://feeds.example/cnvd.json",
            }, clear=True), mock.patch.object(catalog, "_fetch_json", return_value=feed):
                summary = known_source_summary()
                cnvd = next(item for item in summary["items"] if item["id"] == "cnvd")
                self.assertTrue(cnvd["active"])
                self.assertEqual(cnvd["adapter"], "normalized-advisory-feed")
                self.assertEqual(catalog.sync_local_advisory_source("CNVD"), 1)

            domestic_only = catalog.lookup(["CVE-2099-12345"])["CVE-2099-12345"]
            self.assertEqual(domestic_only["severity"], "high")
            self.assertEqual(domestic_only["localAdvisories"][0]["id"], "CNVD-2099-4321")
            local_result = catalog.search("CNVD-2099-4321")[0]
            self.assertEqual(local_result["type"], "local-advisory")
            self.assertEqual(local_result["cveIds"], ["CVE-2099-12345"])

            catalog._upsert_nvd([{"cve": {
                "id": "CVE-2099-12345",
                "descriptions": [{"lang": "en", "value": "NVD description"}],
            }}])
            enriched = catalog.lookup(["CVE-2099-12345"])["CVE-2099-12345"]
            self.assertEqual(enriched["description"], "NVD description")
            self.assertEqual(enriched["localAdvisories"][0]["title"], "示例组件远程代码执行漏洞")
            status = catalog.status()
            self.assertEqual(status["localAdvisories"], 1)
            self.assertEqual(status["localAdvisoriesBySource"], {"CNVD": 1})

    def test_model_api_config_is_saved_masked_and_probeable(self):
        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def read(self, _limit):
                return b'{"choices":[{"message":{"content":"OK"}}],"usage":{"total_tokens":1}}'

        calls = []

        def fake_urlopen(request, timeout=30, allow_private=False):
            calls.append((request.full_url, dict(request.header_items()), timeout, allow_private))
            return FakeResponse()

        with tempfile.TemporaryDirectory() as temp:
            store = ModelConfigStore(Path(temp) / "model_config.json")
            with mock.patch.object(app_module, "MODEL_CONFIG", store), mock.patch("model_config.secure_urlopen", fake_urlopen):
                saved = self.client.post("/api/model-config", json={
                    "enabled": True,
                    "provider": "openai-compatible",
                    "baseUrl": "https://models.example/v1",
                    "apiKey": "secret-key-1234",
                    "model": "audit-model",
                    "useForCodeAudit": True,
                    "useForPentestReview": True,
                })
                self.assertEqual(saved.status_code, 200, saved.get_data(as_text=True))
                config = saved.get_json()["config"]
                self.assertNotIn("apiKey", config)
                self.assertTrue(config["hasApiKey"])
                self.assertTrue(config["apiKeyPreview"].endswith("1234"))
                self.assertEqual(config["chatCompletionsUrl"], "https://models.example/v1/chat/completions")

                probe = self.client.post("/api/model-config/test")
                self.assertEqual(probe.status_code, 200, probe.get_data(as_text=True))
                self.assertEqual(probe.get_json()["reply"], "OK")
                self.assertEqual(calls[0][0], "https://models.example/v1/chat/completions")
                self.assertEqual(calls[0][2], 30)
                self.assertFalse(calls[0][3])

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
