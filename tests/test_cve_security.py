import gzip
import json
import os
import sys
import tempfile
import unittest
import urllib.request
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cve_catalog import CVECatalog, NVD_API_HOST  # noqa: E402


class _Response:
    def __init__(self, body):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, limit=-1):
        return self.body if limit < 0 else self.body[:limit]


class CVESecurityTests(unittest.TestCase):
    def test_nvd_api_key_is_first_hop_only_and_not_substring_matched(self):
        requests = []

        def fake_open(request, timeout=0):
            requests.append(request)
            return _Response(b"{}")

        with mock.patch.dict(os.environ, {"NVD_API_KEY": "test-secret"}, clear=False), mock.patch(
            "cve_catalog.secure_urlopen", side_effect=fake_open
        ):
            CVECatalog._fetch_json("https://%s/rest/json/cves/2.0" % NVD_API_HOST)
            CVECatalog._fetch_json("https://attacker.test/collect?nvd.nist.gov")

        official = requests[0]
        unredirected = {key.lower(): value for key, value in official.unredirected_hdrs.items()}
        ordinary = {key.lower(): value for key, value in official.headers.items()}
        self.assertEqual(unredirected["apikey"], "test-secret")
        self.assertNotIn("apikey", ordinary)

        redirected = urllib.request.HTTPRedirectHandler().redirect_request(
            official, None, 302, "Found", {}, "https://attacker.test/collect"
        )
        redirected_headers = {key.lower(): value for key, value in redirected.header_items()}
        self.assertNotIn("apikey", redirected_headers)

        attacker = requests[1]
        self.assertNotIn("apikey", {key.lower() for key, _value in attacker.header_items()})

    def test_nvd_feed_decompression_expanded_size_limit_stops_retries(self):
        body = json.dumps({"vulnerabilities": [], "padding": "A" * 8192}).encode("utf-8")
        compressed = gzip.compress(body)
        calls = []

        def fake_open(request, timeout=0):
            calls.append(request)
            return _Response(compressed)

        env = {
            "SENTINEL_NVD_FEED_TEMPLATE": "https://feeds.test/{label}.json.gz",
            "SENTINEL_MAX_NVD_FEED_BYTES": str(len(compressed) + 1),
            "SENTINEL_MAX_NVD_FEED_EXPANDED_BYTES": "512",
            "SENTINEL_MAX_NVD_FEED_COMPRESSION_RATIO": "1000",
        }
        with tempfile.TemporaryDirectory() as temp_dir:
            catalog = CVECatalog(Path(temp_dir) / "catalog.db")
            with mock.patch.dict(os.environ, env, clear=False), mock.patch(
                "cve_catalog.secure_urlopen", side_effect=fake_open
            ), mock.patch("cve_catalog.time.sleep"):
                with self.assertRaisesRegex(RuntimeError, "expanded-size"):
                    catalog._sync_nvd_feeds(full=False)

        self.assertEqual(len(calls), 1)

    def test_nvd_feed_compression_ratio_limit_is_enforced(self):
        body = json.dumps({"vulnerabilities": [], "padding": "A" * 8192}).encode("utf-8")
        compressed = gzip.compress(body)
        with mock.patch.dict(
            os.environ,
            {
                "SENTINEL_MAX_NVD_FEED_EXPANDED_BYTES": str(len(body) + 1),
                "SENTINEL_MAX_NVD_FEED_COMPRESSION_RATIO": "2",
            },
            clear=False,
        ):
            with self.assertRaisesRegex(ValueError, "compression-ratio"):
                CVECatalog._decode_nvd_feed(compressed, len(body) + 1, 2)

    def test_successful_full_feed_sync_does_not_poison_next_refresh(self):
        compressed = gzip.compress(json.dumps({"vulnerabilities": []}).encode("utf-8"))
        calls = []

        def fake_open(request, timeout=0):
            calls.append(request.full_url)
            return _Response(compressed)

        with tempfile.TemporaryDirectory() as temp_dir:
            catalog = CVECatalog(Path(temp_dir) / "catalog.db")
            with mock.patch.dict(
                os.environ,
                {"SENTINEL_NVD_FEED_TEMPLATE": "https://feeds.test/{label}.json.gz"},
                clear=False,
            ), mock.patch("cve_catalog.secure_urlopen", side_effect=fake_open):
                catalog._sync_nvd_feeds(full=True)
                feeds_per_refresh = len(calls)
                self.assertGreater(feeds_per_refresh, 0)
                self.assertEqual(catalog._metadata("nvd_feed_completed_years"), "[]")

                catalog._sync_nvd_feeds(full=True)

        self.assertEqual(len(calls), feeds_per_refresh * 2)

    def test_domestic_feed_token_is_first_hop_only(self):
        payload = json.dumps({
            "schemaVersion": "1.0",
            "source": "CNVD",
            "advisories": [{"id": "CNVD-2099-0001", "cveIds": ["CVE-2099-0001"]}],
        }).encode("utf-8")
        requests = []

        def fake_open(request, timeout=0):
            requests.append(request)
            return _Response(payload)

        with tempfile.TemporaryDirectory() as temp_dir:
            catalog = CVECatalog(Path(temp_dir) / "catalog.db")
            with mock.patch.dict(os.environ, {
                "SENTINEL_CNVD_FEED_URL": "https://feeds.example/cnvd.json",
                "SENTINEL_CNVD_FEED_TOKEN": "domestic-secret",
            }, clear=False), mock.patch("cve_catalog.secure_urlopen", side_effect=fake_open):
                self.assertEqual(catalog.sync_local_advisory_source("CNVD"), 1)

        first_hop = {key.lower(): value for key, value in requests[0].unredirected_hdrs.items()}
        self.assertEqual(first_hop["authorization"], "Bearer domestic-secret")
        redirected = urllib.request.HTTPRedirectHandler().redirect_request(
            requests[0], None, 302, "Found", {}, "https://other.example/collect"
        )
        self.assertNotIn("authorization", {key.lower() for key, _value in redirected.header_items()})

    def test_invalid_domestic_snapshot_preserves_previous_data(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            catalog = CVECatalog(Path(temp_dir) / "catalog.db")
            catalog._replace_local_advisories("CNVD", [catalog._normalize_local_advisory("CNVD", {
                "id": "CNVD-2099-0001", "cveIds": ["CVE-2099-0001"], "title": "已缓存公告",
            })])
            invalid = {
                "schemaVersion": "1.0", "source": "CNVD",
                "advisories": [{"id": "INVALID", "cveIds": []}],
            }
            with mock.patch.dict(os.environ, {
                "SENTINEL_CNVD_FEED_URL": "https://feeds.example/cnvd.json",
            }, clear=False), mock.patch.object(catalog, "_fetch_json", return_value=invalid):
                with self.assertRaisesRegex(ValueError, "无效公告编号"):
                    catalog.sync_local_advisory_source("CNVD")
            self.assertEqual(catalog.search("CNVD-2099-0001")[0]["title"], "已缓存公告")

    def test_domestic_feed_rejects_future_schema_major(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            catalog = CVECatalog(Path(temp_dir) / "catalog.db")
            payload = {"schemaVersion": "10.0", "source": "CNVD", "advisories": []}
            with mock.patch.dict(os.environ, {
                "SENTINEL_CNVD_FEED_URL": "https://feeds.example/cnvd.json",
            }, clear=False), mock.patch.object(catalog, "_fetch_json", return_value=payload):
                with self.assertRaisesRegex(ValueError, "schemaVersion"):
                    catalog.sync_local_advisory_source("CNVD")

    def test_domestic_feed_requires_confirmation_before_emptying_snapshot(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            catalog = CVECatalog(Path(temp_dir) / "catalog.db")
            catalog._replace_local_advisories("CNVD", [catalog._normalize_local_advisory("CNVD", {
                "id": "CNVD-2099-0001", "cveIds": [], "title": "保留公告",
            })])
            payload = {"schemaVersion": "1.0", "source": "CNVD", "advisories": []}
            with mock.patch.dict(os.environ, {
                "SENTINEL_CNVD_FEED_URL": "https://feeds.example/cnvd.json",
            }, clear=False), mock.patch.object(catalog, "_fetch_json", return_value=payload):
                with self.assertRaisesRegex(ValueError, "allowEmpty"):
                    catalog.sync_local_advisory_source("CNVD")
                payload["allowEmpty"] = True
                self.assertEqual(catalog.sync_local_advisory_source("CNVD"), 0)
            self.assertEqual(catalog.search("CNVD-2099-0001"), [])


if __name__ == "__main__":
    unittest.main()
