import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
os.environ["SENTINEL_AUTO_CVE_SYNC"] = "0"
os.environ["SENTINEL_OFFLINE"] = "1"

import app as app_module  # noqa: E402
from scan_jobs import ScanJobStore  # noqa: E402


class ScanJobTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tempdir.name)
        self.env_patch = mock.patch.dict(os.environ, {
            "SENTINEL_SCAN_WORKERS": "1",
            "SENTINEL_MAX_ACTIVE_JOBS": "1",
        })
        self.env_patch.start()
        self.store = ScanJobStore(self.root)
        self.store_patch = mock.patch.object(app_module, "SCAN_JOBS", self.store)
        self.store_patch.start()
        app_module.app.config.update(TESTING=True)
        self.client = app_module.app.test_client()
        self.stop_events = []

    def tearDown(self):
        for event in self.stop_events:
            event.set()
        self.store._executor.shutdown(wait=True)
        self.store_patch.stop()
        self.env_patch.stop()
        self.tempdir.cleanup()

    def _wait_for_status(self, job_id, expected, timeout=5):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            job = self.store.get(job_id)
            if job and job["status"] in expected:
                return job
            time.sleep(0.02)
        self.fail("job %s did not reach %s: %r" % (job_id, expected, self.store.get(job_id)))

    def test_demo_job_result_endpoint_and_delete(self):
        response = self.client.post("/api/jobs/demo")
        self.assertEqual(response.status_code, 202, response.get_data(as_text=True))
        job_id = response.get_json()["jobId"]
        job = self._wait_for_status(job_id, {"completed", "failed"})
        self.assertEqual(job["status"], "completed", job.get("error"))

        result = self.client.get("/api/jobs/%s/result" % job_id)
        self.assertEqual(result.status_code, 200, result.get_data(as_text=True))
        self.assertEqual(result.get_json()["jobId"], job_id)

        deleted = self.client.delete("/api/jobs/%s" % job_id)
        self.assertEqual(deleted.status_code, 200)
        self.assertIsNone(self.store.get(job_id))
        self.assertFalse(self.store._result_path(job_id).exists())

    def test_job_list_endpoint_exposes_completed_summary(self):
        response = self.client.post("/api/jobs/demo")
        self.assertEqual(response.status_code, 202)
        job_id = response.get_json()["jobId"]
        self._wait_for_status(job_id, {"completed"})

        response = self.client.get("/api/jobs?limit=10")
        self.assertEqual(response.status_code, 200)
        items = response.get_json()["items"]
        listed = next(item for item in items if item["jobId"] == job_id)
        self.assertEqual(listed["status"], "completed")
        self.assertIsInstance(listed["summary"]["findings"], int)
        self.assertEqual(listed["resultScanId"], self.store.result(job_id)["scanId"])

    def test_cancel_endpoint_cancels_running_job(self):
        started = threading.Event()
        stop = threading.Event()
        self.stop_events.append(stop)

        def runner(progress, cancelled):
            started.set()
            progress(10, "working")
            while not cancelled() and not stop.is_set():
                time.sleep(0.01)
            return {"summary": {"findings": 0}}

        job = self.store.submit("test", "long-running", runner)
        self.assertTrue(started.wait(2))
        response = self.client.post("/api/jobs/%s/cancel" % job["jobId"])
        self.assertEqual(response.status_code, 202)
        final = self._wait_for_status(job["jobId"], {"cancelled"})
        self.assertEqual(final["status"], "cancelled")
        self.assertEqual(self.client.get("/api/jobs/%s/result" % job["jobId"]).status_code, 409)

    def test_queued_cancellation_runs_cleanup_without_executing_runner(self):
        self.store.max_active = 2
        first_started = threading.Event()
        release_first = threading.Event()
        self.stop_events.append(release_first)
        second_started = threading.Event()
        cleanup_called = threading.Event()

        def first_runner(_progress, cancelled):
            first_started.set()
            while not release_first.is_set() and not cancelled():
                time.sleep(0.01)
            return {"summary": {}}

        def second_runner(_progress, _cancelled):
            second_started.set()
            return {"summary": {}}

        self.store.submit("test", "blocking", first_runner)
        self.assertTrue(first_started.wait(2))
        queued = self.store.submit("test", "queued", second_runner, cleanup=cleanup_called.set)
        cancelled = self.store.cancel(queued["jobId"])
        self.assertEqual(cancelled["status"], "cancelled")
        self.assertTrue(cleanup_called.wait(2))
        self.assertFalse(second_started.is_set())
        release_first.set()

    def test_capacity_is_reported_by_job_endpoint(self):
        started = threading.Event()
        stop = threading.Event()
        self.stop_events.append(stop)

        def runner(_progress, cancelled):
            started.set()
            while not stop.is_set() and not cancelled():
                time.sleep(0.01)
            return {"summary": {}}

        job = self.store.submit("test", "occupies-capacity", runner)
        self.assertTrue(started.wait(2))
        response = self.client.post("/api/jobs/demo")
        self.assertEqual(response.status_code, 429)
        self.client.post("/api/jobs/%s/cancel" % job["jobId"])

    def test_corrupt_index_and_interrupted_job_are_recovered(self):
        recovery_root = self.root / "recovery"
        recovery_root.mkdir()
        (recovery_root / "index.json").write_text("not json", encoding="utf-8")
        recovered = ScanJobStore(recovery_root)
        self.assertEqual(recovered.list(), [])
        recovered._executor.shutdown(wait=True)

        job_id = "a" * 32
        (recovery_root / "results").mkdir(exist_ok=True)
        (recovery_root / "results" / (job_id + ".json")).write_text('{"summary": {}}', encoding="utf-8")
        (recovery_root / "index.json").write_text(
            '{"jobs": [{"jobId": "%s", "kind": "test", "label": "interrupted", "status": "running", "createdAt": "2026-01-01T00:00:00Z", "updatedAt": "2026-01-01T00:00:00Z", "progress": {}}]}' % job_id,
            encoding="utf-8",
        )
        recovered = ScanJobStore(recovery_root)
        job = recovered.get(job_id)
        self.assertEqual(job["status"], "failed")
        self.assertTrue(job["error"])
        self.assertFalse((recovery_root / "results" / (job_id + ".json")).exists())
        recovered._executor.shutdown(wait=True)


if __name__ == "__main__":
    unittest.main()
