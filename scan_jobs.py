"""Persistent, in-process scan job orchestration for the local platform."""

from __future__ import annotations

import json
import os
import re
import secrets
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path
from typing import Callable, Dict, List, Optional


class ScanCancelled(Exception):
    """Raised by a scanner at a cooperative cancellation checkpoint."""


class JobCapacityError(Exception):
    """Raised when the local worker queue has reached its configured limit."""


ProgressCallback = Callable[[int, str], None]
CancellationCallback = Callable[[], bool]
JobRunner = Callable[[ProgressCallback, CancellationCallback], dict]
CleanupCallback = Callable[[], None]


class ScanJobStore:
    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self.results_dir = self.root / "results"
        self.index_path = self.root / "index.json"
        self.root.mkdir(parents=True, exist_ok=True)
        self.results_dir.mkdir(parents=True, exist_ok=True)
        self.max_history = max(10, int(os.environ.get("SENTINEL_JOB_HISTORY", "50")))
        self.max_active = max(1, int(os.environ.get("SENTINEL_MAX_ACTIVE_JOBS", "8")))
        self._lock = threading.RLock()
        self._jobs: Dict[str, dict] = {}
        self._events: Dict[str, threading.Event] = {}
        self._futures: Dict[str, Future] = {}
        self._cleanups: Dict[str, CleanupCallback] = {}
        self._executor = ThreadPoolExecutor(
            max_workers=max(1, int(os.environ.get("SENTINEL_SCAN_WORKERS", "2"))),
            thread_name_prefix="sentinel-scan",
        )
        self._load()

    @staticmethod
    def _now() -> str:
        return time.strftime("%Y-%m-%d %H:%M:%S")

    @staticmethod
    def _public(job: dict) -> dict:
        return {key: value for key, value in job.items() if not key.startswith("_")}

    @staticmethod
    def _write_json(path: Path, payload) -> None:
        temporary = path.with_name(path.name + ".tmp")
        temporary.write_text(json.dumps(payload, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
        os.replace(str(temporary), str(path))

    def _load(self) -> None:
        if not self.index_path.exists():
            return
        try:
            payload = json.loads(self.index_path.read_text(encoding="utf-8"))
        except (OSError, ValueError, TypeError):
            return
        if not isinstance(payload, dict) or not isinstance(payload.get("jobs", []), list):
            return
        changed = False
        for item in payload.get("jobs", []):
            if not isinstance(item, dict) or not item.get("jobId"):
                continue
            job = dict(item)
            raw_job_id = str(job["jobId"])
            job["jobId"] = raw_job_id.upper()
            if not re.fullmatch(r"[A-F0-9]{12,64}", job["jobId"]):
                continue
            if job.get("status") in {"queued", "running", "cancelling"}:
                job.update({
                    "status": "failed",
                    "stage": "平台重启，任务已中断",
                    "error": "扫描进程在任务完成前退出，请重新发起扫描",
                    "finishedAt": self._now(),
                })
                # A process can die after writing a partial result. Never expose
                # that stale artifact as the result of a recovered job.
                self._result_path(raw_job_id).unlink(missing_ok=True)
                if raw_job_id != job["jobId"]:
                    self._result_path(job["jobId"]).unlink(missing_ok=True)
                changed = True
            self._jobs[job["jobId"]] = job
        if changed:
            with self._lock:
                self._save_locked()

    def _save_locked(self) -> None:
        ordered = sorted(self._jobs.values(), key=lambda item: item.get("createdEpoch", 0), reverse=True)
        self._write_json(self.index_path, {"version": 1, "jobs": [self._public(item) for item in ordered]})

    def _update(self, job_id: str, **changes) -> dict:
        with self._lock:
            job = self._jobs[job_id]
            job.update(changes)
            self._save_locked()
            return self._public(job)

    def _result_path(self, job_id: str) -> Path:
        return self.results_dir / (job_id + ".json")

    def submit(self, kind: str, label: str, runner: JobRunner, cleanup: Optional[CleanupCallback] = None) -> dict:
        created_epoch = time.time()
        job_id = secrets.token_hex(6).upper()
        job = {
            "jobId": job_id,
            "type": kind,
            "label": (label or "未命名扫描")[:240],
            "status": "queued",
            "progress": 0,
            "stage": "等待扫描资源",
            "createdAt": self._now(),
            "startedAt": None,
            "finishedAt": None,
            "error": None,
            "resultScanId": None,
            "summary": None,
            "createdEpoch": created_epoch,
        }
        event = threading.Event()
        with self._lock:
            active = sum(1 for item in self._jobs.values() if item.get("status") in {"queued", "running", "cancelling"})
            if active >= self.max_active:
                raise JobCapacityError("扫描队列已满（最多 %d 个活动任务），请稍后重试" % self.max_active)
            self._jobs[job_id] = job
            self._events[job_id] = event
            if cleanup:
                self._cleanups[job_id] = cleanup
            self._prune_locked()
            self._save_locked()
            try:
                future = self._executor.submit(self._run, job_id, runner, event)
            except Exception:
                self._jobs.pop(job_id, None)
                self._events.pop(job_id, None)
                self._cleanups.pop(job_id, None)
                self._save_locked()
                raise
            self._futures[job_id] = future
            future.add_done_callback(lambda completed, current_id=job_id: self._future_done(current_id, completed))
            submitted = self._public(job)
        return submitted

    def _future_done(self, job_id: str, future: Future) -> None:
        with self._lock:
            if self._futures.get(job_id) is future:
                self._futures.pop(job_id, None)

    def _cleanup(self, job_id: str) -> None:
        with self._lock:
            callback = self._cleanups.pop(job_id, None)
        if callback:
            try:
                callback()
            except Exception:
                pass

    def _run(self, job_id: str, runner: JobRunner, event: threading.Event) -> None:
        # A job may have been cancelled after the executor dequeued it but
        # before this worker obtained the store lock.  Do not revive it.
        with self._lock:
            job = self._jobs.get(job_id)
            if not job or event.is_set() or job.get("status") != "queued":
                if job and job.get("status") in {"queued", "cancelling"}:
                    job.update({
                        "status": "cancelled",
                        "progress": 0,
                        "stage": "扫描已取消",
                        "finishedAt": self._now(),
                        "error": None,
                    })
                    self._save_locked()
                should_run = False
            else:
                job.update({
                    "status": "running",
                    "progress": 2,
                    "stage": "正在准备扫描",
                    "startedAt": self._now(),
                    "_persistedAt": time.monotonic(),
                })
                self._save_locked()
                should_run = True
        if not should_run:
            self._cleanup(job_id)
            with self._lock:
                self._events.pop(job_id, None)
            return

        def progress(value: int, stage: str) -> None:
            if event.is_set():
                raise ScanCancelled()
            value = max(2, min(99, int(value)))
            with self._lock:
                current = self._jobs.get(job_id)
                if not current or current.get("status") not in {"running", "cancelling"}:
                    raise ScanCancelled()
                current.update({"progress": value, "stage": str(stage)[:300]})
                now = time.monotonic()
                last_at = float(current.get("_persistedAt", 0))
                # Crawls can report progress for each fetched asset.  Keep the
                # in-memory status precise while batching disk writes.
                if value >= 99 or now - last_at >= 0.25:
                    current["_persistedAt"] = now
                    self._save_locked()

        try:
            result = runner(progress, event.is_set)
            if event.is_set():
                raise ScanCancelled()
            if not isinstance(result, dict):
                raise ValueError("扫描器返回了无效结果")
            self._write_json(self._result_path(job_id), result)
            summary = result.get("summary", {})
            compact = {
                "score": result.get("score"),
                "files": summary.get("files", 0),
                "lines": summary.get("lines", 0),
                "findings": summary.get("findings", 0),
                "critical": summary.get("critical", 0),
                "high": summary.get("high", 0),
                "durationMs": result.get("durationMs", 0),
            }
            # Resolve completion and cancellation under the same lock.  This
            # prevents a late cancellation request from being overwritten by a
            # completed status after a result has already reached disk.
            with self._lock:
                current = self._jobs.get(job_id)
                if event.is_set() or not current or current.get("status") != "running":
                    self._result_path(job_id).unlink(missing_ok=True)
                    raise ScanCancelled()
                current.update({
                    "status": "completed",
                    "progress": 100,
                    "stage": "审计完成",
                    "finishedAt": self._now(),
                    "resultScanId": result.get("scanId"),
                    "summary": compact,
                    "error": None,
                })
                self._save_locked()
        except ScanCancelled:
            self._update(job_id, status="cancelled", stage="扫描已取消", finishedAt=self._now(), error=None)
        except Exception as exc:
            if event.is_set():
                self._update(job_id, status="cancelled", stage="扫描已取消", finishedAt=self._now(), error=None)
            else:
                self._update(
                    job_id,
                    status="failed",
                    stage="扫描失败",
                    finishedAt=self._now(),
                    error=str(exc) or exc.__class__.__name__,
                )
        finally:
            self._cleanup(job_id)
            with self._lock:
                self._events.pop(job_id, None)

    def list(self, limit=50) -> List[dict]:
        try:
            limit = max(1, min(200, int(limit)))
        except (TypeError, ValueError):
            limit = 50
        with self._lock:
            ordered = sorted(self._jobs.values(), key=lambda item: item.get("createdEpoch", 0), reverse=True)
            return [self._public(item) for item in ordered[:limit]]

    def get(self, job_id: str) -> Optional[dict]:
        with self._lock:
            item = self._jobs.get((job_id or "").upper())
            return self._public(item) if item else None

    def result(self, job_id: str) -> Optional[dict]:
        job_id = (job_id or "").upper()
        with self._lock:
            item = self._jobs.get(job_id)
            if not item or item.get("status") != "completed":
                return None
        try:
            return json.loads(self._result_path(job_id).read_text(encoding="utf-8"))
        except (OSError, ValueError, TypeError):
            return None

    def cancel(self, job_id: str) -> Optional[dict]:
        job_id = (job_id or "").upper()
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return None
            if job.get("status") not in {"queued", "running", "cancelling"}:
                return self._public(job)
            event = self._events.get(job_id)
            if event:
                event.set()
            future = self._futures.get(job_id)
            if future and future.cancel():
                self._futures.pop(job_id, None)
                job.update({"status": "cancelled", "stage": "扫描已取消", "finishedAt": self._now(), "error": None})
                self._events.pop(job_id, None)
            else:
                job.update({"status": "cancelling", "stage": "正在取消扫描"})
            self._save_locked()
            result = self._public(job)
        if future and future.cancelled():
            self._cleanup(job_id)
        return result

    def delete(self, job_id: str) -> Optional[dict]:
        job_id = (job_id or "").upper()
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return None
            if job.get("status") in {"queued", "running", "cancelling"}:
                raise ValueError("运行中的任务请先取消")
            removed = self._public(self._jobs.pop(job_id))
            self._result_path(job_id).unlink(missing_ok=True)
            self._save_locked()
            return removed

    def _prune_locked(self) -> None:
        finished = sorted(
            (item for item in self._jobs.values() if item.get("status") in {"completed", "failed", "cancelled"}),
            key=lambda item: item.get("createdEpoch", 0),
            reverse=True,
        )
        for item in finished[self.max_history:]:
            job_id = item["jobId"]
            self._jobs.pop(job_id, None)
            self._result_path(job_id).unlink(missing_ok=True)


__all__ = ["JobCapacityError", "ScanCancelled", "ScanJobStore"]
