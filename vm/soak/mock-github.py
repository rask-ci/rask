#!/usr/bin/env python3
"""Local emulated GitHub Actions REST API + stub-runner coordinator for Rask soak/chaos tests.

Stdlib Python 3 only (zero pip dependencies). Implements the exact 10 GitHub REST endpoints called
by `rask-host github`, plus `/_mock/runner/*` for the stub runner inside Firecracker VMs and
`/_mock/control/*` for workload driving, chaos injection, and invariant summaries.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import http.server
import json
import re
import socket
import sys
import threading
import time
import urllib.parse
from typing import Any


def iso_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class MockState:
    def __init__(self, org: str, public_base: str, guest_host: str, guest_port: int, page_size: int) -> None:
        self.lock = threading.Lock()
        self.org = org
        self.public_base = public_base.rstrip("/")
        self.guest_host = guest_host
        self.guest_port = guest_port
        self.page_size = max(1, page_size)

        self.next_run_id = 1000
        self.next_job_id = 5000
        self.next_runner_id = 100
        self.next_check_run_id = 9000

        self.runs: dict[int, dict[str, Any]] = {}
        self.jobs: dict[int, dict[str, Any]] = {}
        self.runners: dict[int, dict[str, Any]] = {}
        self.check_runs: list[dict[str, Any]] = []

        # Chaos counters (decremented as faults fire).
        self.fail_next_get_503 = 0
        self.fail_next_delete_503 = 0
        self.fail_next_401 = 0
        self.rate_limit_next_429 = 0
        self.rate_limit_retry_after = 5
        self.rate_limit_next_403 = 0

        # Telemetry counters.
        self.api_calls = 0
        self.tokens_minted = 0
        self.revoked_tokens: set[str] = set()
        self.chaos_injected: dict[str, int] = {"429": 0, "403": 0, "401": 0, "503_get": 0, "503_delete": 0}
        self.pagination_pages_served = 0
        self.cache_checks_passed = 0
        self.cache_checks_failed = 0

    def enqueue(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self.lock:
            repo = str(payload.get("repo", "game-main"))
            event = str(payload.get("event", "push"))
            branch = str(payload.get("branch", "main"))
            sha = str(payload.get("sha", f"sha{self.next_run_id:08x}"))
            is_fork = bool(payload.get("is_fork", False))
            labels = list(payload.get("labels", ["self-hosted", "rask", "rask-os=linux", "rask-from=base"]))
            job_name = str(payload.get("name", f"soak-job-{self.next_job_id}"))

            run_id = self.next_run_id
            self.next_run_id += 1
            job_id = self.next_job_id
            self.next_job_id += 1

            now = iso_now()
            head_full_name = f"attacker/{repo}" if is_fork else f"{self.org}/{repo}"
            run = {
                "id": run_id,
                "repo": repo,
                "created_at": now,
                "event": event,
                "head_branch": branch,
                "head_sha": sha,
                "head_repository": {"full_name": head_full_name},
                "repository": {"full_name": f"{self.org}/{repo}"},
                "job_ids": [job_id],
                "cancelled_by_host": False,
            }
            # Alternate null and 0 unassigned runner_id sentinels to exercise both real GitHub quirks.
            unassigned_runner_id = 0 if (job_id % 2 == 0) else None
            job = {
                "id": job_id,
                "run_id": run_id,
                "repo": repo,
                "created_at": now,
                "enqueued_at": time.monotonic(),
                "picked_up_at": None,
                "completed_at": None,
                "name": job_name,
                "status": "queued",
                "conclusion": None,
                "labels": labels,
                "runner_id": unassigned_runner_id,
                "assigned_runner_id": None,
                # Stub-runner behavior directives.
                "action": str(payload.get("action", "success")),
                "duration_s": int(payload.get("duration_s", 3)),
                "write_mib": int(payload.get("write_mib", 0)),
                "expect_marker": str(payload.get("expect_marker", "")),
                "write_marker": str(payload.get("write_marker", "")),
                "cancel_requested": False,
                "expected_outcome": str(payload.get("expected_outcome", "success")),
                "wait_if_gone_s": int(payload.get("wait_if_gone_s", 0)),
            }
            self.runs[run_id] = run
            self.jobs[job_id] = job
            return {"run_id": run_id, "job_id": job_id}

    def cancel_job(self, job_id: int, force: bool = False) -> dict[str, Any]:
        with self.lock:
            job = self.jobs.get(job_id)
            if job is None:
                return {"found": False}
            job["cancel_requested"] = True
            if job["status"] == "queued" or (force and job["status"] != "completed"):
                job["status"] = "completed"
                job["conclusion"] = "cancelled"
                job["completed_at"] = time.monotonic()
            return {"found": True, "status": job["status"], "conclusion": job["conclusion"]}

    def run_status(self, run: dict[str, Any]) -> str:
        statuses = [self.jobs[jid]["status"] for jid in run["job_ids"] if jid in self.jobs]
        if any(s == "in_progress" for s in statuses):
            return "in_progress"
        if any(s == "queued" for s in statuses):
            return "queued"
        return "completed"

    def list_runs_page(self, repo: str, status_filter: str, page: int) -> tuple[list[dict[str, Any]], bool]:
        with self.lock:
            matched = []
            for run in sorted(self.runs.values(), key=lambda r: r["id"]):
                if run["repo"] != repo:
                    continue
                if self.run_status(run) == status_filter:
                    matched.append(
                        {
                            "id": run["id"],
                            "created_at": run["created_at"],
                            "event": run["event"],
                            "head_branch": run["head_branch"],
                            "head_sha": run["head_sha"],
                            "head_repository": run["head_repository"],
                            "repository": run["repository"],
                        }
                    )
            start = (page - 1) * self.page_size
            end = start + self.page_size
            has_next = end < len(matched)
            if page > 1 or has_next:
                self.pagination_pages_served += 1
            return matched[start:end], has_next

    def list_jobs_page(self, repo: str, run_id: int, page: int) -> tuple[list[dict[str, Any]], bool]:
        with self.lock:
            run = self.runs.get(run_id)
            if run is None or run["repo"] != repo:
                return [], False
            matched = []
            for jid in run["job_ids"]:
                job = self.jobs[jid]
                matched.append(
                    {
                        "id": job["id"],
                        "created_at": job["created_at"],
                        "name": job["name"],
                        "status": job["status"],
                        "labels": job["labels"],
                    }
                )
            start = (page - 1) * self.page_size
            end = start + self.page_size
            has_next = end < len(matched)
            return matched[start:end], has_next

    def create_jit_config(self, name: str, labels: list[str]) -> dict[str, Any]:
        with self.lock:
            runner_id = self.next_runner_id
            self.next_runner_id += 1
            self.runners[runner_id] = {
                "id": runner_id,
                "name": name,
                "labels": sorted(labels),
                "busy": False,
                "job_id": None,
                "created_at": time.monotonic(),
            }
            raw = f"MOCK_HOST={self.guest_host}\nMOCK_PORT={self.guest_port}\nRUNNER_ID={runner_id}\n"
            encoded = base64.b64encode(raw.encode("utf-8")).decode("ascii")
            return {"runner": {"id": runner_id}, "encoded_jit_config": encoded}

    def runner_pickup(self, runner_id: int) -> str:
        with self.lock:
            runner = self.runners.get(runner_id)
            if runner is None:
                return "STATUS=gone\nWAIT_IF_GONE_S=0\n"
            if runner["busy"] and runner["job_id"] is not None:
                job = self.jobs[runner["job_id"]]
                return self._format_pickup(job)
            # Match oldest queued job with identical label set (GitHub Actions JIT routing).
            wanted = runner["labels"]
            for job in sorted(self.jobs.values(), key=lambda j: j["id"]):
                if job["status"] != "queued":
                    continue
                if sorted(job["labels"]) == wanted:
                    job["status"] = "in_progress"
                    job["runner_id"] = runner_id
                    job["assigned_runner_id"] = runner_id
                    job["picked_up_at"] = time.monotonic()
                    runner["busy"] = True
                    runner["job_id"] = job["id"]
                    return self._format_pickup(job)
            # No matching queued job left (e.g. cancelled before pickup).
            wait_s = 0
            for job in self.jobs.values():
                if sorted(job["labels"]) == wanted and job["wait_if_gone_s"] > 0:
                    wait_s = job["wait_if_gone_s"]
                    break
            return f"STATUS=gone\nWAIT_IF_GONE_S={wait_s}\n"

    @staticmethod
    def _format_pickup(job: dict[str, Any]) -> str:
        lines = [
            "STATUS=ok",
            f"JOB_ID={job['id']}",
            f"ACTION={job['action']}",
            f"DURATION_S={job['duration_s']}",
            f"WRITE_MIB={job['write_mib']}",
            f"EXPECT_MARKER={job['expect_marker']}",
            f"WRITE_MARKER={job['write_marker']}",
        ]
        return "\n".join(lines) + "\n"

    def runner_complete(self, runner_id: int, job_id: int, conclusion: str, cache_ok: str) -> None:
        with self.lock:
            if cache_ok == "1":
                self.cache_checks_passed += 1
            elif cache_ok == "0":
                self.cache_checks_failed += 1
            job = self.jobs.get(job_id)
            if job is not None and job["status"] != "completed":
                job["status"] = "completed"
                job["conclusion"] = conclusion
                job["runner_id"] = runner_id
                job["completed_at"] = time.monotonic()
            # Ephemeral JIT runner is consumed and removed upon job completion.
            self.runners.pop(runner_id, None)

    def cancel_run_by_host(self, run_id: int) -> bool:
        with self.lock:
            run = self.runs.get(run_id)
            if run is None:
                return False
            run["cancelled_by_host"] = True
            for jid in run["job_ids"]:
                job = self.jobs[jid]
                job["cancel_requested"] = True
                if job["status"] != "completed":
                    job["status"] = "completed"
                    job["conclusion"] = "cancelled"
                    job["completed_at"] = time.monotonic()
            return True

    def summary(self) -> dict[str, Any]:
        with self.lock:
            by_status: dict[str, int] = {}
            by_conclusion: dict[str, int] = {}
            pickup_latencies: list[float] = []
            mismatches: list[dict[str, Any]] = []
            for job in self.jobs.values():
                by_status[job["status"]] = by_status.get(job["status"], 0) + 1
                concl = str(job["conclusion"])
                by_conclusion[concl] = by_conclusion.get(concl, 0) + 1
                if job["picked_up_at"] is not None:
                    pickup_latencies.append(round(job["picked_up_at"] - job["enqueued_at"], 2))
                expected = job["expected_outcome"]
                if expected == "any":
                    continue
                if job["status"] != "completed" or job["conclusion"] != expected:
                    mismatches.append(
                        {
                            "job_id": job["id"],
                            "name": job["name"],
                            "expected": expected,
                            "actual_status": job["status"],
                            "actual_conclusion": job["conclusion"],
                        }
                    )
            return {
                "total_jobs": len(self.jobs),
                "by_status": by_status,
                "by_conclusion": by_conclusion,
                "active_runners": len(self.runners),
                "active_runner_ids": sorted(self.runners.keys()),
                "check_runs": len(self.check_runs),
                "check_run_summaries": [c["body"]["output"]["summary"] for c in self.check_runs],
                "api_calls": self.api_calls,
                "tokens_minted": self.tokens_minted,
                "pagination_pages_served": self.pagination_pages_served,
                "chaos_injected": dict(self.chaos_injected),
                "cache_checks_passed": self.cache_checks_passed,
                "cache_checks_failed": self.cache_checks_failed,
                "max_pickup_latency_s": max(pickup_latencies) if pickup_latencies else 0.0,
                "mismatches": mismatches,
            }


def make_handler(state: MockState) -> type[http.server.BaseHTTPRequestHandler]:
    re_token = re.compile(r"^/app/installations/\d+/access_tokens$")
    re_runs = re.compile(r"^/repos/([^/]+)/([^/]+)/actions/runs$")
    re_run_jobs = re.compile(r"^/repos/([^/]+)/([^/]+)/actions/runs/(\d+)/jobs$")
    re_run_cancel = re.compile(r"^/repos/([^/]+)/([^/]+)/actions/runs/(\d+)/cancel$")
    re_job = re.compile(r"^/repos/([^/]+)/([^/]+)/actions/jobs/(\d+)$")
    re_check_runs = re.compile(r"^/repos/([^/]+)/([^/]+)/check-runs$")
    re_repo = re.compile(r"^/repos/([^/]+)/([^/]+)$")
    re_compare = re.compile(r"^/repos/([^/]+)/([^/]+)/compare/([^/]+)\.\.\.heads/(.+)$")
    re_branch = re.compile(r"^/repos/([^/]+)/([^/]+)/branches/(.+)$")
    re_jit_org = re.compile(r"^/orgs/([^/]+)/actions/runners/generate-jitconfig$")
    re_jit_repo = re.compile(r"^/repos/([^/]+)/([^/]+)/actions/runners/generate-jitconfig$")
    re_runner_org = re.compile(r"^/orgs/([^/]+)/actions/runners/(\d+)$")
    re_runner_repo = re.compile(r"^/repos/([^/]+)/([^/]+)/actions/runners/(\d+)$")
    re_mock_cancelled = re.compile(r"^/_mock/runner/job/(\d+)/cancelled$")

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, code: int, obj: Any, extra_headers: dict[str, str] | None = None) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _send_text(self, code: int, text: str) -> None:
            raw = text.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

        def _send_empty(self, code: int) -> None:
            self.send_response(code)
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0:
                return {}
            body = self.rfile.read(length)
            return json.loads(body.decode("utf-8"))

        def _maybe_inject_get_chaos(self) -> bool:
            auth = self.headers.get("Authorization", "")
            with state.lock:
                state.api_calls += 1
                if auth and auth in state.revoked_tokens:
                    self._send_json(401, {"message": "Bad credentials (token was revoked)"})
                    return True
                if state.rate_limit_next_429 > 0:
                    state.rate_limit_next_429 -= 1
                    state.chaos_injected["429"] += 1
                    retry_after = str(state.rate_limit_retry_after)
                    self._send_json(429, {"message": "rate limit exceeded"}, {"Retry-After": retry_after})
                    return True
                if state.rate_limit_next_403 > 0:
                    state.rate_limit_next_403 -= 1
                    state.chaos_injected["403"] += 1
                    reset = str(int(time.time()) + 5)
                    self._send_json(
                        403,
                        {"message": "secondary rate limit"},
                        {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": reset},
                    )
                    return True
                if state.fail_next_401 > 0:
                    state.fail_next_401 -= 1
                    state.chaos_injected["401"] += 1
                    if auth:
                        state.revoked_tokens.add(auth)
                    self._send_json(401, {"message": "Bad credentials (simulated token expiry)"})
                    return True
                if state.fail_next_get_503 > 0:
                    state.fail_next_get_503 -= 1
                    state.chaos_injected["503_get"] += 1
                    self._send_json(503, {"message": "simulated GitHub 503"})
                    return True
            return False

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            # Control / telemetry endpoints (never chaos-injected).
            if path == "/_mock/control/health":
                self._send_json(200, {"ok": True})
                return
            if path == "/_mock/control/summary":
                self._send_json(200, state.summary())
                return

            # Stub runner endpoints (never chaos-injected).
            m = re_mock_cancelled.match(path)
            if m:
                jid = int(m.group(1))
                with state.lock:
                    job = state.jobs.get(jid)
                    cancelled = 1 if (job is not None and job["cancel_requested"]) else 0
                self._send_text(200, f"CANCELLED={cancelled}\n")
                return

            # GitHub REST GET endpoints.
            if self._maybe_inject_get_chaos():
                return

            m = re_runs.match(path)
            if m:
                repo = m.group(2)
                status_filter = qs.get("status", ["queued"])[0]
                page = int(qs.get("page", ["1"])[0])
                items, has_next = state.list_runs_page(repo, status_filter, page)
                extra = {}
                if has_next:
                    next_url = f"{state.public_base}/repos/{m.group(1)}/{repo}/actions/runs?status={status_filter}&per_page=100&page={page + 1}"
                    extra["Link"] = f'<{next_url}>; rel="next"'
                self._send_json(200, {"workflow_runs": items}, extra)
                return

            m = re_run_jobs.match(path)
            if m:
                repo = m.group(2)
                run_id = int(m.group(3))
                page = int(qs.get("page", ["1"])[0])
                items, has_next = state.list_jobs_page(repo, run_id, page)
                extra = {}
                if has_next:
                    next_url = f"{state.public_base}/repos/{m.group(1)}/{repo}/actions/runs/{run_id}/jobs?filter=latest&per_page=100&page={page + 1}"
                    extra["Link"] = f'<{next_url}>; rel="next"'
                self._send_json(200, {"jobs": items}, extra)
                return

            m = re_job.match(path)
            if m:
                jid = int(m.group(3))
                with state.lock:
                    job = state.jobs.get(jid)
                    if job is None:
                        self._send_json(404, {"message": "job not found"})
                        return
                    payload = {
                        "status": job["status"],
                        "conclusion": job["conclusion"],
                        "runner_id": job["runner_id"],
                    }
                self._send_json(200, payload)
                return

            m = re_runner_org.match(path) or re_runner_repo.match(path)
            if m:
                rid = int(m.group(m.lastindex))
                with state.lock:
                    runner = state.runners.get(rid)
                    if runner is None:
                        self._send_json(404, {"message": "runner not found"})
                        return
                    busy = bool(runner["busy"])
                self._send_json(200, {"id": rid, "busy": busy})
                return

            m = re_branch.match(path)
            if m:
                branch = urllib.parse.unquote(m.group(3))
                protected = branch == "main" or branch.startswith("release/")
                self._send_json(200, {"protected": protected})
                return

            m = re_compare.match(path)
            if m:
                sha = urllib.parse.unquote(m.group(3))
                status = "diverged" if sha.startswith("unmerged") else "identical"
                self._send_json(200, {"status": status})
                return

            m = re_repo.match(path)
            if m:
                self._send_json(200, {"default_branch": "main"})
                return

            self._send_json(404, {"message": f"unhandled GET {path}"})

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            # Control endpoints.
            if path == "/_mock/control/enqueue":
                res = state.enqueue(self._read_json())
                self._send_json(201, res)
                return
            if path == "/_mock/control/cancel_job":
                body = self._read_json()
                res = state.cancel_job(int(body["job_id"]), force=bool(body.get("force", False)))
                self._send_json(200, res)
                return
            if path == "/_mock/control/chaos":
                body = self._read_json()
                with state.lock:
                    state.fail_next_get_503 += int(body.get("fail_get_503", 0))
                    state.fail_next_delete_503 += int(body.get("fail_delete_503", 0))
                    state.fail_next_401 += int(body.get("fail_401", 0))
                    state.rate_limit_next_429 += int(body.get("rate_limit_429", 0))
                    if "retry_after" in body:
                        state.rate_limit_retry_after = int(body["retry_after"])
                    state.rate_limit_next_403 += int(body.get("rate_limit_403", 0))
                self._send_json(200, {"ok": True})
                return

            # Stub runner endpoints.
            if path == "/_mock/runner/pickup":
                rid = int(qs.get("runner_id", ["0"])[0])
                self._send_text(200, state.runner_pickup(rid))
                return
            if path == "/_mock/runner/complete":
                rid = int(qs.get("runner_id", ["0"])[0])
                jid = int(qs.get("job_id", ["0"])[0])
                conclusion = qs.get("conclusion", ["success"])[0]
                cache_ok = qs.get("cache_ok", [""])[0]
                state.runner_complete(rid, jid, conclusion, cache_ok)
                self._send_text(200, "OK\n")
                return

            # GitHub REST POST endpoints.
            auth = self.headers.get("Authorization", "")
            with state.lock:
                state.api_calls += 1

            if re_token.match(path):
                self._read_json()
                with state.lock:
                    state.tokens_minted += 1
                    tok_num = state.tokens_minted
                self._send_json(201, {"token": f"ghs_mock_soak_installation_token_{tok_num}"})
                return

            with state.lock:
                if auth and auth in state.revoked_tokens:
                    self._read_json()
                    self._send_json(401, {"message": "Bad credentials (token was revoked)"})
                    return

            m = re_jit_org.match(path) or re_jit_repo.match(path)
            if m:
                body = self._read_json()
                res = state.create_jit_config(str(body.get("name", "rask")), list(body.get("labels", [])))
                self._send_json(201, res)
                return

            m = re_run_cancel.match(path)
            if m:
                self._read_json()
                run_id = int(m.group(3))
                if state.cancel_run_by_host(run_id):
                    self._send_empty(202)
                else:
                    self._send_json(404, {"message": "run not found"})
                return

            m = re_check_runs.match(path)
            if m:
                body = self._read_json()
                with state.lock:
                    cid = state.next_check_run_id
                    state.next_check_run_id += 1
                    state.check_runs.append({"id": cid, "repo": m.group(2), "body": body})
                self._send_json(201, {"id": cid})
                return

            self._send_json(404, {"message": f"unhandled POST {path}"})

        def do_DELETE(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            auth = self.headers.get("Authorization", "")

            with state.lock:
                state.api_calls += 1
                if auth and auth in state.revoked_tokens:
                    self._send_json(401, {"message": "Bad credentials (token was revoked)"})
                    return
                if state.fail_next_delete_503 > 0:
                    state.fail_next_delete_503 -= 1
                    state.chaos_injected["503_delete"] += 1
                    self._send_json(503, {"message": "simulated GitHub delete 503"})
                    return

            m = re_runner_org.match(path) or re_runner_repo.match(path)
            if m:
                rid = int(m.group(m.lastindex))
                with state.lock:
                    existed = state.runners.pop(rid, None) is not None
                if existed:
                    self._send_empty(204)
                else:
                    self._send_json(404, {"message": "runner not found"})
                return

            self._send_json(404, {"message": f"unhandled DELETE {path}"})

    return Handler


def run_tcp_forwarder(listen_host: str, listen_port: int, target_host: str, target_port: int) -> None:
    """Minimal stdlib TCP proxy (`127.0.0.1:18080 -> 10.200.0.2:18080`) avoiding extra host deps."""

    def pipe(src: socket.socket, dst: socket.socket) -> None:
        try:
            while True:
                chunk = src.recv(65536)
                if not chunk:
                    break
                dst.sendall(chunk)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def handle(client: socket.socket) -> None:
        try:
            upstream = socket.create_connection((target_host, target_port), timeout=10)
        except OSError:
            client.close()
            return
        t1 = threading.Thread(target=pipe, args=(client, upstream), daemon=True)
        t2 = threading.Thread(target=pipe, args=(upstream, client), daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        client.close()
        upstream.close()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((listen_host, listen_port))
    srv.listen(128)
    print(f"mock-github forwarder: {listen_host}:{listen_port} -> {target_host}:{target_port}", flush=True)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


def main() -> int:
    parser = argparse.ArgumentParser(description="Emulated GitHub Actions API for Rask soak testing")
    parser.add_argument("--bind", default="10.200.0.2")
    parser.add_argument("--port", type=int, default=18080)
    parser.add_argument("--org", default="soak-studio")
    parser.add_argument("--public-base", default="http://127.0.0.1:18080")
    parser.add_argument("--guest-host", default="10.200.0.2")
    parser.add_argument("--guest-port", type=int, default=18080)
    parser.add_argument("--page-size", type=int, default=5)
    parser.add_argument("--forward-from", help="Run as TCP forwarder (host:port) instead of HTTP server")
    parser.add_argument("--forward-to", help="Target host:port for --forward-from")
    args = parser.parse_args()

    if args.forward_from:
        if not args.forward_to:
            print("ERROR: --forward-from requires --forward-to", file=sys.stderr)
            return 2
        lh, lp = args.forward_from.rsplit(":", 1)
        th, tp = args.forward_to.rsplit(":", 1)
        run_tcp_forwarder(lh, int(lp), th, int(tp))
        return 0

    state = MockState(
        org=args.org,
        public_base=args.public_base,
        guest_host=args.guest_host,
        guest_port=args.guest_port,
        page_size=args.page_size,
    )
    server = http.server.ThreadingHTTPServer((args.bind, args.port), make_handler(state))
    server.daemon_threads = True
    print(f"mock-github listening on {args.bind}:{args.port} (public={args.public_base}, page_size={args.page_size})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
