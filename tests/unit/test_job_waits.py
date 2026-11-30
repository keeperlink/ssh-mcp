"""TEST-425 durable job waits: notification, bounds and cleanup; no SSH or network."""
from __future__ import annotations

import asyncio
import tempfile
import threading
import time
import unittest
from pathlib import Path

from app.contracts import ExecuteCommandRequest, WaitJobRequest
from app.file_audit import FileAudit
from app.history import HistoryStore
from app.job_waiters import (
    MAX_WAIT_SECONDS, NONTERMINAL, CompletionNotifier, WaiterCapacityError,
    notify_store, wait_for_terminal,
)
from app.jobs import TERMINAL, JobStore

ACTOR = "client:synthetic-wait"
REQUEST = ExecuteCommandRequest(server="demo-node-a", argv=["hostname"],
                                reason="synthetic wait test")


class WaitTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "private" / "jobs.sqlite"
        self.store = JobStore(self.path)
        self.history = HistoryStore(self.store)

    def running(self) -> str:
        job_id = self.store.create(ACTOR, REQUEST)
        self.assertTrue(self.store.begin(job_id))
        return job_id

    def reader(self, history_id: str):
        return lambda: self.history.detail(history_id)

    def job_rows(self) -> int:
        with self.store._connect() as db:
            return int(db.execute("SELECT COUNT(*) FROM jobs").fetchone()[0])

    async def wait(self, history_id: str, seconds: float, **kwargs):
        return await wait_for_terminal(self.reader(history_id), self.store.notifier,
                                       history_id, seconds, **kwargs)

    async def test_already_terminal_returns_immediately(self):
        job_id = self.running()
        self.store.finish(job_id, "succeeded", exit_code=0, elapsed=0.1)
        item, completed, waited = await self.wait(job_id, 30)
        self.assertTrue(completed)
        self.assertEqual(waited, 0.0)
        self.assertEqual(item["status"], "succeeded")
        self.assertEqual(item["exit_code"], 0)
        self.assertEqual(self.store.notifier.active, 0)

    async def test_running_job_wakes_promptly_on_completion(self):
        job_id = self.running()
        rows = self.job_rows()
        loop = asyncio.get_running_loop()
        loop.call_later(0.05, lambda: self.store.finish(job_id, "failed", exit_code=3))
        started = time.monotonic()
        # A long recheck interval proves the notification, not the safety net, woke us.
        item, completed, _ = await self.wait(job_id, 30, recheck_seconds=60)
        self.assertLess(time.monotonic() - started, 2)
        self.assertTrue(completed)
        self.assertEqual((item["status"], item["exit_code"]), ("failed", 3))
        self.assertEqual(self.job_rows(), rows, "waiting must not create job records")
        self.assertEqual(self.store.notifier.active, 0)

    async def test_queued_job_waits_until_terminal(self):
        job_id = self.store.create(ACTOR, REQUEST)
        asyncio.get_running_loop().call_later(
            0.05, lambda: self.store.request_cancel(ACTOR, job_id))
        item, completed, _ = await self.wait(job_id, 30, recheck_seconds=60)
        self.assertTrue(completed)
        self.assertEqual(item["status"], "cancelled")
        self.assertIsNone(item["started_at"])

    async def test_timeout_leaves_job_running_and_unchanged(self):
        job_id = self.running()
        before = self.store.get(ACTOR, job_id)
        item, completed, waited = await self.wait(job_id, 0.2)
        self.assertFalse(completed)
        self.assertGreaterEqual(waited, 0.2)
        self.assertEqual(item["status"], "running")
        after = self.store.get(ACTOR, job_id)
        self.assertEqual(after, before)
        self.assertFalse(after["cancellation_requested"])
        self.assertEqual(self.store.notifier.active, 0)
        # A later wait still observes the eventual completion.
        self.store.finish(job_id, "succeeded", exit_code=0)
        item, completed, _ = await self.wait(job_id, 5)
        self.assertTrue(completed)
        self.assertEqual(item["status"], "succeeded")

    async def test_completion_between_read_and_registration_is_not_missed(self):
        job_id = self.running()
        calls = 0

        def racing_read():
            nonlocal calls
            calls += 1
            current = self.history.detail(job_id)
            if calls == 1:
                # Commit (and notify nobody) after the first nonterminal read
                # but before the waiter registers.
                self.store.finish(job_id, "succeeded", exit_code=0)
            return current

        started = time.monotonic()
        item, completed, _ = await wait_for_terminal(
            racing_read, self.store.notifier, job_id, 30, recheck_seconds=60)
        self.assertLess(time.monotonic() - started, 2)
        self.assertTrue(completed)
        self.assertEqual(item["status"], "succeeded")

    async def test_multiple_waiters_all_wake(self):
        job_id = self.running()
        waits = [asyncio.create_task(self.wait(job_id, 30, recheck_seconds=60))
                 for _ in range(3)]
        await asyncio.sleep(0.05)
        self.assertEqual(self.store.notifier.active, 3)
        self.store.finish(job_id, "timed_out")
        results = await asyncio.wait_for(asyncio.gather(*waits), 5)
        self.assertTrue(all(completed and item["status"] == "timed_out"
                            for item, completed, _ in results))
        self.assertEqual(self.store.notifier.active, 0)

    async def test_caller_cancellation_cleans_up_and_never_touches_job(self):
        job_id = self.running()
        waiter = asyncio.create_task(self.wait(job_id, 30, recheck_seconds=60))
        await asyncio.sleep(0.05)
        self.assertEqual(self.store.notifier.active, 1)
        waiter.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await waiter
        self.assertEqual(self.store.notifier.active, 0)
        job = self.store.get(ACTOR, job_id)
        self.assertEqual(job["status"], "running")
        self.assertFalse(job["cancellation_requested"])

    async def test_every_terminal_outcome_wakes_waiters(self):
        writers = {
            status: (lambda job_id, s=status: self.store.finish(job_id, s))
            for status in TERMINAL - {"denied", "interrupted"}
        }
        writers["interrupted"] = lambda job_id: self.store.finish(job_id, "interrupted")
        for status, write in sorted(writers.items()):
            with self.subTest(status=status):
                job_id = self.running()
                asyncio.get_running_loop().call_later(0.02, write, job_id)
                item, completed, _ = await self.wait(job_id, 10, recheck_seconds=60)
                self.assertTrue(completed)
                self.assertEqual(item["status"], status)

    async def test_denied_approval_wakes_waiter(self):
        job_id = self.store.create(ACTOR, REQUEST, pending_approval=True)
        self.assertEqual(self.history.detail(job_id)["status"], "awaiting_approval")
        asyncio.get_running_loop().call_later(
            0.02, lambda: self.store.settle_approval(job_id, 2, denied=True))
        item, completed, _ = await self.wait(job_id, 10, recheck_seconds=60)
        self.assertTrue(completed)
        self.assertEqual(item["status"], "denied")

    async def test_rejected_unscheduled_job_wakes_waiter(self):
        job_id = self.store.create(ACTOR, REQUEST, pending_approval=True)
        self.store.settle_approval(job_id, 1)
        asyncio.get_running_loop().call_later(
            0.02, lambda: self.store.reject_unscheduled(job_id, "synthetic refusal"))
        item, completed, _ = await self.wait(job_id, 10, recheck_seconds=60)
        self.assertTrue(completed)
        self.assertEqual(item["status"], "failed")

    async def test_file_transfer_completion_wakes_waiter(self):
        audit = FileAudit(self.store)
        identifier = audit.start(ACTOR, "demo-node-a", "transfer", "/srv/synthetic.bin", None)
        history_id = "file_" + identifier
        self.assertEqual(self.history.detail(history_id)["status"], "running")
        asyncio.get_running_loop().call_later(
            0.02, lambda: audit.finish(identifier, "succeeded", byte_count=4))
        item, completed, _ = await self.wait(history_id, 10, recheck_seconds=60)
        self.assertTrue(completed)
        self.assertEqual(item["status"], "succeeded")

    async def test_restart_reconciliation_is_terminal_without_notification(self):
        job_id = self.running()
        restarted = JobStore(self.path)
        history = HistoryStore(restarted)
        item, completed, waited = await wait_for_terminal(
            lambda: history.detail(job_id), restarted.notifier, job_id, 30)
        self.assertTrue(completed)
        self.assertEqual(waited, 0.0)
        self.assertEqual(item["status"], "interrupted")

    async def test_unsignalled_state_change_is_found_by_recheck(self):
        job_id = self.running()
        with self.store._connect() as db:
            # Simulate a writer that bypasses the notifier.
            asyncio.get_running_loop().call_later(0.05, lambda: db.execute(
                "UPDATE jobs SET status='succeeded' WHERE id=?", (job_id,)))
            item, completed, _ = await self.wait(job_id, 10, recheck_seconds=0.1)
        self.assertTrue(completed)
        self.assertEqual(item["status"], "succeeded")

    async def test_pruned_record_ends_wait_as_unavailable(self):
        job_id = self.running()
        state = {"gone": False}

        def read():
            return None if state["gone"] else self.history.detail(job_id)

        def prune():
            state["gone"] = True
            self.store.notifier.notify(job_id)

        asyncio.get_running_loop().call_later(0.02, prune)
        item, completed, _ = await wait_for_terminal(
            read, self.store.notifier, job_id, 10, recheck_seconds=60)
        self.assertIsNone(item)
        self.assertFalse(completed)

    async def test_unknown_job_returns_none_without_waiting(self):
        item, completed, waited = await self.wait("unknown-job-id", 30)
        self.assertEqual((item, completed, waited), (None, False, 0.0))
        self.assertEqual(self.store.notifier.active, 0)

    async def test_notification_from_another_thread(self):
        job_id = self.running()

        def finish_later():
            time.sleep(0.05)
            self.store.finish(job_id, "succeeded")

        thread = threading.Thread(target=finish_later)
        thread.start()
        item, completed, _ = await self.wait(job_id, 10, recheck_seconds=60)
        thread.join()
        self.assertTrue(completed)
        self.assertEqual(item["status"], "succeeded")

    async def test_client_disconnect_ends_wait_and_frees_slot(self):
        job_id = self.running()
        state = {"gone": False}

        async def disconnected() -> bool:
            return state["gone"]

        asyncio.get_running_loop().call_later(0.1, state.update, {"gone": True})
        started = time.monotonic()
        item, completed, _ = await self.wait(
            job_id, 30, recheck_seconds=60, disconnected=disconnected,
            disconnect_poll_seconds=0.05)
        self.assertLess(time.monotonic() - started, 2)
        self.assertFalse(completed)
        self.assertEqual(item["status"], "running")
        self.assertEqual(self.store.notifier.active, 0)
        self.assertEqual(self.store.get(ACTOR, job_id)["status"], "running")

    async def test_connected_client_still_receives_completion(self):
        job_id = self.running()

        async def connected() -> bool:
            return False

        asyncio.get_running_loop().call_later(0.1, lambda: self.store.finish(job_id, "succeeded"))
        item, completed, _ = await self.wait(
            job_id, 10, recheck_seconds=60, disconnected=connected,
            disconnect_poll_seconds=0.02)
        self.assertTrue(completed)
        self.assertEqual(item["status"], "succeeded")

    async def test_disconnect_polling_does_not_reread_durable_state(self):
        job_id = self.running()
        reads = 0
        polls = 0

        def counted_read():
            nonlocal reads
            reads += 1
            return self.history.detail(job_id)

        async def connected() -> bool:
            nonlocal polls
            polls += 1
            return False

        item, completed, _ = await wait_for_terminal(
            counted_read, self.store.notifier, job_id, 0.5,
            recheck_seconds=60, disconnected=connected, disconnect_poll_seconds=0.02)
        self.assertFalse(completed)
        self.assertEqual(item["status"], "running")
        self.assertGreater(polls, 10)
        # Initial read, the post-registration reread and the deadline reread only.
        self.assertLessEqual(reads, 3)

    def test_status_for_is_indexed_and_actor_scoped(self):
        job_id = self.running()
        audit = FileAudit(self.store)
        file_id = audit.start(ACTOR, "demo-node-a", "transfer", "/srv/a.bin", None)
        self.assertEqual(self.store.status_for(ACTOR, job_id), "running")
        self.assertEqual(self.store.status_for(ACTOR, "file_" + file_id), "running")
        self.assertIsNone(self.store.status_for("client:other", job_id))
        self.assertIsNone(self.store.status_for("client:other", "file_" + file_id))
        self.assertIsNone(self.store.status_for(ACTOR, "missing-job"))
        with self.store._connect() as db:
            for table in ("jobs", "file_operations"):
                plan = " ".join(str(row[-1]) for row in db.execute(
                    f"EXPLAIN QUERY PLAN SELECT status FROM {table} WHERE id=? AND actor=?",
                    ("x", ACTOR)))
                self.assertNotIn("SCAN", plan, table)

    def test_wait_response_schema_accepts_real_relay_and_preview_records(self):
        from app.contracts import WaitJobResponse
        audit = FileAudit(self.store)
        identifier = audit.start(ACTOR, "demo-node-b", "transfer", "/srv/b.bin", None)
        audit.finish(identifier, "succeeded", byte_count=4, outcomes=[
            {"path": "/srv/a.txt", "status": "applicable", "bytes": 1},
            {"path": "/srv/b.txt", "status": "unchanged", "bytes": 0},
        ], transfer={"direction": "relay", "source_server": "demo-node-a",
                     "dest_server": "demo-node-b", "source_path": "/srv/a.bin",
                     "dest_path": "/srv/b.bin", "source_privileged": False,
                     "dest_privileged": False, "size": 4, "mode": "create"})
        item = self.history.detail("file_" + identifier)
        for field in ("actor", "agent", "agent_key", "client_id"):
            item.pop(field, None)
        WaitJobResponse.model_validate({"job": item, "wait": {
            "completed": True, "waited_seconds": 0.0, "wait_seconds": 45}})

    async def test_waiter_capacity_is_bounded(self):
        notifier = CompletionNotifier(max_waiters=1)
        with notifier.subscribe("job-a"):
            with self.assertRaises(WaiterCapacityError):
                with notifier.subscribe("job-b"):
                    pass
        self.assertEqual(notifier.active, 0)
        with self.assertRaises(ValueError):
            CompletionNotifier(max_waiters=0)

    async def test_notify_without_waiters_and_closed_loop_are_harmless(self):
        notifier = CompletionNotifier()
        notifier.notify("nobody-waits")
        loop = asyncio.new_event_loop()
        loop.close()
        event = asyncio.Event()
        with notifier._lock:
            notifier._waiters["closed"] = {(loop, event)}
        notifier.notify("closed")
        self.assertFalse(event.is_set())
        notify_store(object(), "no-notifier")


class WaitContractTests(unittest.TestCase):
    def test_duration_bounds(self):
        self.assertEqual(WaitJobRequest(job_id="abcdefgh").wait_seconds, 45)
        self.assertEqual(WaitJobRequest(job_id="abcdefgh",
                                        wait_seconds=MAX_WAIT_SECONDS).wait_seconds, 900)
        for invalid in (0, -1, MAX_WAIT_SECONDS + 1, 1.5, "60"):
            with self.subTest(value=invalid), self.assertRaises(ValueError):
                WaitJobRequest(job_id="abcdefgh", wait_seconds=invalid)

    def test_nonterminal_states_match_store(self):
        self.assertEqual(NONTERMINAL & TERMINAL, frozenset())
        self.assertEqual(NONTERMINAL, {"awaiting_approval", "queued", "running"})


if __name__ == "__main__":
    unittest.main()
