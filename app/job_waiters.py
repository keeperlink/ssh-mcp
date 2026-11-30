"""In-process completion notification for durable job waits.

The service runs as a single process, so a committed terminal write can wake
every local waiter directly. Durable state stays authoritative: a waiter
always re-reads the job after a wakeup, and a bounded local recheck covers any
state change that did not signal (for example, an unforeseen writer).
Waiting never touches SSH, execution capacity or job history.
"""
from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager
from typing import Any

# Status values that can still change. Every other History status is final.
NONTERMINAL = frozenset({"awaiting_approval", "queued", "running"})
# Below Claude Code's 60-second default first-byte limit, with transport headroom.
DEFAULT_WAIT_SECONDS = 45
MAX_WAIT_SECONDS = 900
MAX_WAITERS = 256
# A safety net only; a committed terminal write wakes waiters immediately.
RECHECK_SECONDS = 10.0
# How often an idle wait checks that its HTTP client is still connected.
DISCONNECT_POLL_SECONDS = 1.0


class WaiterCapacityError(RuntimeError):
    """Too many concurrent waits; the caller may retry or use get_job."""


class CompletionNotifier:
    """Thread-safe fan-out from committed terminal writes to local waiters."""

    def __init__(self, *, max_waiters: int = MAX_WAITERS):
        if not 1 <= max_waiters <= 4096:
            raise ValueError("Invalid waiter capacity")
        self.max_waiters = max_waiters
        self._lock = threading.Lock()
        self._waiters: dict[str, set[tuple[asyncio.AbstractEventLoop, asyncio.Event]]] = {}
        self._count = 0

    @property
    def active(self) -> int:
        with self._lock:
            return self._count

    @contextmanager
    def subscribe(self, history_id: str) -> Iterator[asyncio.Event]:
        """Register before the caller rechecks state; always unregister."""
        entry = (asyncio.get_running_loop(), asyncio.Event())
        with self._lock:
            if self._count >= self.max_waiters:
                raise WaiterCapacityError("Too many concurrent job waits")
            self._waiters.setdefault(history_id, set()).add(entry)
            self._count += 1
        try:
            yield entry[1]
        finally:
            with self._lock:
                waiters = self._waiters.get(history_id)
                if waiters is not None and entry in waiters:
                    waiters.discard(entry)
                    self._count -= 1
                    if not waiters:
                        del self._waiters[history_id]

    def notify(self, history_id: str) -> None:
        """Wake waiters for one History ID; safe from any thread."""
        with self._lock:
            targets = list(self._waiters.get(history_id, ()))
        for loop, event in targets:
            try:
                loop.call_soon_threadsafe(event.set)
            except RuntimeError:
                # The waiter's loop already closed; its subscription is gone.
                continue


def notify_store(store: Any, history_id: str) -> None:
    """Signal through a store's notifier when present (test doubles may lack one)."""
    notifier = getattr(store, "notifier", None)
    if isinstance(notifier, CompletionNotifier):
        notifier.notify(history_id)


async def wait_for_terminal(
    read: Callable[[], dict[str, Any] | None],
    notifier: CompletionNotifier,
    history_id: str,
    wait_seconds: float,
    *,
    recheck_seconds: float = RECHECK_SECONDS,
    disconnected: Callable[[], Awaitable[bool]] | None = None,
    disconnect_poll_seconds: float = DISCONNECT_POLL_SECONDS,
) -> tuple[dict[str, Any] | None, bool, float]:
    """Wait for a terminal durable state without altering the job.

    Returns ``(snapshot, completed, waited_seconds)``. ``snapshot`` is None if
    the record disappeared (for example, retention pruning). Cancellation of
    the caller, or a reported client disconnect, only ends the wait and frees
    its slot; the job itself is never touched.
    """
    started = time.monotonic()
    deadline = started + wait_seconds
    item = read()
    if item is None or item.get("status") not in NONTERMINAL:
        return item, item is not None, 0.0
    with notifier.subscribe(history_id) as event:
        while True:
            # Clear before reading: a notification that lands after this
            # point leaves the event set, so the wait below returns at once.
            # Rereading after subscribe() also covers a completion committed
            # between the first read and registration.
            event.clear()
            item = read()
            if item is None or item.get("status") not in NONTERMINAL:
                return item, item is not None, time.monotonic() - started
            now = time.monotonic()
            if now >= deadline:
                return item, False, now - started
            # Durable state is reread only on a notification, at the recheck
            # interval or at the deadline. Disconnect polling in between is a
            # cheap check of the HTTP connection and never touches SQLite.
            next_read = min(deadline, now + recheck_seconds)
            while not event.is_set():
                slice_end = next_read
                if disconnected is not None:
                    slice_end = min(slice_end, time.monotonic() + disconnect_poll_seconds)
                timeout = slice_end - time.monotonic()
                if timeout > 0:
                    try:
                        await asyncio.wait_for(event.wait(), timeout=timeout)
                    except asyncio.TimeoutError:
                        pass
                if event.is_set() or time.monotonic() >= next_read:
                    break
                if disconnected is not None and await disconnected():
                    return item, False, time.monotonic() - started
