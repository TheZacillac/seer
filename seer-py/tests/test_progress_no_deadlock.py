"""Regression tests for C6: progress callback must not deadlock Tokio workers.

Before C6, the progress callback was invoked directly from Tokio worker
threads via `Python::with_gil(...)`. Under concurrency, a slow callback
would hold the GIL while Tokio tasks waited on Python-owned state, and
every additional worker would pile up behind the GIL. These tests run
`bulk_lookup` with a callback that sleeps on every invocation and assert
the operation still completes in bounded time.

The hermetic tests use names that fail validation: each row fails at once,
with no network, but still goes through the progress pipe and its drainer.
"""

import threading
import time

import pytest

import seer


@pytest.mark.live
def test_bulk_with_slow_callback_completes():
    """A slow progress callback must not deadlock the bulk run."""
    progress = []

    def slow_cb(completed, total, domain):
        progress.append((completed, total, domain))
        # Simulates the kind of GIL contention a heavy Python callback
        # (e.g. a tqdm update or a DB write) can cause. Before C6 this
        # would progressively starve Tokio workers.
        time.sleep(0.1)

    # Small domain list to keep the test quick, but multiple so there's
    # meaningful concurrency to potentially deadlock against.
    seer.bulk_lookup(
        ["example.com", "example.net"],
        concurrency=2,
        progress=slow_cb,
    )
    # `ProgressPipe::drop` joins the drainer, so every event has been
    # delivered by the time bulk_lookup returns.
    assert sorted(p[0] for p in progress) == [1, 2], progress


_INVALID = ["bad domain!", "also bad?", "-x-"]


def _within(seconds, fn):
    """``fn()``'s result, failing (rather than hanging) if it takes longer."""
    outcome = {}

    def run():
        try:
            outcome["value"] = fn()
        except BaseException as exc:  # re-raised below, on the test's thread
            outcome["error"] = exc

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(seconds)
    assert not worker.is_alive(), f"did not return within {seconds}s"
    if "error" in outcome:
        raise outcome["error"]
    return outcome["value"]


def test_every_progress_event_arrives_before_the_call_returns():
    """Hermetic C6 regression: a slow callback finishes in bounded time, and
    each row is reported exactly once (1..N, the total, its name)."""
    events = []

    def slow_cb(completed, total, domain):
        events.append((completed, total, domain))
        # Longer than the 100 ms between bulk rows, so the last events are
        # still queued when the rows are done.
        time.sleep(0.3)

    rows = _within(10, lambda: seer.bulk_dig(_INVALID, "A", 2, progress=slow_cb))
    assert len(rows) == len(_INVALID)
    assert sorted(e[0] for e in events) == [1, 2, 3], events
    assert {e[1] for e in events} == {3}
    assert sorted(e[2] for e in events) == sorted(_INVALID)


def test_a_raising_callback_still_returns_every_row():
    attempts = []

    def raising_cb(_completed, _total, domain):
        attempts.append(domain)
        raise RuntimeError("intentional test failure")

    rows = _within(10, lambda: seer.bulk_dig(_INVALID, "A", 2, progress=raising_cb))
    assert len(rows) == len(_INVALID)
    assert sorted(attempts) == sorted(_INVALID)
