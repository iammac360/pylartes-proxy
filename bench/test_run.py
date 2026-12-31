"""Fault injection for the measured load. No proxy, network or timing targets."""

import contextlib
import io
import threading
import unittest
from concurrent.futures import CancelledError
from unittest.mock import MagicMock, patch

import run
from evidence import loads, validate_report


class AccountingTest(unittest.TestCase):
    def failed_trial(
        self, *, setup=None, fault=None, scanner=0, expired=0, warmup=False
    ):
        output = io.StringIO()
        report = {"failure": {}}
        lab = MagicMock()
        lab.proxy.return_value = contextlib.nullcontext()
        rendezvous = threading.Barrier(2, timeout=3)
        worker_lock = threading.Lock()
        workers = 0

        def connect(mode, direct):
            nonlocal workers
            if setup:
                raise setup
            client = MagicMock()
            client.mode = mode
            ok = (200, run.FILES["/clean"])
            client.request.return_value = ok
            if threading.current_thread() is not threading.main_thread():
                with worker_lock:
                    workers += 1
                    first = workers == 1
                responses = iter(
                    [
                        TimeoutError() if warmup and first else ok,
                        ok,
                        ok,
                        ok,
                        fault if first and fault is not None else ok,
                    ]
                )

                def reply(_path):
                    v = next(responses)
                    # Exercise both workers even if one fails in timed load.
                    if not warmup:
                        rendezvous.wait()
                    if isinstance(v, BaseException):
                        raise v
                    return v

                client.request.side_effect = reply
            return contextlib.nullcontext(client)

        lab.connect.side_effect = connect
        start = {"counts": {"scan_timeout": 10, "expired": 3}}
        end = {"counts": {"scan_timeout": 10 + scanner, "expired": 3 + expired}}
        with (
            patch.object(run, "proc_stats", return_value={}),
            patch.object(run, "switches", return_value={}),
            patch.object(run, "Cycles"),
            patch.object(run, "sample", side_effect=[start, start, start, end]),
            contextlib.redirect_stdout(output),
            self.assertRaises(
                (
                    TimeoutError,
                    RuntimeError,
                    ConnectionError,
                    AssertionError,
                    CancelledError,
                )
            ),
            run.reporting(report),
        ):
            run.measure(lab, "http", "/clean", 2, 2, progress=report["failure"])
        data = loads(output.getvalue())
        self.assertIs(data["complete"], False)
        with self.assertRaisesRegex(ValueError, "incomplete"):
            validate_report(data, authoritative=True)
        return data["failure"]

    def test_connection_timeout_precedes_load(self):
        for error in (TimeoutError(), ConnectionRefusedError(504)):
            failure = self.failed_trial(setup=error)
            self.assertEqual(failure["connection_timeouts"], 1)
            self.assertNotIn("scanner_timeouts", failure)
            self.assertNotIn("completed", failure)

    def test_worker_outcomes_reconcile(self):
        for fault, key in (
            (TimeoutError(), "request_timeouts"),
            ((408, b""), "request_timeouts"),
            (CancelledError(), "cancelled"),
            (ConnectionResetError(), "errors"),
            ((200, b"wrong body"), "errors"),
        ):
            with self.subTest(key=key):
                summary = self.failed_trial(fault=fault)
                self.assertEqual(summary["attempted"], 4)
                self.assertEqual(summary["completed"], 3)
                self.assertEqual(summary[key], 1)
                self.assertEqual(
                    sum(
                        summary[k] for k in ("errors", "request_timeouts", "cancelled")
                    ),
                    1,
                )

    def test_scanner_timeout_overlaps_client_outcome(self):
        summary = self.failed_trial(fault=(504, b""), scanner=1)
        self.assertEqual(summary["attempted"], 4)
        self.assertEqual(summary["completed"], 3)
        self.assertEqual(summary["scanner_timeouts"], 1)
        self.assertEqual(summary["request_timeouts"], 1)
        self.assertEqual(summary["errors"], 0)

    def test_telemetry_alone_can_invalidate_a_run(self):
        summary = self.failed_trial(expired=1)
        self.assertEqual(summary["expired"], 1)
        self.assertEqual(summary["completed"], 4)
        self.assertEqual(summary["request_timeouts"], 0)

    def test_warmup_timeout_preserves_worker_cause(self):
        detail = self.failed_trial(warmup=True)
        self.assertEqual(detail["reason"], "TimeoutError")
        self.assertEqual(detail["setup_request_timeouts"], 1)
        self.assertEqual(detail["phase"], "load setup")
        self.assertEqual(detail["attempted"], 0)
        self.assertNotIn("scanner_timeouts", detail)

    def test_abort_stops_unsent_work(self):
        client = MagicMock()
        abort = threading.Event()

        def stop_after_one(path):
            abort.set()
            return 200, run.FILES[path]

        client.request.side_effect = stop_after_one
        counts = {"attempted": 0, "completed": 0}
        run.load_requests(client, "/clean", 1000, counts, abort)
        self.assertEqual(counts, {"attempted": 1, "completed": 1})
