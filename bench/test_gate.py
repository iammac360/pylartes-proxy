import copy
import unittest

from gate import compare


class GateTest(unittest.TestCase):
    def setUp(self):
        row = {
            "mode": "http",
            "content": "/small",
            "bytes": 1024,
            "concurrency": 1,
            "errors": 0,
            "denied": 0,
            "shed": 0,
            "lost": 0,
            "rps": 1000,
            "cpu_us_req": 30,
            "cycles_req": 1000,
            "peak_kib": 20,
            "allocations_req": None,
            "warm_rss_delta_kib_connection": 10,
            "startup_ms": 10,
            "load_us": {"p50": 100, "p95": 150, "p99": 200, "p99.9": 500},
            "paired_samples": 200000,
            "completed": 200000,
        }
        self.base = {
            "environment": {"dedicated_runner": True},
            "options": {},
            "tls": "test",
            "clamd": None,
            "harness_sha256": "sample",
            "runs": [[copy.deepcopy(row)] for _ in range(7)],
        }

    def test_noise(self):
        current = copy.deepcopy(self.base)
        current["runs"][1][0]["rps"] = 1
        self.assertEqual(compare(self.base, current), [])

    def test_sustained(self):
        current = copy.deepcopy(self.base)
        for run in current["runs"]:
            run[0]["rps"] = 800
            run[0]["load_us"]["p99.9"] = 800
        self.assertEqual(len(compare(self.base, current)), 2)

    def test_zero_allocation_reference(self):
        current = copy.deepcopy(self.base)
        for ref, now in zip(self.base["runs"], current["runs"], strict=True):
            ref[0]["allocations_req"] = 0
            now[0]["allocations_req"] = 1
        self.assertIn("allocations/request", compare(self.base, current)[0])

    def test_missing_samples_and_incompatible_harness(self):
        current = copy.deepcopy(self.base)
        current["runs"][0][0]["cycles_req"] = None
        with self.assertRaises(ValueError):
            compare(self.base, current)
        current = copy.deepcopy(self.base)
        current["harness_sha256"] = "modified"
        with self.assertRaises(ValueError):
            compare(self.base, current)

    def test_refuse_shared(self):
        self.base["environment"]["dedicated_runner"] = False
        with self.assertRaises(ValueError):
            compare(self.base, self.base)

    def test_reject_partial_and_invalid_samples_before_comparison(self):
        for change in [
            {"completed": 150000},
            {"paired_samples": 100000, "completed": 100000},
            {"bytes": 100},
            {"denied": None},
            {"errors": ""},
            {"concurrency": 2},
            {"rps": float("nan")},
            {"peak_kib": float("inf")},
            {"load_us": {"p50": 100, "p95": 150, "p99.9": 500}},
            {"load_us": {"p50": 100, "p95": 250, "p99": 200, "p99.9": 500}},
        ]:
            with self.subTest(change=change):
                current = copy.deepcopy(self.base)
                for run in current["runs"]:
                    run[0].update(change)
                with self.assertRaises(ValueError):
                    compare(self.base, current)

    def test_require_paired_repetitions_and_explicit_dedicated_flag(self):
        current = copy.deepcopy(self.base)
        current["runs"].append(copy.deepcopy(current["runs"][0]))
        with self.assertRaises(ValueError):
            compare(self.base, current)
        self.base["environment"]["dedicated_runner"] = "false"
        with self.assertRaises(ValueError):
            compare(self.base, self.base)

    def test_require_evidence_of_the_selected_scan_path(self):
        for change in [
            {"mode": "tls_both"},
            {"mode": "av", "clam": {"scans": 199999}},
            {"mode": "cached", "hits": 199999, "misses": 1},
            {"mode": "http", "yara": {"scans": 1}},
        ]:
            with self.subTest(change=change):
                report = copy.deepcopy(self.base)
                for run in report["runs"]:
                    run[0].update(change)
                with self.assertRaises(ValueError):
                    compare(report, report)
