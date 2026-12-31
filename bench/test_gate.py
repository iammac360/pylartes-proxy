import copy
import unittest
from pathlib import Path

from evidence import OUTCOMES, VERSION, histogram, loads, validate_report
from gate import compare, validate_cell

RESULTS = Path(__file__).parent / "results"


def set_rate(row, rate):
    row["rps"] = rate
    row["load_seconds"] = row["completed"] / rate
    row["MB_s"] = round(rate * row["bytes"] / 1e6, 3)


def fixture():
    # Synthetic dedicated input for the comparator only. Never emitted as evidence.
    data = loads((RESULTS / "m0/matrix.json").read_text())
    data.update(schema_version=VERSION, complete=True)
    data["environment"]["dedicated_runner"] = True
    data["options"].update(repeats=7, samples=200000)
    rows = data["runs"][0]
    for row in rows:
        if row["content"] != "/large":
            factor = 200
            row["paired_samples"] *= factor
            row["completed"] *= factor
            row["hits"] *= factor
            for stage in row["stage_us"].values():
                stage["bins"] = [v * factor for v in stage["bins"]]
            for engine in ("yara", "clam"):
                if engine in row:
                    row[engine]["scans"] *= factor
            set_rate(row, row["rps"])
        row.update(dict.fromkeys(OUTCOMES, 0))
        row["attempted"] = row["completed"]
    rows[0].update(
        cycles_req=1000, load_us={"p50": 100, "p95": 150, "p99": 200, "p99.9": 500}
    )
    set_rate(rows[0], 1000)
    data["runs"] = [copy.deepcopy(rows) for _ in range(7)]
    return data


class GateTest(unittest.TestCase):
    def setUp(self):
        self.base = fixture()

    def test_noise(self):
        current = copy.deepcopy(self.base)
        set_rate(current["runs"][1][0], 1)
        self.assertEqual(compare(self.base, current), [])

    def test_sustained(self):
        current = copy.deepcopy(self.base)
        for run in current["runs"]:
            set_rate(run[0], 800)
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

    def test_cannot_shadow_regression(self):
        candidate = copy.deepcopy(self.base)
        for run in candidate["runs"]:
            set_rate(run[0], 500)
        self.assertIn("rps deteriorated", compare(self.base, candidate)[0])
        for run in candidate["runs"]:
            run[0]["load_us"]["rps"] = 1000
        with self.assertRaisesRegex(ValueError, "load_us.*unexpected.*rps"):
            compare(self.base, candidate)

    def test_duplicate_and_nonfinite_json(self):
        for raw in [
            '{"rps":1,"rps":2}',
            '{"load_us":{"p50":1,"p50":2}}',
            '{"cpu":NaN}',
            '{"n":Infinity}',
            '{"n":-Infinity}',
        ]:
            with (
                self.subTest(raw=raw),
                self.assertRaisesRegex(ValueError, "duplicate|non-finite"),
            ):
                loads(raw)

    def test_invalid_units_ranges_and_fields(self):
        for change in [
            {"rps": False},
            {"mode": "tls_http"},
            {"content": "/unknown"},
            {"peak_kib": -1},
            {"cycles_req": -1},
            {"allocations_req": -0.1},
            {"cpu_us_req": None},
            {"startup_ms": 0},
            {"load_seconds": 10000},
            {"MB_s": -1},
            {"hits": 1},
            {"latency_ms": 1},
            {"bounds_us": [1]},
            {"stage_us": {}},
            {"switches_req": float("nan")},
            {"load_us": {"p50": 1, "p95": 2, "p99": 3, "p99.9": 4, "p100": 5}},
        ]:
            with (
                self.subTest(change=change),
                self.assertRaisesRegex(ValueError, "run 1 cell 1"),
            ):
                report = copy.deepcopy(self.base)
                report["runs"][0][0].update(change)
                validate_report(report)

    def test_missing_metrics_and_workloads(self):
        for field in (
            "load_us",
            "cpu_us_req",
            "cycles_req",
            "rps",
            "paired_added_us",
            "hits",
            "switches_req",
        ):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, field):
                report = copy.deepcopy(self.base)
                del report["runs"][0][0][field]
                validate_report(report)
        for change in ("duplicate", "missing"):
            report = copy.deepcopy(self.base)
            for run in report["runs"]:
                if change == "duplicate":
                    run.append(run[0])
                else:
                    run.pop()
            with self.assertRaisesRegex(ValueError, change):
                compare(report, report)

    def test_nested_metrics(self):
        for mode, path, value in [
            ("http", ("stage_us", "policy", "bins"), [0] * 16),
            ("http", ("stage_us", "policy", "mean"), -1),
            ("tls", ("tls_client_us", "p50"), float("inf")),
            ("av", ("clam", "scans"), 1),
            ("av", ("clam", "ms_MB"), 123456),
            ("yara", ("yara", "queue_us_scan"), -0.1),
            ("yara", ("yara", "service_ms_scan"), 5),
            ("cached", ("hits",), 0),
            ("tunnel", ("handshake_samples",), 0),
        ]:
            with (
                self.subTest(path=path),
                self.assertRaisesRegex(ValueError, "run 1 cell"),
            ):
                report = copy.deepcopy(self.base)
                obj = next(c for c in report["runs"][0] if c["mode"] == mode)
                for key in path[:-1]:
                    obj = obj[key]
                obj[path[-1]] = value
                validate_report(report)

    def test_legacy_matrices_are_diagnostic_only(self):
        for filename in (
            "proxy",
            "allocations",
            "phase2/original",
            "phase2/final",
            "m0/matrix",
        ):
            report = loads((RESULTS / (filename + ".json")).read_text())
            self.assertIn("legacy", validate_report(report))
            with self.assertRaisesRegex(ValueError, "legacy"):
                compare(report, report)

    def test_valid_v2_and_signed_deltas(self):
        self.base["runs"][0][0]["paired_added_us"]["p50"] = -5
        self.base["runs"][0][0]["warm_rss_delta_kib_connection"] = -2
        self.assertEqual(compare(self.base, self.base), [])
        self.assertEqual(validate_report(self.base), "v2")

    def test_required_counters_and_totals(self):
        for field in (*OUTCOMES, "completed", "errors"):
            for value in (None, -1, 1, True, "0"):
                with (
                    self.subTest(field=field, value=value),
                    self.assertRaisesRegex(ValueError, "run 1 cell 1"),
                ):
                    report = copy.deepcopy(self.base)
                    if value is None:
                        del report["runs"][0][0][field]
                    else:
                        report["runs"][0][0][field] = value
                    compare(report, report)

    def test_partial_report_cannot_authorize(self):
        for change in (
            {"schema_version": 1},
            {"complete": False},
            {"failure": {}},
            {"extra": 0},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate_report({**self.base, **change})
        self.base["saturation"]["recovery"] = False
        with self.assertRaisesRegex(ValueError, "saturation"):
            compare(self.base, self.base)

    def test_conflicting_queue_measurement(self):
        for engine in ["yara", "clam"]:
            current = copy.deepcopy(self.base)
            for run in current["runs"]:
                cell = next(row for row in run if engine in row)
                cell[engine]["queue_us_scan"] *= 2
            with self.assertRaisesRegex(ValueError, "conflicting .* queue"):
                compare(self.base, current)

    def test_impossible_histogram_means(self):
        for mean, bins in ((0, [0] * 15 + [2]), (3.001, [1, 1] + [0] * 14)):
            with (
                self.subTest(mean=mean),
                self.assertRaisesRegex(ValueError, "inconsistent"),
            ):
                histogram({"mean": mean, "bins": bins}, "policy", 2)
        histogram({"mean": 3, "bins": [1, 1] + [0] * 14}, "policy", 2)
        histogram({"mean": 2000000, "bins": [0] * 15 + [2]}, "policy", 2)
        # Minimum is 2.5005 us, which the runner emits as 2.501.
        bins = [100000, 0, 100000] + [0] * 13
        with self.assertRaisesRegex(ValueError, "inconsistent"):
            histogram({"mean": 2.500, "bins": bins}, "policy", 200000)
        histogram({"mean": 2.501, "bins": bins}, "policy", 200000)

    def test_conflicting_rates_despite_rounded_duration(self):
        candidate = copy.deepcopy(self.base)
        for run in candidate["runs"]:
            cell = run[0]
            # Both durations round to 1 us, but imply different rates.
            set_rate(cell, cell["completed"] / 0.0000006)
            cell["load_seconds"] = 0.000001
            cell["MB_s"] = cell["completed"] * cell["bytes"] / 1.4
        with self.assertRaisesRegex(ValueError, "MB_s inconsistent with rps"):
            compare(self.base, candidate)

    def test_one_client_legacy_load_cell(self):
        report = loads((RESULTS / "proxy.json").read_text())
        report["options"]["concurrency"] = 1
        for run in report["runs"]:
            cell = run[-1]
            cell.update(concurrency=1, completed=cell["paired_samples"])
            set_rate(cell, cell["rps"])
        self.assertIn("legacy", validate_report(report))

    def test_historical_profile_cells(self):
        for path in RESULTS.rglob("*.json"):
            data = loads(path.read_text())
            if not isinstance(data, dict):
                continue
            for row in data.get("runs", []):
                if isinstance(row, dict):
                    for cells in row.values():
                        if isinstance(cells, list):
                            for cell in cells:
                                if isinstance(cell, dict) and "paired_samples" in cell:
                                    with self.subTest(path=path):
                                        validate_cell(cell)
